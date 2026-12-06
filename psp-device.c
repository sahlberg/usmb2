/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * smb2fs.prx: the smb0: filesystem on the PSP, on top of usmb2.
 * Each share is the directory smb0:/<name>. Shares come from
 * SMB2_DEVCTL_CONNECT or from SMB2.CNF.
 *
 * SMB2.CNF is five lines per share, in this order:
 *   NAME=<name shown under smb0:/>
 *   USERNAME=<user>
 *   PASSWORD=<password>
 *   SERVER=<hostname or dotted IPv4>
 *   SHARE=<share on the server>
 * Blank lines and lines starting with # are ignored. The first file that
 * connects a share is kept: ms0:/SYS-CONF/SMB2.CNF, then
 * ef0:/SYS-CONF/SMB2.CNF. While no share is connected, each look at smb0:
 * reads it again and tries again.
 *
 * This kernel module makes no socket calls itself: smb2net.prx makes them
 * on a user thread, see psp-proxy.h. Load this module, then smb2net.prx,
 * once sceNetInetInit() is done and an access point is up.
 *
 * Steps are logged to ms0:/smb2fs.log.
 */
#include <pspkernel.h>
#include <pspsdk.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>

#include "ps2smb2.h"
#include "psp-compat.h"
#include "usmb2.h"

PSP_MODULE_INFO("smb2fs", PSP_MODULE_KERNEL, 1, 1);
PSP_MAIN_THREAD_ATTR(0);

#define STATUS_END_OF_FILE 0xC0000011

/* Largest READ or WRITE. usmb2 always asks for a credit charge of 1 */
#define MAX_IO 65536

/* IoFileMgr passes 0x80010000 | errno back to the caller. */
#define IOERR(e) ((int)(0x80010000u | (unsigned)(e)))

#define kernel_enter() unsigned int psp_k1 = pspSdkSetK1(0)
#define kernel_leave() pspSdkSetK1(psp_k1)

struct share {
        struct share *next;
        char name[SMB2_MAX_NAME_LEN];
        struct usmb2_context *usmb2;
};

struct file {
        struct usmb2_context *usmb2;
        uint8_t *fid;
        SceOff offset;
};

struct dir {
        struct usmb2_context *usmb2;
        uint8_t *dh;
        struct share *share; /* the next share to list, in smb0:/ */
};

static struct share *shares;
static SceUID sema;
static char path1[256], unc[256];
#ifdef USMB2_FEATURE_RENAME
static char path2[256];
#endif

static void smb_mount(void);

static int smb_dummy(void)
{
        return IOERR(EIO);
}

#define lock() sceKernelWaitSema(sema, 1, NULL)
#define unlock() sceKernelSignalSema(sema, 1)

/* Appends a line to ms0:/smb2fs.log: a, then v in hex unless a ends in a
 * space and b is given, then b. */
static void smb_log(const char *a, uint32_t v, const char *b)
{
        static const char hexd[] = "0123456789abcdef";
        char line[160];
        SceUID fd;
        int n, i;

        n = strlen(a);
        if (n > 120) {
                n = 120;
        }
        memcpy(line, a, n);
        if (b == NULL) {
                for (i = 28; i >= 0; i -= 4) {
                        line[n++] = hexd[(v >> i) & 0xf];
                }
        } else {
                for (i = 0; b[i] && n < (int)sizeof(line) - 1; i++) {
                        line[n++] = b[i];
                }
        }
        line[n++] = '\n';

        fd = sceIoOpen("ms0:/smb2fs.log", PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
        if (fd < 0) {
                return;
        }
        sceIoWrite(fd, line, n);
        sceIoClose(fd);
}

/* SMB2.CNF is at most this many bytes. A longer file is cut at this point. */
#define SMB_CNF_MAX 16384

/*
 * Splits [/]<share>[/<path>] into the share's context and the path in it,
 * in buf and with backslashes. *rest is "" for the root of the share.
 */
static struct usmb2_context *lookup(const char *path, char *buf, char **rest)
{
        struct share *s;
        char *p;

        smb_mount();
        while (*path == '/') {
                path++;
        }
        if (strlen(path) >= sizeof(path1)) {
                return NULL;
        }
        strcpy(buf, path);
        p = strchr(buf, '/');
        if (p == NULL) {
                p = buf + strlen(buf);
        } else {
                *p++ = 0;
        }
        *rest = p;
        for (; *p; p++) {
                if (*p == '/') {
                        *p = '\\';
                }
        }
        while (p > *rest && p[-1] == '\\') {
                *--p = 0;
        }

        for (s = shares; s; s = s->next) {
                if (!strcmp(s->name, buf)) {
                        return s->usmb2;
                }
        }
        return NULL;
}

static int is_root(const char *path)
{
        while (*path == '/') {
                path++;
        }
        return *path == 0;
}

/*
 * FILETIME to ScePspDateTime, to the minute: right from 2000 to 2080.
 * Without 64-bit division.
 */
static void filetime(const uint8_t *ft, ScePspDateTime *t)
{
        static const uint8_t mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
        uint64_t v;
        uint32_t mins, y, m, n;

        /* units of 6.7108864 seconds, since 2000-01-01 */
        memcpy(&v, ft, 8);
        n = (uint32_t)(v >> 26) - 1876228809;
        if (n > 0x7fffffff) {
                n = 0;
        }
        mins = ((uint64_t)n * 480383960) >> 32;

        n = mins / 1440;
        mins %= 1440;

        memset(t, 0, sizeof(*t));
        t->minute = mins % 60;
        t->hour = mins / 60;

        for (y = 2000; n >= (m = (y & 3) ? 365 : 366); y++) {
                n -= m;
        }
        for (m = 0; n >= (uint32_t)mdays[m] + (m == 1 && !(y & 3)); m++) {
                n -= mdays[m] + (m == 1 && !(y & 3));
        }
        t->day = n + 1;
        t->month = m + 1;
        t->year = y;
}

/* times points to CreationTime, LastAccessTime and LastWriteTime */
static void fill_stat(SceIoStat *st, const uint8_t *times, const uint8_t *size, uint8_t attr)
{
        uint64_t sz;
        int dir = attr & 0x10;

        memset(st, 0, sizeof(*st));
        st->st_mode = (dir ? FIO_S_IFDIR : FIO_S_IFREG) | FIO_S_IRWXU;
        st->st_attr = dir ? FIO_SO_IFDIR : FIO_SO_IFREG;
        memcpy(&sz, size, 8);
        st->st_size = sz;
        filetime(times, &st->sce_st_ctime);
        filetime(times + 8, &st->sce_st_atime);
        filetime(times + 16, &st->sce_st_mtime);
}

/* Caller holds the lock. unc is \\ip\share. */
static int smb_add_share(const char *name, char *user, char *pass, uint32_t ip)
{
        struct share *s;

        for (s = shares; s; s = s->next) {
                if (!strncmp(s->name, name, sizeof(s->name) - 1)) {
                        return IOERR(EEXIST);
                }
        }
        if (!psp_sock_ready()) {
                smb_log("smb2net.prx is not running", 0, "");
                return IOERR(ENETDOWN);
        }

        s = calloc(1, sizeof(*s));
        if (s == NULL) {
                return IOERR(ENOMEM);
        }
        strncpy(s->name, name, sizeof(s->name) - 1);
        smb_log("connect ", 0, unc);
        s->usmb2 = usmb2_init_context(ip, user, pass);
        if (s->usmb2 == NULL) {
                smb_log("connect/login failed, errno ", psp_sock_errno(), NULL);
                smb_log("failed op (1 socket 2 connect 3 send 4 recv) ", psp_sock_failed_op(), NULL);
                free(s);
                return IOERR(EIO);
        }
        if (usmb2_treeconnect(s->usmb2, unc)) {
                smb_log("tree connect failed ", 0, unc);
                psp_sock_close(s->usmb2->fd);
                free(s->usmb2);
                free(s);
                return IOERR(EIO);
        }
        smb_log("share up ", 0, s->name);
        s->next = shares;
        shares = s;
        return 0;
}

static int smb_connect(smb2Connect_in_t *in)
{
        uint32_t ip = 0, n;
        char *p;
        int i;

        /* smb://a.b.c.d/share */
        if (strncmp(in->url, "smb://", 6)) {
                return IOERR(EINVAL);
        }
        p = in->url + 6;
        for (i = 0; i < 4; i++) {
                if (*p < '0' || *p > '9') {
                        return IOERR(EINVAL);
                }
                for (n = 0; *p >= '0' && *p <= '9'; p++) {
                        n = n * 10 + *p - '0';
                }
                if (n > 255 || *p++ != (i < 3 ? '.' : '/')) {
                        return IOERR(EINVAL);
                }
                ip |= n << (8 * i);
        }
        if (strlen(in->url) + 3 > sizeof(unc)) {
                return IOERR(EINVAL);
        }
        /* \\a.b.c.d\share */
        strcpy(unc, "\\\\");
        strcat(unc, in->url + 6);
        p = strchr(unc, '/');
        *p = '\\';
        p = strchr(p, '/');
        if (p) {
                *p = 0;
        }

        return smb_add_share(in->name, in->username, in->password, ip);
}

static int smb_disconnect_all(void)
{
        struct share *s;

        while ((s = shares)) {
                shares = s->next;
                psp_sock_close(s->usmb2->fd);
                free(s->usmb2);
                free(s);
        }
        return 0;
}

static int fold(int c)
{
        if (c >= 'A' && c <= 'Z') {
                return c - 'A' + 'a';
        }
        return c;
}

/* Dotted IPv4, decimal, first octet in the low byte. */
static int parse_ipv4(const char *s, uint32_t *ip)
{
        uint32_t out = 0;
        int i;

        for (i = 0; i < 4; i++) {
                uint32_t n = 0;
                int digits = 0;

                if (*s < '0' || *s > '9') {
                        return 0;
                }
                while (*s >= '0' && *s <= '9') {
                        n = n * 10 + (uint32_t)(*s - '0');
                        if (++digits > 3 || n > 255) {
                                return 0;
                        }
                        s++;
                }
                out |= n << (8 * i);
                if (i < 3 && *s++ != '.') {
                        return 0;
                }
        }
        if (*s != 0) {
                return 0;
        }
        *ip = out;
        return 1;
}

/* A DNS name: labels of letters, digits and hyphens, no empty label. */
static int host_ok(const char *s)
{
        int labellen = 0;
        const char *p;

        if (s[0] == 0 || strlen(s) > 253) {
                return 0;
        }
        for (p = s; *p; p++) {
                int edge;

                if (*p == '.') {
                        if (labellen == 0) {
                                return 0;
                        }
                        labellen = 0;
                        continue;
                }
                if (!(((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                       (*p >= '0' && *p <= '9') || *p == '-'))) {
                        return 0;
                }
                edge = labellen == 0 || p[1] == '.' || p[1] == 0;
                if (edge && *p == '-') {
                        return 0;
                }
                if (++labellen > 63) {
                        return 0;
                }
        }
        return labellen > 0;
}

/* 0 and *ip set, or -1. An address is taken as written. A name goes to DNS. */
static int resolve_host(const char *host, uint32_t *ip)
{
        if (parse_ipv4(host, ip)) {
                return 0;
        }
        if (!host_ok(host)) {
                return -1;
        }
        return psp_sock_resolve(host, ip);
}

/* \\a.b.c.d\share from the address used for the socket. */
static int set_unc(uint32_t ip, const char *share)
{
        char *d = unc;
        int i, n;

        *d++ = '\\';
        *d++ = '\\';
        for (i = 0; i < 4; i++) {
                unsigned o = (ip >> (8 * i)) & 0xff;
                char num[3];
                int t = 0;

                if (o >= 100) {
                        num[t++] = '0' + o / 100;
                }
                if (o >= 10) {
                        num[t++] = '0' + (o / 10) % 10;
                }
                num[t++] = '0' + o % 10;
                memcpy(d, num, t);
                d += t;
                if (i < 3) {
                        *d++ = '.';
                }
        }
        *d++ = '\\';
        n = (int)strlen(share);
        if (n == 0 || (d - unc) + n + 1 > (int)sizeof(unc)) {
                return -1;
        }
        memcpy(d, share, n + 1);
        return 0;
}

static int name_ok(const char *s)
{
        if (s[0] == 0 || !strcmp(s, ".") || !strcmp(s, "..")) {
                return 0;
        }
        if (strchr(s, '/') || strchr(s, '\\')) {
                return 0;
        }
        return 1;
}

static int share_ok(const char *s)
{
        if (s[0] == 0) {
                return 0;
        }
        if (strchr(s, '/') || strchr(s, '\\')) {
                return 0;
        }
        return 1;
}

static char *trim(char *s)
{
        char *e;

        while (*s == ' ' || *s == '\t') {
                s++;
        }
        e = s + strlen(s);
        while (e > s && (e[-1] == ' ' || e[-1] == '\t')) {
                *--e = 0;
        }
        return s;
}

static int line_skip(char *s)
{
        while (*s == ' ' || *s == '\t') {
                s++;
        }
        return *s == 0 || *s == '#';
}

static int key_is(char *line, const char *key, char **val)
{
        int n = 0;

        line = trim(line);
        while (key[n] && fold(line[n]) == fold(key[n])) {
                n++;
        }
        if (key[n] != 0) {
                return 0;
        }
        line += n;
        while (*line == ' ' || *line == '\t') {
                line++;
        }
        if (*line != '=') {
                return 0;
        }
        *val = trim(line + 1);
        return 1;
}

static char *next_line(char **pp)
{
        char *s = *pp;
        char *e;

        if (s == NULL || *s == 0) {
                return NULL;
        }
        e = s;
        while (*e && *e != '\n' && *e != '\r') {
                e++;
        }
        if (*e == '\r' && e[1] == '\n') {
                *e = 0;
                *pp = e + 2;
        } else if (*e) {
                *e = 0;
                *pp = e + 1;
        } else {
                *pp = e;
        }
        return s;
}

/* NAME, USERNAME, PASSWORD, SERVER, SHARE. 1 when the share is mounted. */
static int share_from_cnf(char val[5][128])
{
        uint32_t ip;
        int rc;

        if (!name_ok(val[0]) || !share_ok(val[4])) {
                return 0;
        }
        if (resolve_host(val[3], &ip) < 0) {
                return 0;
        }
        /* Caller holds the lock. */
        rc = set_unc(ip, val[4]) ? IOERR(EINVAL) : smb_add_share(val[0], val[1], val[2], ip);
        return rc == 0;
}

static int apply_cnf(char *text)
{
        static const char *keys[5] = {
                "NAME", "USERNAME", "PASSWORD", "SERVER", "SHARE"
        };
        static const int maxn[5] = { 32, 32, 32, 128, 128 };
        static char val[5][128];
        char *p = text;
        char *line, *v;
        int state = 0, bad = 0, connected = 0;

        if ((unsigned char)text[0] == 0xef && strlen(text) >= 3 &&
            (unsigned char)text[1] == 0xbb && (unsigned char)text[2] == 0xbf) {
                p += 3;
        }
        while ((line = next_line(&p)) != NULL) {
                if (line_skip(line)) {
                        continue;
                }
                if (!key_is(line, keys[state], &v)) {
                        if (state != 0 && key_is(line, keys[0], &v)) {
                                state = 0;
                                bad = 0;
                        } else {
                                state = 0;
                                bad = 0;
                                continue;
                        }
                }
                if ((int)strlen(v) >= maxn[state]) {
                        bad = 1;
                } else {
                        memcpy(val[state], v, strlen(v) + 1);
                }
                if (++state < 5) {
                        continue;
                }
                if (!bad && share_from_cnf(val)) {
                        connected++;
                }
                state = 0;
                bad = 0;
        }
        return connected;
}

static int read_cnf(const char *path, char *buf, int cap)
{
        SceUID fd;
        int n = 0;

        fd = sceIoOpen(path, PSP_O_RDONLY, 0);
        if (fd < 0) {
                return -1;
        }
        while (n < cap) {
                int r = sceIoRead(fd, buf + n, cap - n);

                if (r < 0) {
                        sceIoClose(fd);
                        return -1;
                }
                if (r == 0) {
                        break;
                }
                n += r;
        }
        sceIoClose(fd);
        return n;
}

static void smb_load_config(void)
{
        static const char *paths[] = {
                "ms0:/SYS-CONF/SMB2.CNF",
                "ef0:/SYS-CONF/SMB2.CNF"
        };
        char *text;
        int i;

        text = malloc(SMB_CNF_MAX + 1);
        if (text == NULL) {
                return;
        }
        for (i = 0; i < 2; i++) {
                int n = read_cnf(paths[i], text, SMB_CNF_MAX);

                if (n < 0) {
                        continue;
                }
                text[n] = 0;
                smb_log("config ", 0, paths[i]);
                if (apply_cnf(text) > 0) {
                        break;
                }
        }
        free(text);
}

/* Caller holds the lock. Connects the shares in SMB2.CNF, if none are. */
static void smb_mount(void)
{
        if (shares == NULL) {
                smb_load_config();
        }
}

static int smb_devctl(PspIoDrvFileArg *f, const char *name, unsigned int cmd,
                      void *arg, int arglen, void *buf, int buflen)
{
        int rc = IOERR(EINVAL);

        kernel_enter();
        lock();
        if (cmd == SMB2_DEVCTL_CONNECT) {
                rc = smb_connect(arg);
        } else if (cmd == SMB2_DEVCTL_DISCONNECT_ALL) {
                rc = smb_disconnect_all();
        }
        unlock();
        kernel_leave();
        return rc;
}

static int smb_open(PspIoDrvFileArg *f, char *name, int flags, SceMode mode)
{
        struct usmb2_context *u;
        struct file *file;
        char *p;
        int rc = 0;

        kernel_enter();
        lock();
        u = lookup(name, path1, &p);
        if (u == NULL) {
                rc = IOERR(ENOENT);
                goto out;
        }
        file = calloc(1, sizeof(*file));
        if (file == NULL) {
                rc = IOERR(ENOMEM);
                goto out;
        }
        file->usmb2 = u;
        /* PSP_O_WRONLY or PSP_O_RDWR. usmb2_open(O_RDWR) creates the file if needed */
        if (flags & PSP_O_WRONLY) {
#if defined(USMB2_FEATURE_WRITE) && defined(USMB2_FEATURE_STAT) && defined(USMB2_FEATURE_UNLINK)
                uint8_t st[56];
                int exists;

                if (!(flags & PSP_O_CREAT) || (flags & PSP_O_EXCL)) {
                        exists = !usmb2_stat(u, p, st);
                        if (!exists && !(flags & PSP_O_CREAT)) {
                                rc = IOERR(ENOENT);
                        } else if (exists && (flags & PSP_O_EXCL)) {
                                rc = IOERR(EEXIST);
                        }
                }
                if (rc == 0 && (flags & PSP_O_TRUNC)) {
                        usmb2_unlink(u, p);
                }
                if (rc == 0) {
                        file->fid = usmb2_open(u, p, O_RDWR);
                }
#else
                rc = IOERR(EROFS);
#endif
        } else {
                file->fid = usmb2_open(u, p, O_RDONLY);
        }
        if (rc == 0 && file->fid == NULL) {
                rc = (flags & PSP_O_CREAT) ? IOERR(EIO) : IOERR(ENOENT);
        }
        if (rc == 0 && (flags & PSP_O_APPEND)) {
                int size = usmb2_size(u, file->fid);

                if (size < 0) {
                        rc = IOERR(EIO);
                } else {
                        file->offset = size;
                }
        }
        if (rc) {
                free(file->fid);
                free(file);
        } else {
                f->arg = file;
        }
 out:
        unlock();
        kernel_leave();
        return rc;
}

static int smb_close(PspIoDrvFileArg *f)
{
        struct file *file = f->arg;

        kernel_enter();
        lock();
        usmb2_close(file->usmb2, file->fid);
        unlock();
#ifdef USMB2_FEATURE_CLOSE
        free(file->fid);
#endif
        free(file);
        kernel_leave();
        return 0;
}

static int smb_rw(PspIoDrvFileArg *f, uint8_t *buf, int size, int write)
{
        struct file *file = f->arg;
        int32_t rc;
        int total = 0;

        lock();
        while (size > 0) {
                rc = size > MAX_IO ? MAX_IO : size;
                if (write) {
#ifdef USMB2_FEATURE_WRITE
                        rc = usmb2_pwrite(file->usmb2, file->fid, buf, rc, file->offset);
#else
                        rc = -1;
#endif
                } else {
                        rc = usmb2_pread(file->usmb2, file->fid, buf, rc, file->offset);
                }
                /* an NT status */
                if (rc < 0) {
                        if (total == 0 && rc != (int32_t)STATUS_END_OF_FILE) {
                                total = IOERR(EIO);
                        }
                        break;
                }
                if (rc == 0) {
                        break;
                }
                file->offset += rc;
                total += rc;
                buf += rc;
                size -= rc;
        }
        unlock();
        return total;
}

static int smb_read(PspIoDrvFileArg *f, char *data, int len)
{
        int rc;

        kernel_enter();
        rc = smb_rw(f, (uint8_t *)data, len, 0);
        kernel_leave();
        return rc;
}

static int smb_write(PspIoDrvFileArg *f, const char *data, int len)
{
        int rc;

        kernel_enter();
        rc = smb_rw(f, (uint8_t *)data, len, 1);
        kernel_leave();
        return rc;
}

static SceOff smb_lseek(PspIoDrvFileArg *f, SceOff offset, int whence)
{
        struct file *file = f->arg;
        SceOff rc;

        kernel_enter();
        if (whence == PSP_SEEK_CUR) {
                offset += file->offset;
        } else if (whence == PSP_SEEK_END) {
                int size;

                lock();
                size = usmb2_size(file->usmb2, file->fid);
                unlock();
                if (size < 0) {
                        rc = IOERR(EIO);
                        goto out;
                }
                offset += size;
        } else if (whence != PSP_SEEK_SET) {
                rc = IOERR(EINVAL);
                goto out;
        }
        if (offset < 0) {
                rc = IOERR(EINVAL);
                goto out;
        }
        file->offset = offset;
        rc = offset;
 out:
        kernel_leave();
        return rc;
}

static int smb_dopen(PspIoDrvFileArg *f, const char *name)
{
        struct usmb2_context *u;
        struct dir *dir;
        char *p;
        int rc = 0;

        kernel_enter();
        dir = calloc(1, sizeof(*dir));
        if (dir == NULL) {
                kernel_leave();
                return IOERR(ENOMEM);
        }
        lock();
        if (is_root(name)) {
                smb_mount();
                dir->share = shares;
        } else {
                u = lookup(name, path1, &p);
                if (u) {
                        dir->usmb2 = u;
                        dir->dh = usmb2_opendir(u, p);
                }
                if (dir->dh == NULL) {
                        rc = IOERR(ENOENT);
                }
        }
        unlock();
        if (rc) {
                free(dir);
        } else {
                f->arg = dir;
        }
        kernel_leave();
        return rc;
}

static int smb_dclose(PspIoDrvFileArg *f)
{
        struct dir *dir = f->arg;

        kernel_enter();
        if (dir->dh) {
                lock();
                usmb2_closedir(dir->usmb2, dir->dh);
                unlock();
#ifdef USMB2_FEATURE_CLOSE
                free(dir->dh);
#endif
        }
        free(dir);
        kernel_leave();
        return 0;
}

/*
 * A directory entry is [MS-FSCC] FileDirectoryInformation, with the name
 * as a nul-terminated string at 0x40
 */
static int smb_dread(PspIoDrvFileArg *f, SceIoDirent *de)
{
        struct dir *dir = f->arg;
        uint8_t *e;
        int rc;

        kernel_enter();
        if (dir->dh == NULL) {
                if (dir->share == NULL) {
                        rc = 0;
                        goto out;
                }
                memset(&de->d_stat, 0, sizeof(de->d_stat));
                de->d_stat.st_mode = FIO_S_IFDIR | FIO_S_IRWXU;
                de->d_stat.st_attr = FIO_SO_IFDIR;
                strcpy(de->d_name, dir->share->name);
                dir->share = dir->share->next;
                rc = 1;
                goto out;
        }

        lock();
        e = usmb2_readdir(dir->usmb2, dir->dh);
        unlock();
        if (e == NULL) {
                rc = 0;
                goto out;
        }
        fill_stat(&de->d_stat, &e[0x08], &e[0x28], e[0x38]);
        strncpy(de->d_name, (char *)&e[0x40], sizeof(de->d_name) - 1);
        de->d_name[sizeof(de->d_name) - 1] = 0;
        rc = 1;
 out:
        kernel_leave();
        return rc;
}

#ifdef USMB2_FEATURE_STAT
/* st is [MS-FSCC] FileNetworkOpenInformation */
static int smb_getstat(PspIoDrvFileArg *f, const char *name, SceIoStat *stat)
{
        struct usmb2_context *u;
        uint8_t st[56];
        char *p;
        int rc = IOERR(ENOENT);

        kernel_enter();
        if (is_root(name)) {
                memset(stat, 0, sizeof(*stat));
                stat->st_mode = FIO_S_IFDIR | FIO_S_IRWXU;
                stat->st_attr = FIO_SO_IFDIR;
                rc = 0;
                goto out;
        }
        lock();
        u = lookup(name, path1, &p);
        if (u && usmb2_stat(u, p, st) == 0) {
                fill_stat(stat, &st[0x00], &st[0x28], st[0x30]);
                rc = 0;
        }
        unlock();
 out:
        kernel_leave();
        return rc;
}
#else
#define smb_getstat smb_dummy
#endif

#ifdef USMB2_FEATURE_MKDIR
static int smb_mkdir(PspIoDrvFileArg *f, const char *name, SceMode mode)
{
        struct usmb2_context *u;
        char *p;
        int rc = IOERR(ENOENT);

        kernel_enter();
        lock();
        u = lookup(name, path1, &p);
        if (u) {
                rc = usmb2_mkdir(u, p) ? IOERR(EIO) : 0;
        }
        unlock();
        kernel_leave();
        return rc;
}
#else
#define smb_mkdir smb_dummy
#endif

#ifdef USMB2_FEATURE_UNLINK
static int smb_delete(const char *name, int is_dir)
{
        struct usmb2_context *u;
        char *p;
        int rc = IOERR(ENOENT);

        lock();
        u = lookup(name, path1, &p);
        if (u) {
                rc = (is_dir ? usmb2_rmdir(u, p) : usmb2_unlink(u, p)) ? IOERR(EIO) : 0;
        }
        unlock();
        return rc;
}

static int smb_remove(PspIoDrvFileArg *f, const char *name)
{
        int rc;

        kernel_enter();
        rc = smb_delete(name, 0);
        kernel_leave();
        return rc;
}

static int smb_rmdir(PspIoDrvFileArg *f, const char *name)
{
        int rc;

        kernel_enter();
        rc = smb_delete(name, 1);
        kernel_leave();
        return rc;
}
#else
#define smb_remove smb_dummy
#define smb_rmdir smb_dummy
#endif

#ifdef USMB2_FEATURE_RENAME
static int smb_rename(PspIoDrvFileArg *f, const char *oldname, const char *newname)
{
        struct usmb2_context *u, *u2;
        char *p, *p2;
        int rc = IOERR(ENOENT);

        kernel_enter();
        lock();
        u = lookup(oldname, path1, &p);
        u2 = lookup(newname, path2, &p2);
        if (u && u != u2) {
                rc = IOERR(EXDEV);
        } else if (u) {
                rc = usmb2_rename(u, p, p2) ? IOERR(EIO) : 0;
        }
        unlock();
        kernel_leave();
        return rc;
}
#else
#define smb_rename smb_dummy
#endif

static int smb_init(PspIoDrvArg *arg)
{
        return 0;
}

static int smb_exit(PspIoDrvArg *arg)
{
        return 0;
}

static PspIoDrvFuncs smb_funcs = {
        &smb_init,
        &smb_exit,
        &smb_open,
        &smb_close,
        &smb_read,
        &smb_write,
        &smb_lseek,
        (void *)&smb_dummy, /* ioctl */
        (void *)smb_remove,
        (void *)smb_mkdir,
        (void *)smb_rmdir,
        &smb_dopen,
        &smb_dclose,
        &smb_dread,
        (void *)smb_getstat,
        (void *)&smb_dummy, /* chstat */
        (void *)smb_rename,
        (void *)&smb_dummy, /* chdir */
        (void *)&smb_dummy, /* mount */
        (void *)&smb_dummy, /* umount */
        &smb_devctl,
        (void *)&smb_dummy  /* unk */
};

static PspIoDrv smb_drv = {
        "smb",
        0x10,
        0x800,
        "SMB2",
        &smb_funcs
};

int module_start(SceSize args, void *argp)
{
        SceUID fd;
        int rc;

        fd = sceIoOpen("ms0:/smb2fs.log", PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
        if (fd >= 0) {
                sceIoClose(fd);
        }
        sema = sceKernelCreateSema("smb2fs", 0, 1, 1, NULL);
        if (sema < 0 || psp_proxy_init() < 0) {
                smb_log("no semaphores ", (uint32_t)sema, NULL);
                return 1;
        }
        sceIoDelDrv(smb_drv.name);
        rc = sceIoAddDrv(&smb_drv);
        smb_log("sceIoAddDrv ", (uint32_t)rc, NULL);
        return rc < 0;
}

int module_stop(SceSize args, void *argp)
{
        sceIoDelDrv(smb_drv.name);
        lock();
        smb_disconnect_all();
        unlock();
        psp_proxy_exit();
        sceKernelDeleteSema(sema);
        return 0;
}
