/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * smb2fs.prx: kernel heap for usmb2, and the kernel half of the socket
 * proxy, see psp-proxy.h.
 */
#include <pspkernel.h>
#include <pspsdk.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include "psp-compat.h"
#include "psp-proxy.h"

/*
 * SysclibForKernel has memcpy and friends, not malloc.
 * The block id is stored in front of the returned pointer.
 */
void *malloc(size_t size)
{
        SceUID uid;
        uintptr_t u;

        /* +4 for the id, +7 so the pointer can be aligned to 8 */
        uid = sceKernelAllocPartitionMemory(PSP_MEMORY_PARTITION_KERNEL,
                                            "smb2fs", PSP_SMEM_Low,
                                            size + sizeof(SceUID) + 7, NULL);
        if (uid < 0) {
                return NULL;
        }
        u = (uintptr_t)sceKernelGetBlockHeadAddr(uid) + sizeof(SceUID);
        u = (u + 7) & ~(uintptr_t)7;
        ((SceUID *)u)[-1] = uid;
        return (void *)u;
}

void free(void *ptr)
{
        if (ptr == NULL) {
                return;
        }
        sceKernelFreePartitionMemory(((SceUID *)ptr)[-1]);
}

void *calloc(size_t nmemb, size_t size)
{
        size_t s = nmemb * size;
        void *ptr;

        ptr = malloc(s);
        if (ptr != NULL) {
                memset(ptr, 0, s);
        }
        return ptr;
}

/*
 * The proxy. One op at a time: the caller of proxy() holds proxy_lock
 * until the result is back.
 */
static SceUID proxy_lock = -1, req_sema = -1, done_sema = -1;
static volatile int serving, stopped;
static unsigned char *bounce;   /* in smb2net.prx */
static struct {
        int op, fd, len;
        void *buf;              /* what smb2net.prx sees */
        void *kbuf;             /* where a RECV through bounce goes */
        int pending;
        int result, err;
} req;
static int last_errno, last_op;

/* Whether user mode can reach len bytes at p: user RAM, not kernel memory */
static int user_mem(const void *p, unsigned len)
{
        uintptr_t a = (uintptr_t)p;

        return a >= 0x08800000 && a < 0x0c000000 && len <= 0x0c000000 - a;
}

int psp_proxy_init(void)
{
        proxy_lock = sceKernelCreateSema("smb2fs_proxy", 0, 1, 1, NULL);
        req_sema = sceKernelCreateSema("smb2fs_req", 0, 0, 1, NULL);
        done_sema = sceKernelCreateSema("smb2fs_done", 0, 0, 1, NULL);
        if (proxy_lock < 0 || req_sema < 0 || done_sema < 0) {
                return -1;
        }
        return 0;
}

void psp_proxy_exit(void)
{
        smb2fsProxyStop();
        sceKernelDeleteSema(proxy_lock);
        sceKernelDeleteSema(req_sema);
        sceKernelDeleteSema(done_sema);
}

static void finish(int result, int err)
{
        if (!req.pending) {
                return;
        }
        if (req.kbuf != NULL && result > 0) {
                memcpy(req.kbuf, bounce, result);
        }
        req.result = result;
        req.err = err;
        req.pending = 0;
        sceKernelSignalSema(done_sema, 1);
}

/* A syscall, for the thread in smb2net.prx */
int smb2fsProxyWait(struct smb2fs_op *op)
{
        unsigned int k1 = pspSdkSetK1(0);
        int rc = -1;

        if (stopped || !user_mem(op, sizeof(*op))) {
                goto out;
        }
        if (op->op != 0) {
                finish(op->result, op->err);
        }
        if (bounce == NULL) {
                if (!user_mem(op->bounce, SMB2FS_BOUNCE_SIZE)) {
                        goto out;
                }
                bounce = op->bounce;
        }
        serving = 1;
        if (sceKernelWaitSema(req_sema, 1, NULL) < 0 || stopped) {
                goto out;
        }
        op->op = req.op;
        op->fd = req.fd;
        op->buf = req.buf;
        op->len = req.len;
        rc = 0;
 out:
        pspSdkSetK1(k1);
        return rc;
}

/* A syscall, for module_stop of smb2net.prx */
int smb2fsProxyStop(void)
{
        unsigned int k1 = pspSdkSetK1(0);

        stopped = 1;
        serving = 0;
        finish(-1, ENETDOWN);
        sceKernelSignalSema(req_sema, 1);
        pspSdkSetK1(k1);
        return 0;
}

int psp_sock_ready(void)
{
        int i;

        /* smb2net.prx may have been loaded just now */
        for (i = 0; i < 20 && !serving && !stopped; i++) {
                sceKernelDelayThread(100000);
        }
        return serving && !stopped;
}

static int proxy(int op, int fd, void *buf, int len)
{
        int rc;

        sceKernelWaitSema(proxy_lock, 1, NULL);
        if (!psp_sock_ready()) {
                last_errno = ENETDOWN;
                sceKernelSignalSema(proxy_lock, 1);
                return -1;
        }
        req.op = op;
        req.fd = fd;
        req.buf = buf;
        req.len = len;
        req.kbuf = NULL;
        /* Kernel memory goes through bounce, a part of it at a time */
        if (buf != NULL && !user_mem(buf, len)) {
                if (len > SMB2FS_BOUNCE_SIZE) {
                        req.len = len = SMB2FS_BOUNCE_SIZE;
                }
                if (op == SMB2FS_OP_RECV) {
                        req.kbuf = buf;
                } else {
                        memcpy(bounce, buf, len);
                }
                req.buf = bounce;
        }
        req.pending = 1;
        sceKernelSignalSema(req_sema, 1);
        sceKernelWaitSema(done_sema, 1, NULL);
        rc = req.result;
        if (rc < 0) {
                last_errno = req.err;
                last_op = op;
        }
        sceKernelSignalSema(proxy_lock, 1);
        return rc;
}

int psp_sock_socket(void)
{
        return proxy(SMB2FS_OP_SOCKET, -1, NULL, 0);
}

int psp_sock_connect(int fd, const void *addr, int len)
{
        unsigned char sa[16];

        /* usmb2 leaves sin_zero as it was on the stack */
        if (len != sizeof(sa)) {
                last_errno = EINVAL;
                return -1;
        }
        memcpy(sa, addr, 8);
        memset(&sa[8], 0, 8);
        return proxy(SMB2FS_OP_CONNECT, fd, sa, len) < 0 ? -1 : 0;
}

int psp_sock_send(int fd, const void *buf, int len)
{
        return proxy(SMB2FS_OP_SEND, fd, (void *)buf, len);
}

int psp_sock_recv(int fd, void *buf, int len)
{
        return proxy(SMB2FS_OP_RECV, fd, buf, len);
}

int psp_sock_close(int fd)
{
        return proxy(SMB2FS_OP_CLOSE, fd, NULL, 0);
}

int psp_sock_resolve(const char *host, uint32_t *ip)
{
        int rc;

        rc = proxy(SMB2FS_OP_RESOLVE, -1, (void *)host, strlen(host) + 1);
        if (rc == -1) {
                return -1;
        }
        *ip = (uint32_t)rc;
        return 0;
}

int psp_sock_errno(void)
{
        return last_errno;
}

int psp_sock_failed_op(void)
{
        return last_op;
}
