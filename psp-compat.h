/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
#ifndef PSP_COMPAT_H
#define PSP_COMPAT_H

#include <stddef.h>
#include <stdint.h>

/* The PSP is little-endian, so these are copies. */
#undef htole16
#undef le16toh
#undef htole32
#undef le32toh
#undef htole64
#undef le64toh
#define htole16(x) ((uint16_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define htole64(x) ((uint64_t)(x))
#define le64toh(x) ((uint64_t)(x))

#undef htons
#undef ntohs
#undef htonl
#undef ntohl
#define htons(x) ((uint16_t)((((uint16_t)(x) & 0xff) << 8) | (((uint16_t)(x) >> 8) & 0xff)))
#define ntohs(x) htons(x)
#define htonl(x) ((uint32_t)((((uint32_t)(x) & 0xff) << 24) | (((uint32_t)(x) & 0xff00) << 8) | \
                             (((uint32_t)(x) >> 8) & 0xff00) | (((uint32_t)(x) >> 24) & 0xff)))
#define ntohl(x) htonl(x)

#ifndef O_DIRECTORY
#define O_DIRECTORY 0x200000
#endif

/* newlib's toupper() needs _ctype_, which a kernel prx does not link.
 * A function, so toupper(*p++) only increments once. */
static inline int psp_toupper(int c)
{
        if ((unsigned)c - 'a' <= (unsigned)('z' - 'a')) {
                return c - 'a' + 'A';
        }
        return c;
}
#undef toupper
#define toupper(c) psp_toupper(c)

void *malloc(size_t size);
void free(void *ptr);
void *calloc(size_t nmemb, size_t size);

/* Socket calls, made by smb2net.prx. See psp-proxy.h. */
int psp_proxy_init(void);
void psp_proxy_exit(void);
int psp_sock_socket(void);
int psp_sock_connect(int fd, const void *addr, int len);
int psp_sock_send(int fd, const void *buf, int len);
int psp_sock_recv(int fd, void *buf, int len);
int psp_sock_close(int fd);
/* 0 and *ip set, first octet in the low byte, or -1 */
int psp_sock_resolve(const char *host, uint32_t *ip);
/* sceNetInetGetErrno() of the last call that failed */
int psp_sock_errno(void);
/* The SMB2FS_OP_ of that call */
int psp_sock_failed_op(void);
/* Whether smb2net.prx is serving. Waits up to 2 s for it to start. */
int psp_sock_ready(void);

#endif
