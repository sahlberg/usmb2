/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * The socket proxy between smb2fs.prx and smb2net.prx.
 *
 * sceNetInet and sceNetResolver are user libraries. A kernel module cannot
 * import them, and calling their code from kernel mode does not work. So
 * smb2fs.prx, the kernel module behind smb0:, does none of the socket calls
 * itself. smb2net.prx, a user module, runs a thread that loops in
 * smb2fsProxyWait(): it gets one socket call at a time from smb2fs.prx,
 * makes it, and hands the result back with the next smb2fsProxyWait().
 */
#ifndef PSP_PROXY_H
#define PSP_PROXY_H

#define SMB2FS_OP_SOCKET  1     /* result is the socket */
#define SMB2FS_OP_CONNECT 2     /* buf is a struct sockaddr_in, len bytes */
#define SMB2FS_OP_SEND    3
#define SMB2FS_OP_RECV    4
#define SMB2FS_OP_CLOSE   5
#define SMB2FS_OP_RESOLVE 6     /* buf is a host name, result is the IPv4 address */

/* The buffer that smb2net.prx lends for data in kernel memory */
#define SMB2FS_BOUNCE_SIZE 8192

struct smb2fs_op {
        /* Filled in by smb2fs.prx */
        int op;
        int fd;
        void *buf;      /* always in user memory */
        int len;
        /* Filled in by smb2net.prx, for the op above */
        int result;
        int err;        /* sceNetInetGetErrno() when result < 0 */
        /* Filled in by smb2net.prx once */
        void *bounce;   /* SMB2FS_BOUNCE_SIZE bytes */
};

/*
 * Hands back result and err for the op in *op, if op->op is not 0, then
 * waits for the next op and writes it to *op.
 * Returns 0, or < 0 when the thread should end.
 */
int smb2fsProxyWait(struct smb2fs_op *op);

/* Ends smb2fsProxyWait() and fails every socket call from now on */
int smb2fsProxyStop(void);

#endif
