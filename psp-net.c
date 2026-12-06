/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * smb2net.prx: the user half of smb0:, see psp-proxy.h.
 * Load it after smb2fs.prx and after sceNetInetInit(). It makes the socket
 * calls for smb2fs.prx on a user thread, where sceNetInet works.
 */
#include <pspkernel.h>
#include <errno.h>
#include <pspnet_inet.h>
#include <pspnet_resolver.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include "psp-proxy.h"

PSP_MODULE_INFO("smb2net", PSP_MODULE_USER, 1, 1);

static struct smb2fs_op op;
static unsigned char bounce[SMB2FS_BOUNCE_SIZE] __attribute__((aligned(64)));
static SceUID thid = -1;

static int resolve(const char *host)
{
        static char buf[1024];
        struct in_addr addr;
        int rid, rc;

        /* An error if the caller has already done it, which is fine */
        sceNetResolverInit();
        if (sceNetResolverCreate(&rid, buf, sizeof(buf)) < 0) {
                return -1;
        }
        rc = sceNetResolverStartNtoA(rid, host, &addr, 2, 3);
        sceNetResolverDelete(rid);
        return rc < 0 ? -1 : (int)addr.s_addr;
}

/* A server that is not there costs this long, not the minute or more of TCP */
#define CONNECT_TIMEOUT 5

static int connect_timeout(void)
{
        SceNetInetTimeval tv = { CONNECT_TIMEOUT, 0 };
        fd_set wfds;
        int on = 1, off = 0, err = 0;
        socklen_t len = sizeof(err);
        int rc;

        sceNetInetSetsockopt(op.fd, SOL_SOCKET, SO_NONBLOCK, &on, sizeof(on));
        rc = sceNetInetConnect(op.fd, op.buf, op.len);
        if (rc < 0 && sceNetInetGetErrno() == EINPROGRESS) {
                FD_ZERO(&wfds);
                FD_SET(op.fd, &wfds);
                rc = sceNetInetSelect(op.fd + 1, NULL, &wfds, NULL, &tv);
                if (rc == 0) {
                        err = ETIMEDOUT;
                } else if (rc > 0 &&
                           sceNetInetGetsockopt(op.fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
                        err = sceNetInetGetErrno();
                } else if (rc < 0) {
                        err = sceNetInetGetErrno();
                }
                rc = err ? -1 : 0;
        } else if (rc < 0) {
                err = sceNetInetGetErrno();
        }
        sceNetInetSetsockopt(op.fd, SOL_SOCKET, SO_NONBLOCK, &off, sizeof(off));
        op.err = err;
        return rc;
}

/* Makes the call in op, sets op.result and op.err */
static void run(void)
{
        int one = 1;
        int rc = -1;

        op.err = 0;
        switch (op.op) {
        case SMB2FS_OP_SOCKET:
                rc = sceNetInetSocket(AF_INET, SOCK_STREAM, 0);
                /* usmb2 writes the header and the data of a request apart */
                if (rc >= 0) {
                        sceNetInetSetsockopt(rc, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                }
                break;
        case SMB2FS_OP_CONNECT:
                op.result = connect_timeout();
                return;
        case SMB2FS_OP_SEND:
                rc = sceNetInetSend(op.fd, op.buf, op.len, 0);
                break;
        case SMB2FS_OP_RECV:
                rc = sceNetInetRecv(op.fd, op.buf, op.len, 0);
                break;
        case SMB2FS_OP_CLOSE:
                rc = sceNetInetClose(op.fd);
                break;
        case SMB2FS_OP_RESOLVE:
                op.result = resolve(op.buf);
                return;
        }
        op.result = rc;
        if (rc < 0) {
                op.err = sceNetInetGetErrno();
        }
}

static int serve(SceSize args, void *argp)
{
        op.op = 0;
        op.bounce = bounce;
        while (smb2fsProxyWait(&op) >= 0) {
                run();
        }
        return 0;
}

int module_start(SceSize args, void *argp)
{
        thid = sceKernelCreateThread("smb2net", serve, 0x18, 0x4000, 0, NULL);
        if (thid < 0) {
                return 1;
        }
        sceKernelStartThread(thid, 0, NULL);
        return 0;
}

int module_stop(SceSize args, void *argp)
{
        smb2fsProxyStop();
        if (thid >= 0) {
                SceUInt timeout = 1000000;

                if (sceKernelWaitThreadEnd(thid, &timeout) < 0) {
                        sceKernelTerminateThread(thid);
                }
                sceKernelDeleteThread(thid);
        }
        return 0;
}
