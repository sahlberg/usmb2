/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
 * Copyright 2026 Ronnie Sahlberg <ronniesahlberg@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files
 * (the “Software”), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge,
 * publish, distribute, sublicense, and/or sell copies of the Software,
 * and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 * HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */
/*
 * The link layer of the tiny stack on the PS2 IOP, on Neutrino's smap.irx and
 * ministack.irx, in place of SLIP: the stack's IP packets go out as
 * ethernet frames through smap_transmit(), and ministack hands us the TCP
 * packets that come in.
 *
 * ministack has no routing, so we pick the gateway for servers outside our
 * subnet ourselves, and ask ministack's ARP for its MAC address.
 */
#include <errno.h>
#include <stdint.h>
#include <sysclib.h>
#include <thbase.h>
#include <thevent.h>

#include "smap.h"
#include "mstack.h"
#include "ip.h"
#include "tcp.h"
#include "slip.h"

/* recv_packet() waits for "to" ticks of 1/RS232_TPS seconds, as for SLIP */
#ifndef RS232_TPS
#define RS232_TPS 100
#endif

#define ETH_HDR    14
#define FRAME_SIZE 1516 /* a 1514 byte frame, rounded up to 4 */

/*
 * Frames are copied out of the SMAP FIFO in the receive callback, which runs
 * in the smap driver's thread, as the FIFO moves on when it returns. Four, as
 * the answer to a request can be three segments back to back: an ACK of the
 * request and the two segments of a 2 kbyte READ's reply, which the
 * reassembly window allows. With USMB2_FEATURE_DIRECT_READ no READ data
 * passes through them, and every other reply is one segment, in a window
 * that opens after the request's ACK: two do.
 */
#ifndef RX_SLOTS
#ifdef USMB2_FEATURE_DIRECT_READ
#define RX_SLOTS 2
#else
#define RX_SLOTS 4
#endif
#endif
static struct {
        uint16_t len; /* of the IP packet */
        uint8_t frame[FRAME_SIZE] __attribute__((aligned(4)));
} rx[RX_SLOTS];
/*
 * Indexes count modulo 2 * RX_SLOTS, so that all slots can be in use:
 * empty when they are equal, full when they are RX_SLOTS apart.
 */
static volatile int rx_head, rx_tail;
#define RX_NEXT(i) (((i) + 1) % (2 * RX_SLOTS))
#define RX_SLOT(i) (rx[(i) % RX_SLOTS])

/* smap_transmit() copies whole words, so the frame has to be in one piece */
static uint8_t tx[FRAME_SIZE] __attribute__((aligned(4)));

#define EF_RX      1
#define EF_TIMEOUT 2
static int evf = -1;

static uint32_t my_ip, my_mask, my_gw; /* host order */
static const uint16_t *my_port;        /* network order */

static unsigned int timeout_cb(void *arg);
static void wait_rx(int usec);

#ifdef USMB2_FEATURE_DIRECT_READ
/*
 * A stream: while one runs, the receive callback takes every TCP segment of
 * the connection itself instead of queueing it. It hands the payload that
 * comes next in sequence to the sink and ACKs every other segment, with a
 * window of STREAM_WINDOW bytes. Nothing waits in the two slots, so the server can
 * have a whole window of segments in flight: they wait in the SMAP's own
 * 16 kbyte receive buffer until the callback gets to them. The slot at
 * rx_head is free, and is where a frame goes on its way to the sink.
 *
 * In the SMAP's buffer the payload starts 54 bytes into the frame, 2 bytes
 * off a word boundary, and the DMA out of it moves whole words. So the
 * payload can only go straight to where it belongs by DMA when that is 2
 * bytes off a word boundary too. The caller arranges that for full segments
 * (see usmb2.c's direct_read()); every window edge advertised is in line
 * with the first, so a server that cuts a segment short at the window's
 * edge does not put the ones after it out of line.
 */
#define TCP_RST 0x04
#define TCP_ACK 0x10
static tcp_context_t *stream_tcp;
static int (*stream_sink)(const uint8_t *p, int len);
static uint8_t *(*stream_dst)(int len);
static uint32_t stream_edge; /* of the window we advertised last */
/* 0 no stream, 1 running, 2 finished, -1 failed */
static volatile int stream_state;
static volatile uint32_t stream_bytes;
static int stream_segs;

static uint32_t get32(const uint8_t *p)
{
        return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static void stream_end(int state)
{
        stream_state = state;
        SetEventFlag(evf, EF_RX);
}

#ifdef USMB2_STATS
struct usmb2_stats usmb2_stats;

uint32_t usmb2_now(void)
{
        iop_sys_clock_t c;

        GetSystemTime(&c);
        return c.lo;
}
#define ST(x) x
#else
#define ST(x)
#endif

/* An ACK with the window open to STREAM_WINDOW, its edge in line with the first */
static void stream_ack(tcp_context_t *tcp)
{
        uint32_t edge = tcp->ack + STREAM_WINDOW;

        edge += (stream_edge - edge) & 3;
        stream_edge = edge;
        tcp_send(tcp, 0, NULL, edge - tcp->ack);
}

/*
 * f is the frame, of which the first 56 bytes are read: the headers and,
 * without IP or TCP options, the first 2 bytes of the payload. The rest is
 * still in the SMAP's buffer.
 */
static void stream_rx(uint8_t *f, int len)
{
        tcp_context_t *tcp = stream_tcp;
        const uint8_t *ip = &f[ETH_HDR];
        const uint8_t *th = ip + (ip[0] & 0x0f) * 4;
        uint8_t *dst;
        int n, off, rc;
        uint32_t ack;
        ST(uint32_t t0 = usmb2_now(); uint32_t t1;)

        n = len - (th - ip) - (th[12] >> 4) * 4;
        if (n < 0) {
                return;
        }
        if (th[13] & TCP_RST) {
                stream_end(-1);
                return;
        }
        ack = get32(&th[8]);
        if ((th[13] & TCP_ACK) && tcp->seq < ack) {
                tcp->seq = ack;
        }
        if (n == 0) {
                return;
        }
        /*
         * Only what comes next is ours. A segment that starts before it,
         * a retransmission, may still carry some of it at the end.
         */
        off = tcp->ack - get32(&th[4]);
        if (off < 0 || off >= n) {
                ST(usmb2_stats.ooo++;)
                stream_ack(tcp);
                return;
        }
        ST(if (!usmb2_stats.first) usmb2_stats.first = t0;)
        if (off == 0 && !(n & 1) && th == &ip[20] && th[12] == 0x50 &&
            (dst = stream_dst(n)) != NULL && ((uintptr_t)dst & 3) == 2) {
                /*
                 * Its first 2 bytes are read, the words after them go by
                 * DMA, and the last 2 bytes, if any, from one more word:
                 * smap_fifo_read() would read them as a halfword.
                 */
                uint32_t w, m = (n - 2) & ~3;

                dst[0] = f[54];
                dst[1] = f[55];
                smap_fifo_read(56, dst + 2, m);
                if (n - 2 != (int)m) {
                        smap_fifo_read(56 + m, &w, 4);
                        dst[2 + m] = w;
                        dst[3 + m] = w >> 8;
                }
                rc = stream_sink(NULL, n);
                ST(usmb2_stats.direct++;)
        } else {
                if (ETH_HDR + len > 56) {
                        smap_fifo_read(56, &f[56], ((ETH_HDR + len + 3) & ~3) - 56);
                }
                n -= off;
                rc = stream_sink(&th[(th[12] >> 4) * 4 + off], n);
        }
        ST(t1 = usmb2_now(); usmb2_stats.copy += t1 - t0; usmb2_stats.segs++;)
        tcp->ack += n;
        stream_bytes += n;
        if (rc) {
                /* All there: ACK it and close the window again */
                tcp_send(tcp, 0, NULL, 0);
                ST(usmb2_stats.done = usmb2_now(); usmb2_stats.ack += usmb2_stats.done - t1; usmb2_stats.cb += usmb2_stats.done - t0;)
                stream_end(rc > 0 ? 2 : -1);
                return;
        }
        /*
         * Every other segment, as the window leaves the server room
         * meanwhile, unless it does not leave room for a full segment
         */
        if ((++stream_segs & 1) && stream_edge - tcp->ack >= tcp->ip.pkt_size - 40U) {
                ST(usmb2_stats.cb += t1 - t0;)
                return;
        }
        stream_ack(tcp);
        ST({ uint32_t t2 = usmb2_now(); usmb2_stats.ack += t2 - t1; usmb2_stats.cb += t2 - t0; })
}

void ps2smap_stream_start(tcp_context_t *tcp, int (*sink)(const uint8_t *p, int len),
                          uint8_t *(*dst)(int len), int window)
{
        stream_tcp = tcp;
        stream_sink = sink;
        stream_dst = dst;
        stream_edge = tcp->ack + window;
        stream_bytes = 0;
        stream_segs = 0;
        stream_state = 1;
        /* Whatever is still queued is stale, and its slot is needed */
        rx_tail = rx_head;
}

int ps2smap_stream_wait(void)
{
        uint32_t seen;
        int rc;

        /* Give up when a second goes by without anything new */
        do {
                seen = stream_bytes;
                ClearEventFlag(evf, 0);
                if (stream_state != 1) {
                        break;
                }
                wait_rx(1000000);
        } while (stream_state == 1 && stream_bytes != seen);
        rc = stream_state == 2 ? 0 : -1;
        stream_state = 0;
        return rc;
}
#endif /* USMB2_FEATURE_DIRECT_READ */

static int rx_tcp(const uint8_t *hdr, uint16_t hdr_len)
{
        int ihl;
        uint16_t len;

        ihl = (hdr[ETH_HDR] & 0x0f) * 4;
        if (hdr_len < ETH_HDR + ihl + 4) {
                return -1;
        }
        /* Only the destination port: the stack checks the rest */
        if (memcmp(&hdr[ETH_HDR + ihl + 2], my_port, 2)) {
                return -1;
        }
        len = (hdr[ETH_HDR + 2] << 8) | hdr[ETH_HDR + 3];
#ifdef USMB2_FEATURE_DIRECT_READ
        if (stream_state == 1 && len <= FRAME_SIZE - ETH_HDR) {
                /* An ethernet frame is at least 60 bytes */
                smap_fifo_read(0, RX_SLOT(rx_head).frame, 56);
                stream_rx(RX_SLOT(rx_head).frame, len);
                return -1;
        }
#endif
        if (len > FRAME_SIZE - ETH_HDR ||
            (rx_head - rx_tail + 2 * RX_SLOTS) % (2 * RX_SLOTS) == RX_SLOTS) {
                return -1; /* full: TCP resends it */
        }
        smap_fifo_read(0, RX_SLOT(rx_head).frame, (ETH_HDR + len + 3) & ~3);
        RX_SLOT(rx_head).len = len;
        rx_head = RX_NEXT(rx_head);
        SetEventFlag(evf, EF_RX);
        /* -1 lets the driver skip to the end of the frame */
        return -1;
}

int ps2smap_init(uint32_t ip, uint32_t mask, uint32_t gw)
{
        iop_event_t ev = { 0, 0, 0 };

        my_ip = ip;
        my_mask = mask;
        my_gw = gw;
        if (evf < 0) {
                evf = CreateEventFlag(&ev);
                if (evf < 0) {
                        return -1;
                }
        }
        ip_set_tcp_handler(rx_tcp);
        return 0;
}

void ps2smap_set_port(const uint16_t *port)
{
        my_port = port;
        rx_head = rx_tail = 0;
}

uint8_t *ps2smap_pkt_buffer(void)
{
        return &tx[ETH_HDR];
}

void send_packet(uint8_t *p, int len)
{
        uint32_t dst;

        if (len > FRAME_SIZE - ETH_HDR) {
                return;
        }
        dst = (p[16] << 24) | (p[17] << 16) | (p[18] << 8) | p[19];
        if ((dst ^ my_ip) & my_mask) {
                dst = my_gw;
        }
        if (arp_resolve(dst, tx)) {
                return;
        }
        SMAPGetMACAddress(&tx[6]);
        tx[12] = 0x08;
        tx[13] = 0x00;
        if (p != &tx[ETH_HDR]) {
                memcpy(&tx[ETH_HDR], p, len);
        }
        smap_transmit(tx, ETH_HDR + len, NULL, 0);
}

static unsigned int timeout_cb(void *arg)
{
        iSetEventFlag(evf, EF_TIMEOUT);
        return 0;
}

/* Waits until a frame comes in, or usec microseconds go by */
static void wait_rx(int usec)
{
        iop_sys_clock_t clock;
        u32 bits;

        USec2SysClock(usec, &clock);
        SetAlarm(&clock, timeout_cb, NULL);
        WaitEventFlag(evf, EF_RX | EF_TIMEOUT, WEF_OR, &bits);
        CancelAlarm(timeout_cb, NULL);
}

int recv_packet(uint8_t *p, int len, int to)
{
        if (rx_tail == rx_head) {
                if (to <= 0) {
                        return -EAGAIN;
                }
                /* The queue is the truth, the flag only wakes us up */
                ClearEventFlag(evf, 0);
                if (rx_tail == rx_head) {
                        wait_rx(to * (1000000 / RS232_TPS));
                }
                if (rx_tail == rx_head) {
                        return -EAGAIN;
                }
        }
        if (len > RX_SLOT(rx_tail).len) {
                len = RX_SLOT(rx_tail).len;
        }
        memcpy(p, &RX_SLOT(rx_tail).frame[ETH_HDR], len);
        rx_tail = RX_NEXT(rx_tail);
        return len;
}
