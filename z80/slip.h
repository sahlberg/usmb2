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
/* SLIP  From RFC1055 */
#ifndef _SLIP_H_
#define _SLIP_H_

#include <stdint.h>

int slip_init(int baud_rate, int parity);
void send_packet(uint8_t *p, int len);
int recv_packet(uint8_t *p, int len, int to);

/* raw.c, the link layer on a Linux host instead of SLIP */
int raw_init(void);

/*
 * ps2smap.c, the link layer on the PS2 IOP, on Neutrino's smap.irx and
 * ministack.irx. ip, mask and gw are in host order.
 */
int ps2smap_init(uint32_t ip, uint32_t mask, uint32_t gw);
/*
 * Where our TCP port is, in network order: tcp->src_port, which
 * tcp_connect() changes when the server still has a connection on it, as
 * after an IOP reset. Other TCP packets are dropped.
 */
void ps2smap_set_port(const uint16_t *port);
/*
 * Where the stack's IP packets are best built: in the frame that goes out,
 * after the ethernet header, so that send_packet() does not copy them. It has
 * room for 1500 bytes, and is 2 bytes off a word boundary.
 */
uint8_t *ps2smap_pkt_buffer(void);
#ifdef USMB2_FEATURE_DIRECT_READ
/*
 * Hands the payload of the connection's segments to sink(), in sequence, from
 * the receive callback, until sink() returns 1 (done) or -1 (failed). Start
 * it before sending the request, with the window the request opens. dst(len)
 * says where the next len bytes go, if all of them go to one place, or NULL:
 * a segment whose payload can go there by DMA does, and sink() gets NULL for
 * it. Windows advertised later keep their edge in line with the first one.
 * ps2smap_stream_wait() waits for the end, and returns 0 if sink() said done,
 * -1 on failure or after a second without any progress.
 */
#ifndef STREAM_WINDOW
#define STREAM_WINDOW 8192
#endif
struct tcp_context;
void ps2smap_stream_start(struct tcp_context *tcp, int (*sink)(const uint8_t *p, int len),
                          uint8_t *(*dst)(int len), int window);
int ps2smap_stream_wait(void);
#endif
#ifdef USMB2_STATS
/* Timings on the IOP, in system clock ticks (36.864 MHz) */
struct usmb2_stats {
        uint32_t sent, first, done, wake;  /* of the current READ */
        uint32_t segs, ooo, cb, copy, ack; /* totals */
        uint32_t direct;                   /* segments that went by DMA */
};
extern struct usmb2_stats usmb2_stats;
uint32_t usmb2_now(void);
#endif

#endif /*_SLIP_H_ */
