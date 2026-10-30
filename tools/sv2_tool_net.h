/*
 *
 * sv2.cc
 * Stratum V2 in C for DATUM Gateway and the Bitaxe
 *
 * ---
 *
 * Copyright (c) 2026 Vincenzo Palazzo and contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

#ifndef _SV2_TOOL_NET_H_
#define _SV2_TOOL_NET_H_

#include "sv2_noise.h"

// Blocking TCP plumbing for the simulators.  A DATUM integration uses the
// gateway's own epoll thread pool instead; nothing here is meant for that.

#define SV2_TOOL_MAX_FRAME (6 + 200000)

typedef struct {
	int fd;
	T_SV2_NOISE noise;
	unsigned char rx[SV2_TOOL_MAX_FRAME + 4096];
	uint32_t rx_len;
	unsigned char tx[SV2_TOOL_MAX_FRAME + 4096];
	unsigned char frame[SV2_TOOL_MAX_FRAME];
	// frames queued by sv2_tool_cork(), written together by sv2_tool_uncork()
	unsigned char batch[65536];
	uint32_t batch_len;
	bool corked;
} T_SV2_TOOL_CONN;

int sv2_tool_listen(const char *addr, uint16_t port);
int sv2_tool_accept(int listen_fd);
int sv2_tool_connect(const char *host, uint16_t port);
// When set, sv2_tool_connect() asks for this receive buffer size before
// connecting, so the peer's sends back up once the tool stops reading.
extern int sv2_tool_connect_rcvbuf;
int sv2_tool_read_exact(int fd, unsigned char *buf, size_t len);
int sv2_tool_write_all(int fd, const unsigned char *buf, size_t len);

// Run the handshake over conn->fd.  The noise struct must already be
// initialised for the right role.
int sv2_tool_handshake_responder(T_SV2_TOOL_CONN *c, uint32_t now);
int sv2_tool_handshake_initiator(T_SV2_TOOL_CONN *c, uint32_t now);

// Encrypt and send one plaintext frame
int sv2_tool_send_frame(T_SV2_TOOL_CONN *c, const unsigned char *frame, uint32_t len);
// Between these, sv2_tool_send_frame() queues frames and sv2_tool_uncork()
// writes them in one write(): what a proxy's burst of channel opens looks
// like to the server, one read with all of them in it.  A frame that does
// not fit the queue flushes it first.
void sv2_tool_cork(T_SV2_TOOL_CONN *c);
int sv2_tool_uncork(T_SV2_TOOL_CONN *c);

// Block until one plaintext frame is available in c->frame; returns its
// length or a negative error (SV2_ERR_TRUNCATED on EOF).
int sv2_tool_recv_frame(T_SV2_TOOL_CONN *c);

// The next frame if one is already buffered, without reading the socket:
// its length, SV2_NEED_MORE if none is complete, or a negative error.  A
// caller that polls the socket must drain these first, since poll() does
// not see bytes that were read with an earlier frame.
int sv2_tool_buffered_frame(T_SV2_TOOL_CONN *c);

uint32_t sv2_tool_now(void);
void sv2_tool_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
