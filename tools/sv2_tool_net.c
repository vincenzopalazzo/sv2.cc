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

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "sv2_tool_net.h"

uint32_t sv2_tool_now(void) {
	return (uint32_t)time(NULL);
}

void sv2_tool_log(const char *fmt, ...) {
	va_list ap;
	struct timespec ts;
	struct tm tm;
	char stamp[32];
	clock_gettime(CLOCK_REALTIME, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	strftime(stamp, sizeof(stamp), "%H:%M:%S", &tm);
	fprintf(stdout, "%s.%03ld ", stamp, ts.tv_nsec / 1000000L);
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	fflush(stdout);
}

int sv2_tool_listen(const char *addr, uint16_t port) {
	struct sockaddr_in sa;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	if (fd < 0) return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
		close(fd);
		return -1;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int sv2_tool_accept(int listen_fd) {
	int fd = accept(listen_fd, NULL, NULL);
	int one = 1;
	if (fd >= 0) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

int sv2_tool_connect_rcvbuf = 0;

int sv2_tool_connect(const char *host, uint16_t port) {
	struct addrinfo hints, *res, *p;
	char portstr[8];
	int fd = -1;
	int one = 1;
	
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
	if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
	for (p = res; p; p = p->ai_next) {
		fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
		if (fd < 0) continue;
		// before connect, so the window the peer is told is this small too
		if (sv2_tool_connect_rcvbuf > 0) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sv2_tool_connect_rcvbuf, sizeof(sv2_tool_connect_rcvbuf));
		if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd >= 0) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

int sv2_tool_read_exact(int fd, unsigned char *buf, size_t len) {
	size_t got = 0;
	while (got < len) {
		ssize_t n = read(fd, buf + got, len - got);
		if (n == 0) return SV2_ERR_TRUNCATED;
		if (n < 0) {
			if (errno == EINTR) continue;
			return SV2_ERR_TRUNCATED;
		}
		got += (size_t)n;
	}
	return SV2_OK;
}

int sv2_tool_write_all(int fd, const unsigned char *buf, size_t len) {
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = write(fd, buf + sent, len - sent);
		if (n < 0) {
			if (errno == EINTR) continue;
			return SV2_ERR_TRUNCATED;
		}
		sent += (size_t)n;
	}
	return SV2_OK;
}

int sv2_tool_handshake_responder(T_SV2_TOOL_CONN *c, uint32_t now) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	int r = sv2_tool_read_exact(c->fd, act1, sizeof(act1));
	if (r != SV2_OK) return r;
	r = sv2_noise_responder_act2(&c->noise, act1, act2, now);
	if (r != SV2_OK) return r;
	c->rx_len = 0;
	return sv2_tool_write_all(c->fd, act2, sizeof(act2));
}

int sv2_tool_handshake_initiator(T_SV2_TOOL_CONN *c, uint32_t now) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	int r = sv2_noise_initiator_act1(&c->noise, act1);
	if (r != SV2_OK) return r;
	r = sv2_tool_write_all(c->fd, act1, sizeof(act1));
	if (r != SV2_OK) return r;
	r = sv2_tool_read_exact(c->fd, act2, sizeof(act2));
	if (r != SV2_OK) return r;
	c->rx_len = 0;
	return sv2_noise_initiator_act2(&c->noise, act2, now);
}

int sv2_tool_send_frame(T_SV2_TOOL_CONN *c, const unsigned char *frame, uint32_t len) {
	int n = sv2_noise_encrypt_frame(&c->noise, frame, len, c->tx, sizeof(c->tx));
	if (n < 0) return n;
	if (c->corked) {
		if (c->batch_len + (uint32_t)n > sizeof(c->batch)) {
			int r = sv2_tool_uncork(c);
			if (r != SV2_OK) return r;
			c->corked = true;
		}
		if ((uint32_t)n <= sizeof(c->batch)) {
			memcpy(c->batch + c->batch_len, c->tx, (size_t)n);
			c->batch_len += (uint32_t)n;
			return SV2_OK;
		}
	}
	return sv2_tool_write_all(c->fd, c->tx, (size_t)n);
}

void sv2_tool_cork(T_SV2_TOOL_CONN *c) {
	c->corked = true;
}

int sv2_tool_uncork(T_SV2_TOOL_CONN *c) {
	int r = SV2_OK;
	c->corked = false;
	if (c->batch_len) r = sv2_tool_write_all(c->fd, c->batch, c->batch_len);
	c->batch_len = 0;
	return r;
}

int sv2_tool_buffered_frame(T_SV2_TOOL_CONN *c) {
	uint32_t out_len, consumed;
	int r = sv2_noise_read_frame(&c->noise, c->rx, c->rx_len, c->frame, sizeof(c->frame), &out_len, &consumed);
	if (consumed) {
		memmove(c->rx, c->rx + consumed, c->rx_len - consumed);
		c->rx_len -= consumed;
	}
	return r == SV2_OK ? (int)out_len : r;
}

int sv2_tool_recv_frame(T_SV2_TOOL_CONN *c) {
	uint32_t out_len, consumed;
	for (;;) {
		int r = sv2_noise_read_frame(&c->noise, c->rx, c->rx_len, c->frame, sizeof(c->frame), &out_len, &consumed);
		if (consumed) {
			memmove(c->rx, c->rx + consumed, c->rx_len - consumed);
			c->rx_len -= consumed;
		}
		if (r == SV2_OK) return (int)out_len;
		if (r != SV2_NEED_MORE) return r;
		{
			ssize_t n;
			if (c->rx_len >= sizeof(c->rx)) return SV2_ERR_OVERFLOW;
			n = read(c->fd, c->rx + c->rx_len, sizeof(c->rx) - c->rx_len);
			if (n == 0) return SV2_ERR_TRUNCATED;
			if (n < 0) {
				if (errno == EINTR) continue;
				return SV2_ERR_TRUNCATED;
			}
			c->rx_len += (uint32_t)n;
		}
	}
}
