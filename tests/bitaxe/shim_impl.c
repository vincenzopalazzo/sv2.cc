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

/* Host implementations of the ESP-IDF calls ESP-Miner's SV2 code makes:
 * logging, randomness, the microsecond timer and a TCP transport over a
 * plain POSIX socket.  Written for this test harness; no firmware code. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_transport.h"

int host_log_level = 3; /* 1=E 2=W 3=I 4=D 5=V */
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;

static int level_num(char l) { return l == 'E' ? 1 : l == 'W' ? 2 : l == 'I' ? 3 : l == 'D' ? 4 : 5; }

void host_log(char level, const char *tag, const char *fmt, ...) {
	struct timespec ts; struct tm tm; va_list ap;
	if (level_num(level) > host_log_level) return;
	clock_gettime(CLOCK_REALTIME, &ts); localtime_r(&ts.tv_sec, &tm);
	pthread_mutex_lock(&log_lock);
	fprintf(stdout, "%02d:%02d:%02d.%03ld %c (%s) ", tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000000, level, tag);
	va_start(ap, fmt); vfprintf(stdout, fmt, ap); va_end(ap);
	fputc('\n', stdout); fflush(stdout);
	pthread_mutex_unlock(&log_lock);
}

void host_log_hex(const char *tag, const void *buf, size_t len, esp_log_level_t level) {
	char line[3 * 32 + 1]; const unsigned char *p = buf; size_t i, n;
	if ((int)level > host_log_level || level == ESP_LOG_NONE) return;
	for (i = 0; i < len; i += 32) {
		n = len - i < 32 ? len - i : 32;
		for (size_t j = 0; j < n; j++) snprintf(line + 3 * j, 4, "%02x ", p[i + j]);
		host_log('D', tag, "%s", line);
	}
}

void esp_fill_random(void *buf, size_t len) {
	unsigned char *p = buf;
	while (len) { ssize_t r = getrandom(p, len, 0); if (r <= 0) continue; p += r; len -= (size_t)r; }
}

uint32_t esp_random(void) { uint32_t v; esp_fill_random(&v, sizeof(v)); return v; }

int64_t esp_timer_get_time(void) {
	struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* Like the ESP-IDF TCP transport: wait up to timeout_ms, then return the
 * bytes read, 0 on a closed peer, -1 on error or timeout. */
int esp_transport_read(esp_transport_handle_t t, char *buf, int len, int timeout_ms) {
	struct pollfd pfd = { .fd = t->fd, .events = POLLIN };
	int r = poll(&pfd, 1, timeout_ms);
	if (r <= 0) return -1;
	do { r = (int)recv(t->fd, buf, (size_t)len, 0); } while (r < 0 && errno == EINTR);
	return r < 0 ? -1 : r;
}

int esp_transport_write(esp_transport_handle_t t, const char *buf, int len, int timeout_ms) {
	struct pollfd pfd = { .fd = t->fd, .events = POLLOUT };
	int r = poll(&pfd, 1, timeout_ms);
	if (r <= 0) return -1;
	do { r = (int)send(t->fd, buf, (size_t)len, MSG_NOSIGNAL); } while (r < 0 && errno == EINTR);
	return r < 0 ? -1 : r;
}

/* stratum_socket.c needs esp_netif, so the one call the SV2 code makes
 * from it is provided here with the firmware's semantics. */
int stratum_socket_send_all(esp_transport_handle_t transport, const void *buf, int len) {
	const char *p = buf; int sent = 0;
	while (sent < len) {
		int r = esp_transport_write(transport, p + sent, len - sent, 5000);
		if (r <= 0) return -1;
		sent += r;
	}
	return len;
}
