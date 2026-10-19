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

/* Host driver for ESP-Miner's Stratum V2 client code.
 *
 * Every protocol byte goes through the firmware's own components:
 * sv2_noise.c (handshake, certificate check, transport), sv2_protocol.c
 * (message builders and parsers), mining_job.c / mining.c (coinbase,
 * merkle root, header, nonce hash) and base58.c (authority key).  This
 * file only replaces what the ESP32 task provides: the TCP socket, the
 * FreeRTOS task wiring and the ASIC.  The nonce search stands in for the
 * ASIC; every hit is re-checked with the firmware's mining_nonce_hash()
 * before it is submitted.
 *
 * The sequence mirrors main/tasks/stratum_v2_client.c: load the pinned
 * authority key, handshake, SetupConnection with vendor "bitaxe",
 * OpenExtended/StandardMiningChannel, then the job / prev hash / target /
 * share-result loop with the same slot handling. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <getopt.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "psa/crypto.h"
#include "esp_log.h"
#include "esp_transport.h"
#include "sv2_noise.h"
#include "sv2_protocol.h"
#include "miner_job.h"
#include "mining.h"
#include "asic_job.h"
#include "libbase58.h"
#include "utils.h"
#include "sv2_share.h"

static const char *TAG = "bitaxe-host";
extern int host_log_level;

/* options */
static const char *o_host = "127.0.0.1";
static int o_port = 23335;
static const char *o_user = "";
static const char *o_auth = "";
static bool o_require_auth = true;
static bool o_standard = false;
static float o_hashrate = 5e7f; /* H/s announced in OpenMiningChannel */
static int o_shares = 1;
static int o_threads = 4;
static const char *o_hw = "BM1370";

/* connection state shared with the mining thread */
static sv2_conn_t conn;
static struct host_transport tr;
static pthread_mutex_t send_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t job_cond = PTHREAD_COND_INITIALIZER;
static int active_slot = -1;           /* slot whose job is currently minable */
static unsigned active_gen = 0;        /* bumps on every new active job */
static volatile int scan_stop = 0;
static volatile int accepted_total = 0, rejected_total = 0, submitted_total = 0;
static volatile int done = 0;

static bool load_authority_pubkey(uint8_t out[SV2_AUTHORITY_PUBKEY_SIZE], const char *b58) {
	uint8_t decoded[64]; size_t len = sizeof(decoded);
	if (!b58 || !b58[0]) return false;
	if (!b58tobin(decoded, &len, b58, 0)) { ESP_LOGE(TAG, "Failed to decode base58 authority pubkey"); return false; }
	if (len != SV2_BASE58_AUTHORITY_KEY_LEN) { ESP_LOGE(TAG, "Invalid decoded length: %zu (expected %d)", len, SV2_BASE58_AUTHORITY_KEY_LEN); return false; }
	uint8_t *d = decoded + (sizeof(decoded) - len);
	if (d[0] != 0x01 || d[1] != 0x00) { ESP_LOGE(TAG, "Invalid key version"); return false; }
	memcpy(out, d + 2, SV2_AUTHORITY_PUBKEY_SIZE);
	ESP_LOGI(TAG, "Successfully decoded base58 authority pubkey");
	return true;
}

static int tcp_connect(const char *host, int port) {
	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res, *ai;
	char ps[16]; int fd = -1, one = 1;
	snprintf(ps, sizeof(ps), "%d", port);
	if (getaddrinfo(host, ps, &hints, &res) != 0) return -1;
	for (ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) continue;
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
		close(fd); fd = -1;
	}
	freeaddrinfo(res);
	if (fd >= 0) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

static int send_frame(const uint8_t *frame, int len) {
	int r;
	pthread_mutex_lock(&send_lock);
	r = sv2_noise_send(conn.noise_ctx, &tr, frame, len);
	pthread_mutex_unlock(&send_lock);
	return r;
}

/* ---- message handlers, same checks and slot handling as the firmware ---- */

static void activate(uint8_t slot) {
	pthread_mutex_lock(&job_lock);
	active_slot = slot; active_gen++; scan_stop = 1;
	pthread_cond_broadcast(&job_cond);
	pthread_mutex_unlock(&job_lock);
}

static void on_new_extended_job(const uint8_t *p, uint32_t len) {
	if (len < 8) { ESP_LOGE(TAG, "NewExtendedMiningJob payload too short"); return; }
	uint32_t job_id = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
	uint8_t slot = (uint8_t)(job_id % MINER_JOB_POOL_SIZE);
	uint32_t channel_id = 0; bool has_min_ntime = false, vr = false;
	pthread_mutex_lock(&job_lock);
	miner_job_t *job = miner_job_get_slot(slot);
	if (sv2_parse_new_extended_mining_job(p, len, &channel_id, job, &has_min_ntime, &vr) != 0) {
		ESP_LOGE(TAG, "Failed to parse NewExtendedMiningJob");
		conn.pending_jobs_valid &= ~(1U << slot);
		pthread_mutex_unlock(&job_lock); return;
	}
	if (!sv2_channel_or_group_matches(channel_id, conn.channel_id, conn.group_channel_id)) {
		ESP_LOGW(TAG, "Dropping NewExtendedMiningJob for unexpected channel");
		conn.pending_jobs_valid &= ~(1U << slot);
		pthread_mutex_unlock(&job_lock); return;
	}
	job->pool_id = conn.pool_idx;
	memcpy(job->pool_target, conn.target, 32);
	job->version_mask = vr ? conn.version_mask : 0;
	job->extranonce1_len = conn.extranonce_prefix_len;
	if (job->extranonce1_len) memcpy(job->extranonce1, conn.extranonce_prefix, job->extranonce1_len);
	job->extranonce2_len = conn.extranonce_size;
	conn.pending_jobs_valid |= (1U << slot);
	ESP_LOGI(TAG, "NewExtendedMiningJob id=%" PRIu32 " frame=%" PRIu32 "B prefix=%u suffix=%u path=%u future=%d",
	         job_id, len, job->coinbase_prefix_len, job->coinbase_suffix_len, job->merkle_path_count, !has_min_ntime);
	bool now_active = has_min_ntime && conn.has_prev_hash;
	if (now_active) {
		memcpy(job->prev_hash, conn.prev_hash, 32);
		job->nbits = conn.prev_hash_nbits;
		job->clean_jobs = false;
	}
	pthread_mutex_unlock(&job_lock);
	if (now_active) activate(slot);
}

static void on_new_standard_job(const uint8_t *p, uint32_t len) {
	uint32_t channel_id, job_id, min_ntime, version; bool has_min_ntime; uint8_t root[32];
	if (sv2_parse_new_mining_job(p, len, &channel_id, &job_id, &has_min_ntime, &min_ntime, &version, root) != 0) {
		ESP_LOGE(TAG, "Failed to parse NewMiningJob"); return;
	}
	if (!sv2_channel_or_group_matches(channel_id, conn.channel_id, conn.group_channel_id)) return;
	uint8_t slot = (uint8_t)(job_id % MINER_JOB_POOL_SIZE);
	pthread_mutex_lock(&job_lock);
	miner_job_t *job = miner_job_get_slot(slot);
	job->type = JOB_TYPE_SV2_STANDARD;
	snprintf(job->job_id, sizeof(job->job_id), "%" PRIu32, job_id);
	job->version = version;
	memcpy(job->merkle_root, root, 32);
	job->pool_id = conn.pool_idx;
	memcpy(job->pool_target, conn.target, 32);
	job->version_mask = conn.version_mask;
	if (has_min_ntime) job->ntime = min_ntime;
	conn.pending_jobs_valid |= (1U << slot);
	ESP_LOGI(TAG, "NewMiningJob id=%" PRIu32 " future=%d", job_id, !has_min_ntime);
	bool now_active = has_min_ntime && conn.has_prev_hash;
	if (now_active) { memcpy(job->prev_hash, conn.prev_hash, 32); job->nbits = conn.prev_hash_nbits; }
	pthread_mutex_unlock(&job_lock);
	if (now_active) activate(slot);
}

static void on_set_new_prev_hash(const uint8_t *p, uint32_t len) {
	uint32_t channel_id, job_id, min_ntime, nbits; uint8_t prev[32];
	if (sv2_parse_set_new_prev_hash(p, len, &channel_id, &job_id, prev, &min_ntime, &nbits) != 0) { ESP_LOGE(TAG, "Failed to parse SetNewPrevHash"); return; }
	if (nbits == 0) { ESP_LOGW(TAG, "Rejecting SetNewPrevHash with zero nbits"); return; }
	if (!sv2_channel_or_group_matches(channel_id, conn.channel_id, conn.group_channel_id)) return;
	pthread_mutex_lock(&job_lock);
	memcpy(conn.prev_hash, prev, 32); conn.prev_hash_ntime = min_ntime; conn.prev_hash_nbits = nbits; conn.has_prev_hash = true;
	uint8_t slot = (uint8_t)(job_id % MINER_JOB_POOL_SIZE);
	miner_job_t *job = miner_job_get_slot(slot);
	bool ok = (conn.pending_jobs_valid & (1U << slot)) && (uint32_t)strtoul(job->job_id, NULL, 10) == job_id;
	if (ok) {
		memcpy(job->prev_hash, prev, 32); job->ntime = min_ntime; job->nbits = nbits; job->clean_jobs = true;
		job->pool_id = conn.pool_idx; memcpy(job->pool_target, conn.target, 32);
		if (job->type == JOB_TYPE_SV2_STANDARD) job->version_mask = conn.version_mask;
		else { job->extranonce1_len = conn.extranonce_prefix_len; memcpy(job->extranonce1, conn.extranonce_prefix, job->extranonce1_len); job->extranonce2_len = conn.extranonce_size; }
		ESP_LOGI(TAG, "SetNewPrevHash activates job %" PRIu32 " nbits=%08" PRIx32, job_id, nbits);
	} else {
		ESP_LOGW(TAG, "SetNewPrevHash for unknown job_id %" PRIu32, job_id);
	}
	pthread_mutex_unlock(&job_lock);
	if (ok) activate(slot);
}

static void on_set_target(const uint8_t *p, uint32_t len) {
	uint32_t channel_id; uint8_t t[32];
	if (sv2_parse_set_target(p, len, &channel_id, t) != 0) { ESP_LOGE(TAG, "Failed to parse SetTarget"); return; }
	if (!sv2_channel_or_group_matches(channel_id, conn.channel_id, conn.group_channel_id)) return;
	double pdiff = target_to_diff(t);
	if (pdiff < MIN_POOL_DIFFICULTY || pdiff > MAX_POOL_DIFFICULTY) { ESP_LOGW(TAG, "Ignoring out-of-range SV2 target pdiff: %g", pdiff); return; }
	pthread_mutex_lock(&job_lock); memcpy(conn.target, t, 32); pthread_mutex_unlock(&job_lock);
	ESP_LOGI(TAG, "Set pool difficulty: %g", pdiff);
}

/* ---- the "ASIC": search, verify with firmware hash, submit ---- */

typedef struct { asic_job_t *job; uint32_t version; uint32_t start, count; uint32_t nonce; uint8_t hash[32]; int found; volatile int *stop; } T_SCAN;

static void *scan_worker(void *arg) {
	T_SCAN *s = arg;
	s->found = sv2_share_scan(s->version, s->job->prev_hash, s->job->merkle_root, s->job->ntime, s->job->nbits,
	                          s->start, s->count, s->job->pool_target, &s->nonce, s->hash, s->stop) == 1;
	if (s->found) *s->stop = 1;
	return NULL;
}

static void *mining_thread(void *arg) {
	(void)arg;
	uint64_t extranonce2 = 0;
	unsigned seen_gen = 0;
	while (!done) {
		asic_job_t aj; miner_job_t snapshot; int slot;
		pthread_mutex_lock(&job_lock);
		while (!done && active_slot < 0) pthread_cond_wait(&job_cond, &job_lock);
		if (done) { pthread_mutex_unlock(&job_lock); break; }
		slot = active_slot; seen_gen = active_gen;
		snapshot = *miner_job_get_slot((size_t)slot);
		scan_stop = 0;
		/* built under the lock: the slot's coinbase buffers are reused by later jobs */
		bool built = mining_build_asic_job(&snapshot, extranonce2++, 0, &aj);
		pthread_mutex_unlock(&job_lock);
		if (!built) { ESP_LOGE(TAG, "mining_build_asic_job failed"); sleep(1); continue; }
		/* roll one BIP 320 version bit like the ASIC does */
		uint32_t rolled = aj.version_mask ? increment_bitmask(aj.version, aj.version_mask) : aj.version;
		T_SCAN w[64]; pthread_t th[64]; int n = o_threads > 64 ? 64 : o_threads;
		for (int i = 0; i < n; i++) {
			w[i] = (T_SCAN){ .job = &aj, .version = rolled, .stop = &scan_stop,
			                 .start = (uint32_t)(((uint64_t)0x100000000ULL * i) / n),
			                 .count = (uint32_t)(((uint64_t)0x100000000ULL * (i + 1)) / n - ((uint64_t)0x100000000ULL * i) / n) };
			pthread_create(&th[i], NULL, scan_worker, &w[i]);
		}
		int hit = -1;
		for (int i = 0; i < n; i++) { pthread_join(th[i], NULL); if (w[i].found && hit < 0) hit = i; }
		if (hit < 0) continue; /* new job arrived or nonce space exhausted: next extranonce2 / job */
		pthread_mutex_lock(&job_lock); int stale = (seen_gen != active_gen); pthread_mutex_unlock(&job_lock);
		uint8_t h[32];
		if (!mining_nonce_hash(&aj, w[hit].nonce, rolled, h) || memcmp(h, w[hit].hash, 32) != 0) {
			ESP_LOGE(TAG, "firmware mining_nonce_hash disagrees with the scan for nonce %08" PRIx32, w[hit].nonce); continue;
		}
		ESP_LOGI(TAG, "ASIC result: job %s nonce %08" PRIx32 " version %08" PRIx32 " en2 %s%s", aj.job_id, w[hit].nonce, rolled, aj.extranonce2, stale ? " (job since replaced)" : "");
		/* stratum_v2_submit_share() */
		uint8_t en2[SV2_MAX_EXTRANONCE_SIZE]; uint8_t en2_len = 0;
		if (aj.source_type == JOB_TYPE_SV2_EXTENDED) { en2_len = (uint8_t)(strlen(aj.extranonce2) / 2); hex2bin(aj.extranonce2, en2, en2_len); }
		uint8_t buf[SV2_SUBMIT_SHARES_MAX_FRAME_SIZE];
		pthread_mutex_lock(&send_lock); uint32_t seq = conn.sequence_number++; pthread_mutex_unlock(&send_lock);
		int len = sv2_build_submit_shares(buf, sizeof(buf), conn.channel_id, seq, (uint32_t)strtoul(aj.job_id, NULL, 10),
		                                  w[hit].nonce, aj.ntime, rolled, en2_len ? en2 : NULL, en2_len);
		if (len < 0 || send_frame(buf, len) != 0) { ESP_LOGE(TAG, "submit failed"); continue; }
		submitted_total++;
		ESP_LOGI(TAG, "Submitted share seq=%" PRIu32, seq);
	}
	return NULL;
}

static int recv_expect(uint8_t *hdr, uint8_t *buf, int *plen) {
	return sv2_noise_recv(conn.noise_ctx, &tr, hdr, buf, SV2_MAX_FRAME_SIZE, plen);
}

int main(int argc, char **argv) {
	static const struct option opts[] = {
		{"host",1,0,'H'},{"port",1,0,'p'},{"user",1,0,'u'},{"authority",1,0,'a'},{"no-require-auth",0,0,'n'},
		{"standard",0,0,'s'},{"hashrate",1,0,'r'},{"shares",1,0,'N'},{"threads",1,0,'t'},{"debug",0,0,'d'},{0,0,0,0} };
	int c;
	while ((c = getopt_long(argc, argv, "", opts, NULL)) != -1) {
		switch (c) {
			case 'H': o_host = optarg; break; case 'p': o_port = atoi(optarg); break;
			case 'u': o_user = optarg; break; case 'a': o_auth = optarg; break;
			case 'n': o_require_auth = false; break; case 's': o_standard = true; break;
			case 'r': o_hashrate = strtof(optarg, NULL); break; case 'N': o_shares = atoi(optarg); break;
			case 't': o_threads = atoi(optarg); break; case 'd': host_log_level = 4; break;
			default: fprintf(stderr, "usage: bitaxe_host --port P --authority B58 --user U [--standard] [--hashrate H/s] [--shares N]\n"); return 2;
		}
	}
	if (psa_crypto_init() != PSA_SUCCESS) { fprintf(stderr, "psa_crypto_init failed\n"); return 1; }
	miner_job_pool_init();
	sv2_channel_type_t ctype = o_standard ? SV2_CHANNEL_STANDARD : SV2_CHANNEL_EXTENDED;
	conn.version_mask = 0x1fffe000; /* BIP320_VERSION_ROLLING_MASK */
	conn.channel_type = ctype;

	uint8_t auth_key[32];
	bool has_auth = load_authority_pubkey(auth_key, o_auth);
	if (!has_auth && o_require_auth) { ESP_LOGE(TAG, "SV2 authentication required but no authority pubkey configured, refusing to connect"); return 1; }
	if (!has_auth) ESP_LOGW(TAG, "No authority pubkey configured, server identity will not be verified");

	ESP_LOGI(TAG, "Connecting to stratum2+tcp://%s:%d", o_host, o_port);
	tr.fd = tcp_connect(o_host, o_port);
	if (tr.fd < 0) { ESP_LOGE(TAG, "TCP connect failed"); return 1; }
	conn.noise_ctx = sv2_noise_create();
	if (!conn.noise_ctx) { ESP_LOGE(TAG, "Failed to create noise context"); return 1; }
	if (sv2_noise_handshake(conn.noise_ctx, &tr, has_auth ? auth_key : NULL) != 0) { ESP_LOGE(TAG, "Noise handshake failed"); return 1; }
	ESP_LOGI(TAG, "Encrypted channel established (ChaCha20-Poly1305)");

	static uint8_t frame[SV2_MAX_FRAME_SIZE], rbuf[SV2_MAX_FRAME_SIZE];
	uint8_t hdrb[6]; sv2_frame_header_t hdr; int plen, flen;

	/* 1. SetupConnection */
	flen = sv2_build_setup_connection(frame, sizeof(frame), o_host, (uint16_t)o_port, "bitaxe", o_hw, "", "", sv2_setup_flags_for_channel(ctype));
	ESP_LOGI(TAG, "Sending SetupConnection (vendor=bitaxe, hw=%s, channel=%s)", o_hw, sv2_channel_type_to_string(ctype));
	if (flen < 0 || send_frame(frame, flen) != 0) { ESP_LOGE(TAG, "Failed to send SetupConnection"); return 1; }
	if (recv_expect(hdrb, rbuf, &plen) != 0) { ESP_LOGE(TAG, "Failed to receive SetupConnectionSuccess"); return 1; }
	sv2_parse_frame_header(hdrb, &hdr);
	if (hdr.msg_type != SV2_MSG_SETUP_CONNECTION_SUCCESS) { ESP_LOGE(TAG, "SetupConnection rejected by pool (msg_type=0x%02x)", hdr.msg_type); return 1; }
	uint16_t used_version; uint32_t sflags;
	if (sv2_parse_setup_connection_success(rbuf, (uint32_t)plen, &used_version, &sflags) != 0) { ESP_LOGE(TAG, "Failed to parse SetupConnectionSuccess"); return 1; }
	if (!sv2_setup_success_allows_version_rolling(sflags)) { ESP_LOGE(TAG, "Pool requires fixed version, but miner hardware requires version rolling"); return 1; }
	ESP_LOGI(TAG, "Pool accepted connection: SV2 version=%u, flags=0x%08" PRIx32, used_version, sflags);

	/* 2. OpenMiningChannel */
	if (ctype == SV2_CHANNEL_EXTENDED) flen = sv2_build_open_extended_mining_channel(frame, sizeof(frame), 1, o_user, o_hashrate, SV2_MIN_EXTRANONCE_SIZE);
	else flen = sv2_build_open_standard_mining_channel(frame, sizeof(frame), 1, o_user, o_hashrate);
	ESP_LOGI(TAG, "Opening %s mining channel (user=%s, nominal %.3g H/s)", sv2_channel_type_to_string(ctype), o_user, (double)o_hashrate);
	if (flen < 0 || send_frame(frame, flen) != 0) { ESP_LOGE(TAG, "Failed to send OpenMiningChannel"); return 1; }
	if (recv_expect(hdrb, rbuf, &plen) != 0) { ESP_LOGE(TAG, "Failed to receive OpenChannelSuccess"); return 1; }
	sv2_parse_frame_header(hdrb, &hdr);
	uint8_t want = ctype == SV2_CHANNEL_EXTENDED ? SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS : SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS;
	if (hdr.msg_type != want) { ESP_LOGE(TAG, "OpenChannel rejected by pool (msg_type=0x%02x, expected=0x%02x)", hdr.msg_type, want); return 1; }
	uint32_t req, chan, group; uint8_t target[32];
	if (ctype == SV2_CHANNEL_EXTENDED) {
		uint16_t en_size; uint8_t pfx[32], pfx_len;
		if (sv2_parse_open_extended_channel_success(rbuf, (uint32_t)plen, &req, &chan, target, &en_size, pfx, &pfx_len, &group) != 0) { ESP_LOGE(TAG, "Failed to parse OpenExtendedChannelSuccess"); return 1; }
		conn.extranonce_size = (uint8_t)en_size; conn.extranonce_prefix_len = pfx_len; memcpy(conn.extranonce_prefix, pfx, pfx_len);
		ESP_LOGI(TAG, "Extended channel: extranonce_size=%u, prefix_len=%u", en_size, pfx_len);
	} else {
		uint8_t pfx[32], pfx_len;
		if (sv2_parse_open_channel_success(rbuf, (uint32_t)plen, &req, &chan, target, pfx, &pfx_len, &group) != 0) { ESP_LOGE(TAG, "Failed to parse OpenChannelSuccess"); return 1; }
	}
	conn.channel_id = chan; conn.group_channel_id = group; conn.has_group_channel = group != 0; conn.channel_opened = true;
	memcpy(conn.target, target, 32);
	ESP_LOGI(TAG, "Mining channel opened: channel_id=%" PRIu32 ", group=%" PRIu32 ", pool difficulty %g", chan, group, target_to_diff(target));

	pthread_t miner; pthread_create(&miner, NULL, mining_thread, NULL);

	/* 3. receive loop */
	while (accepted_total < o_shares) {
		if (recv_expect(hdrb, rbuf, &plen) != 0) { ESP_LOGE(TAG, "Failed to receive frame, reconnecting..."); break; }
		sv2_parse_frame_header(hdrb, &hdr);
		switch (hdr.msg_type) {
			case SV2_MSG_NEW_EXTENDED_MINING_JOB:
				if (ctype != SV2_CHANNEL_EXTENDED) { ESP_LOGW(TAG, "Ignoring extended job on a standard channel"); break; }
				on_new_extended_job(rbuf, (uint32_t)plen); break;
			case SV2_MSG_NEW_MINING_JOB:
				if (ctype != SV2_CHANNEL_STANDARD) { ESP_LOGW(TAG, "Ignoring standard job on an extended channel"); break; }
				on_new_standard_job(rbuf, (uint32_t)plen); break;
			case SV2_MSG_SET_NEW_PREV_HASH: on_set_new_prev_hash(rbuf, (uint32_t)plen); break;
			case SV2_MSG_SET_TARGET: on_set_target(rbuf, (uint32_t)plen); break;
			case SV2_MSG_SUBMIT_SHARES_SUCCESS: {
				uint32_t ch, last, cnt;
				if (sv2_parse_submit_shares_success(rbuf, (uint32_t)plen, &ch, &last, &cnt) == 0) {
					accepted_total += (int)cnt;
					ESP_LOGI(TAG, "Share accepted (last_seq=%" PRIu32 ", count=%" PRIu32 "), total accepted %d", last, cnt, accepted_total);
				}
				break;
			}
			case SV2_MSG_SUBMIT_SHARES_ERROR: {
				uint32_t ch, seq; char code[64];
				if (sv2_parse_submit_shares_error(rbuf, (uint32_t)plen, &ch, &seq, code, sizeof(code)) == 0) {
					rejected_total++;
					ESP_LOGW(TAG, "Share rejected (seq=%" PRIu32 "): %s", seq, code);
				}
				break;
			}
			default: ESP_LOGI(TAG, "Unhandled message 0x%02x (%d bytes)", hdr.msg_type, plen); break;
		}
	}
	done = 1; scan_stop = 1;
	pthread_mutex_lock(&job_lock); pthread_cond_broadcast(&job_cond); pthread_mutex_unlock(&job_lock);
	pthread_join(miner, NULL);
	ESP_LOGI(TAG, "done: submitted %d, accepted %d, rejected %d", submitted_total, accepted_total, rejected_total);
	sv2_noise_destroy(conn.noise_ctx); close(tr.fd);
	return accepted_total >= o_shares ? 0 : 1;
}
