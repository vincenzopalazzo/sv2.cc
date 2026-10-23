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

// sv2_bench: micro-benchmark of the protocol layer a DATUM Gateway SV2
// server runs per miner.  It only calls sv2.cc's public interface
// (sv2_noise.h, sv2_msg_*.h), so the same source builds against sv2.cc's
// own C code (sv2_bench) and against the SRI crates through the shim in
// sri-capi/ (sv2_bench_sri).
//
// Measured, on one thread:
//
//   handshake    responder side: session setup and act 2, the work the
//                gateway does per connecting miner (the matching initiator
//                runs outside the timed region and checks every result);
//                also the full exchange with both sides timed
//   jobs         NewExtendedMiningJob with 12 merkle branches and a 2, 8
//                and 20 KB coinbase prefix; SetNewPrevHash
//   shares       SubmitSharesExtended, miner to gateway
//
// For each message: encode alone, encode+encrypt (sender), decrypt+decode
// (receiver) and decode alone.  Fast operations are timed in batches so
// the clock's cost and resolution stay well under a percent; every sample
// is one batch divided by its size.  Reported per operation: median, p99
// and the rate implied by the mean.
//
//   sv2_bench [--time MS] [--csv]

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE // sysctlbyname()
#endif

#include <getopt.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_noise.h"

#ifndef SV2_BENCH_BACKEND
#define SV2_BENCH_BACKEND "sv2.cc"
#endif

#define MAX_FRAME (SV2_FRAME_HEADER_SIZE + 70000)
#define MAX_WIRE (MAX_FRAME + 2 * SV2_NOISE_ENC_HEADER_SIZE + 4 * SV2_AEAD_MAC_SIZE)
#define MAX_BATCH 256
#define MAX_SAMPLES 200000
#define MERKLE_BRANCHES 12

static double g_time_ms = 1000.0;
static bool g_csv = false;
static secp256k1_context *g_secp;
static T_SV2_NOISE_RESPONDER_KEYS g_keys;
static unsigned char g_authority_pk[32];

static double *g_samples;
static unsigned char *g_wire; // MAX_BATCH slots of MAX_WIRE bytes
static uint32_t g_wire_len[MAX_BATCH];

static uint64_t now_ns(void) {
#ifdef __APPLE__
	// CLOCK_MONOTONIC only has microsecond resolution on macOS
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}

static void die(const char *what, int r) {
	fprintf(stderr, "sv2_bench: %s failed (%d)\n", what, r);
	exit(1);
}

static int cmp_double(const void *a, const void *b) {
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

static void fmt_time(char *out, size_t sz, double ns) {
	if (ns < 1000.0) snprintf(out, sz, "%.0f ns", ns);
	else if (ns < 1000000.0) snprintf(out, sz, "%.2f us", ns / 1000.0);
	else snprintf(out, sz, "%.2f ms", ns / 1000000.0);
}

static void fmt_rate(char *out, size_t sz, double per_sec) {
	if (per_sec >= 1e6) snprintf(out, sz, "%.2f M/s", per_sec / 1e6);
	else if (per_sec >= 1e3) snprintf(out, sz, "%.1f k/s", per_sec / 1e3);
	else snprintf(out, sz, "%.0f /s", per_sec);
}

// Print one row from g_samples[0..n), each a per-operation time in ns.
// bytes, when non-zero, adds the throughput over that many bytes per op.
static void report(const char *name, int n, int batch, uint32_t bytes) {
	double sum = 0, mean, median, p99, rate;
	char m[32], p[32], r[32];
	int i;

	for (i = 0; i < n; i++) sum += g_samples[i];
	qsort(g_samples, (size_t)n, sizeof(double), cmp_double);
	mean = sum / n;
	median = g_samples[n / 2];
	p99 = g_samples[(int)floor(0.99 * (n - 1))];
	rate = 1e9 / mean;
	if (g_csv) {
		printf("%s,%s,%.1f,%.1f,%.1f,%.0f,%d,%d,%u\n", SV2_BENCH_BACKEND, name, median, p99, mean, rate, n, batch, bytes);
		return;
	}
	fmt_time(m, sizeof(m), median);
	fmt_time(p, sizeof(p), p99);
	fmt_rate(r, sizeof(r), rate);
	printf("  %-44s %10s %10s %11s", name, m, p, r);
	if (bytes) printf(" %8.1f MB/s", (double)bytes * rate / 1e6);
	printf("\n");
}

/////////////////////////////////
// Handshake
/////////////////////////////////

static void bench_handshake(void) {
	T_SV2_NOISE ini, res;
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	uint32_t now = (uint32_t)time(NULL);
	uint64_t t0, t1 = 0, end;
	int n, r, phase;

	// phase 0: responder only; phase 1: both sides
	for (phase = 0; phase < 2; phase++) {
		n = 0;
		end = now_ns() + (uint64_t)(g_time_ms * 1e6);
		while (n < MAX_SAMPLES && (n < 50 || now_ns() < end)) {
			memset(&ini, 0, sizeof(ini));
			memset(&res, 0, sizeof(res));
			t0 = now_ns();
			if ((r = sv2_noise_init_initiator(&ini, g_secp, g_authority_pk)) != SV2_OK) die("init_initiator", r);
			if ((r = sv2_noise_initiator_act1(&ini, act1)) != SV2_OK) die("initiator_act1", r);
			if (phase == 0) t0 = now_ns();
			if ((r = sv2_noise_init_responder(&res, g_secp, &g_keys)) != SV2_OK) die("init_responder", r);
			if ((r = sv2_noise_responder_act2(&res, act1, act2, now)) != SV2_OK) die("responder_act2", r);
			if (phase == 0) t1 = now_ns();
			if ((r = sv2_noise_initiator_act2(&ini, act2, now)) != SV2_OK) die("initiator_act2", r);
			if (phase == 1) t1 = now_ns();
			if (!ini.cert.authenticated) die("certificate check", 0);
			sv2_noise_clear(&ini);
			sv2_noise_clear(&res);
			g_samples[n++] = (double)(t1 - t0);
		}
		report(phase == 0 ? "handshake: responder (per miner connect)" : "handshake: both sides", n, 1, 0);
	}
}

/////////////////////////////////
// Messages over a transport pair
/////////////////////////////////

typedef int (*T_ENCODE_FN)(unsigned char *buf, uint32_t cap, const void *m);
typedef int (*T_DECODE_FN)(const unsigned char *payload, uint32_t len, void *out);

typedef struct {
	const char *name;
	const void *msg;
	T_ENCODE_FN encode;
	T_DECODE_FN decode;
	uint8_t msg_type;
} T_BENCH_MSG;

static void transport_pair(T_SV2_NOISE *client, T_SV2_NOISE *server) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	uint32_t now = (uint32_t)time(NULL);
	int r;
	memset(client, 0, sizeof(*client));
	memset(server, 0, sizeof(*server));
	if ((r = sv2_noise_init_initiator(client, g_secp, g_authority_pk)) != SV2_OK) die("init_initiator", r);
	if ((r = sv2_noise_init_responder(server, g_secp, &g_keys)) != SV2_OK) die("init_responder", r);
	if ((r = sv2_noise_initiator_act1(client, act1)) != SV2_OK) die("act1", r);
	if ((r = sv2_noise_responder_act2(server, act1, act2, now)) != SV2_OK) die("act2", r);
	if ((r = sv2_noise_initiator_act2(client, act2, now)) != SV2_OK) die("act2 verify", r);
}

// Pick a batch size that makes one sample last about 20 us, so the clock
// (42 ns ticks on Apple silicon) is noise.
static int calibrate(double per_op_ns) {
	int b = (int)ceil(20000.0 / (per_op_ns > 1 ? per_op_ns : 1));
	if (b < 1) b = 1;
	if (b > MAX_BATCH) b = MAX_BATCH;
	return b;
}

static void bench_message(const T_BENCH_MSG *bm, T_SV2_NOISE *tx, T_SV2_NOISE *rx) {
	static unsigned char frame[MAX_FRAME], plain[MAX_FRAME];
	union {
		T_SV2_MSG_NEW_EXTENDED_MINING_JOB job;
		T_SV2_MSG_SET_NEW_PREV_HASH snph;
		T_SV2_MSG_SUBMIT_SHARES_EXTENDED share;
	} decoded;
	char name[96];
	uint64_t t0, t1, end;
	uint32_t out_len, used, frame_len;
	int n, r, i, b, batch;
	T_SV2_FRAME_HEADER h;

	r = bm->encode(frame, sizeof(frame), bm->msg);
	if (r < 0) die(bm->name, r);
	frame_len = (uint32_t)r;

	// encode alone
	t0 = now_ns();
	for (i = 0; i < 1000; i++) bm->encode(frame, sizeof(frame), bm->msg);
	batch = calibrate((double)(now_ns() - t0) / 1000);
	n = 0;
	end = now_ns() + (uint64_t)(g_time_ms * 1e6);
	while (n < MAX_SAMPLES && now_ns() < end) {
		t0 = now_ns();
		for (b = 0; b < batch; b++) {
			if (bm->encode(frame, sizeof(frame), bm->msg) < 0) die("encode", -1);
		}
		t1 = now_ns();
		g_samples[n++] = (double)(t1 - t0) / batch;
	}
	snprintf(name, sizeof(name), "%s encode", bm->name);
	report(name, n, batch, frame_len);

	// encode+encrypt on the sender, then decrypt+decode on the receiver,
	// timed separately; the receiver must take frames in nonce order
	{
		double *enc_samples = malloc(sizeof(double) * MAX_SAMPLES);
		int ne = 0, nd = 0;
		if (!enc_samples) die("malloc", 0);
		t0 = now_ns();
		for (i = 0; i < 200; i++) {
			r = bm->encode(frame, sizeof(frame), bm->msg);
			r = sv2_noise_encrypt_frame(tx, frame, (uint32_t)r, g_wire, MAX_WIRE);
			if (r < 0) die("encrypt", r);
			r = sv2_noise_read_frame(rx, g_wire, (uint32_t)r, plain, sizeof(plain), &out_len, &used);
			if (r != SV2_OK) die("read_frame", r);
		}
		batch = calibrate((double)(now_ns() - t0) / 400);
		end = now_ns() + (uint64_t)(g_time_ms * 1e6);
		while (ne < MAX_SAMPLES && now_ns() < end) {
			t0 = now_ns();
			for (b = 0; b < batch; b++) {
				r = bm->encode(frame, sizeof(frame), bm->msg);
				if (r < 0) die("encode", r);
				r = sv2_noise_encrypt_frame(tx, frame, (uint32_t)r, g_wire + (size_t)b * MAX_WIRE, MAX_WIRE);
				if (r < 0) die("encrypt", r);
				g_wire_len[b] = (uint32_t)r;
			}
			t1 = now_ns();
			enc_samples[ne++] = (double)(t1 - t0) / batch;

			t0 = now_ns();
			for (b = 0; b < batch; b++) {
				r = sv2_noise_read_frame(rx, g_wire + (size_t)b * MAX_WIRE, g_wire_len[b], plain, sizeof(plain), &out_len, &used);
				if (r != SV2_OK || used != g_wire_len[b]) die("read_frame", r);
				r = sv2_frame_header_parse(plain, out_len, &h);
				if (r != SV2_OK || h.msg_type != bm->msg_type) die("header", r);
				r = bm->decode(plain + SV2_FRAME_HEADER_SIZE, h.msg_length, &decoded);
				if (r != SV2_OK) die("decode", r);
			}
			t1 = now_ns();
			g_samples[nd++] = (double)(t1 - t0) / batch;
		}
		snprintf(name, sizeof(name), "%s decrypt+decode", bm->name);
		report(name, nd, batch, frame_len);
		memcpy(g_samples, enc_samples, sizeof(double) * (size_t)ne);
		snprintf(name, sizeof(name), "%s encode+encrypt", bm->name);
		report(name, ne, batch, frame_len);
		free(enc_samples);
	}

	// decode alone, from the last plaintext frame
	if (sv2_frame_header_parse(plain, frame_len, &h) != SV2_OK) die("header", 0);
	t0 = now_ns();
	for (i = 0; i < 1000; i++) bm->decode(plain + SV2_FRAME_HEADER_SIZE, h.msg_length, &decoded);
	batch = calibrate((double)(now_ns() - t0) / 1000);
	n = 0;
	end = now_ns() + (uint64_t)(g_time_ms * 1e6);
	while (n < MAX_SAMPLES && now_ns() < end) {
		t0 = now_ns();
		for (b = 0; b < batch; b++) {
			if (bm->decode(plain + SV2_FRAME_HEADER_SIZE, h.msg_length, &decoded) != SV2_OK) die("decode", -1);
		}
		t1 = now_ns();
		g_samples[n++] = (double)(t1 - t0) / batch;
	}
	snprintf(name, sizeof(name), "%s decode", bm->name);
	report(name, n, batch, frame_len);
}

// Adapters with void pointers so one loop covers every message type
static int enc_job(unsigned char *buf, uint32_t cap, const void *m) {
	return sv2_msg_new_extended_mining_job_encode(buf, cap, m);
}
static int dec_job(const unsigned char *p, uint32_t len, void *out) {
	return sv2_msg_new_extended_mining_job_decode(p, len, out);
}
static int enc_snph(unsigned char *buf, uint32_t cap, const void *m) {
	return sv2_msg_set_new_prev_hash_encode(buf, cap, m);
}
static int dec_snph(const unsigned char *p, uint32_t len, void *out) {
	return sv2_msg_set_new_prev_hash_decode(p, len, out);
}
static int enc_share(unsigned char *buf, uint32_t cap, const void *m) {
	return sv2_msg_submit_shares_extended_encode(buf, cap, m);
}
static int dec_share(const unsigned char *p, uint32_t len, void *out) {
	return sv2_msg_submit_shares_extended_decode(p, len, out);
}

static void fill(unsigned char *p, size_t n, unsigned seed) {
	size_t i;
	for (i = 0; i < n; i++) p[i] = (unsigned char)((i * 131u + seed * 7u) ^ (i >> 8));
}

static void cpu_name(char *out, size_t sz) {
	snprintf(out, sz, "unknown");
#ifdef __APPLE__
	sysctlbyname("machdep.cpu.brand_string", out, &sz, NULL, 0);
#else
	{
		FILE *f = fopen("/proc/cpuinfo", "r");
		char line[256];
		if (!f) return;
		while (fgets(line, sizeof(line), f)) {
			char *c = strchr(line, ':');
			if (!strncmp(line, "model name", 10) && c) {
				snprintf(out, sz, "%s", c + 2);
				out[strcspn(out, "\n")] = 0;
				break;
			}
		}
		fclose(f);
	}
#endif
}

int main(int argc, char **argv) {
	static const struct option opts[] = {
		{"time", required_argument, NULL, 't'},
		{"csv", no_argument, NULL, 'c'},
		{NULL, 0, NULL, 0},
	};
	static unsigned char prefix[20480], suffix[256], path[MERKLE_BRANCHES * 32], extranonce[8];
	static const uint32_t prefix_sizes[] = {2048, 8192, 20480};
	T_SV2_MSG_NEW_EXTENDED_MINING_JOB job;
	T_SV2_MSG_SET_NEW_PREV_HASH snph;
	T_SV2_MSG_SUBMIT_SHARES_EXTENDED share;
	T_SV2_NOISE client, server;
	T_BENCH_MSG bm;
	char cpu[128], label[64];
	unsigned char seed[32];
	size_t i;
	int c, r;

	while ((c = getopt_long(argc, argv, "", opts, NULL)) != -1) {
		switch (c) {
			case 't': g_time_ms = atof(optarg); break;
			case 'c': g_csv = true; break;
			default:
				fprintf(stderr, "usage: %s [--time MS] [--csv]\n", argv[0]);
				return 2;
		}
	}

	if (sv2_crypto_init() != SV2_OK) die("crypto_init", 0);
	g_secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	sv2_crypto_random(seed, sizeof(seed));
	if (!g_secp || !secp256k1_context_randomize(g_secp, seed)) die("secp256k1 context", 0);
	if ((r = sv2_noise_responder_keys_init(&g_keys, g_secp, NULL, 3600, (uint32_t)time(NULL))) != SV2_OK) die("keys_init", r);
	memcpy(g_authority_pk, g_keys.authority_pk, 32);

	g_samples = malloc(sizeof(double) * MAX_SAMPLES);
	g_wire = malloc((size_t)MAX_BATCH * MAX_WIRE);
	if (!g_samples || !g_wire) die("malloc", 0);

	cpu_name(cpu, sizeof(cpu));
	if (g_csv) {
		printf("backend,op,median_ns,p99_ns,mean_ns,ops_per_sec,samples,batch,frame_bytes\n");
	} else {
		printf("sv2_bench: protocol backend %s, %s, %.0f ms per row\n", SV2_BENCH_BACKEND, cpu, g_time_ms);
		printf("  %-44s %10s %10s %11s\n", "operation", "median", "p99", "rate");
	}

	bench_handshake();

	// The gateway is the responder: jobs go server -> client, shares
	// client -> server.
	transport_pair(&client, &server);

	fill(suffix, sizeof(suffix), 2);
	fill(path, sizeof(path), 3);
	memset(&job, 0, sizeof(job));
	job.channel_id = 1;
	job.job_id = 0x00010203;
	job.has_min_ntime = false;
	job.version = 0x20000000;
	job.version_rolling_allowed = true;
	job.merkle_path_count = MERKLE_BRANCHES;
	job.merkle_path = sv2_bytes(path, sizeof(path));
	job.coinbase_tx_suffix = sv2_bytes(suffix, sizeof(suffix));
	for (i = 0; i < sizeof(prefix_sizes) / sizeof(prefix_sizes[0]); i++) {
		fill(prefix, prefix_sizes[i], 1);
		job.coinbase_tx_prefix = sv2_bytes(prefix, prefix_sizes[i]);
		snprintf(label, sizeof(label), "NewExtendedMiningJob %u KB", prefix_sizes[i] / 1024);
		bm.name = label;
		bm.msg = &job;
		bm.encode = enc_job;
		bm.decode = dec_job;
		bm.msg_type = SV2_MSG_NEW_EXTENDED_MINING_JOB;
		bench_message(&bm, &server, &client);
	}

	memset(&snph, 0, sizeof(snph));
	snph.channel_id = 1;
	snph.job_id = 0x00010203;
	fill(snph.prev_hash, 32, 4);
	snph.min_ntime = 1760000000;
	snph.nbits = 0x1702c4e4;
	bm.name = "SetNewPrevHash";
	bm.msg = &snph;
	bm.encode = enc_snph;
	bm.decode = dec_snph;
	bm.msg_type = SV2_MSG_SET_NEW_PREV_HASH;
	bench_message(&bm, &server, &client);

	memset(&share, 0, sizeof(share));
	fill(extranonce, sizeof(extranonce), 5);
	share.channel_id = 1;
	share.sequence_number = 42;
	share.job_id = 0x00010203;
	share.nonce = 0xdeadbeef;
	share.ntime = 1760000000;
	share.version = 0x20000000;
	share.extranonce = sv2_bytes(extranonce, sizeof(extranonce));
	bm.name = "SubmitSharesExtended";
	bm.msg = &share;
	bm.encode = enc_share;
	bm.decode = dec_share;
	bm.msg_type = SV2_MSG_SUBMIT_SHARES_EXTENDED;
	bench_message(&bm, &client, &server);

	sv2_noise_clear(&client);
	sv2_noise_clear(&server);
	secp256k1_context_destroy(g_secp);
	free(g_samples);
	free(g_wire);
	return 0;
}
