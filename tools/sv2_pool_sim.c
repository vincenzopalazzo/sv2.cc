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

// sv2_pool_sim: a minimal pool-side SV2 role used for interoperability
// testing.  It runs the Noise handshake as responder, answers
// SetupConnection, opens one standard or extended channel per connection,
// hands out a synthetic job through the future-job + SetNewPrevHash flow
// and validates every submitted share against the job.
//
// It is deliberately single threaded and blocking.  The DATUM integration
// replaces all of this with the gateway's own socket layer; what carries
// over is the message sequence.

#define _POSIX_C_SOURCE 200809L

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_share.h"
#include "sv2_tool_net.h"

#define CHANNEL_ID 1
#define EXTRANONCE_PREFIX_LEN 4
#define POOL_EXTRANONCE_SIZE 8
#define MAX_JOBS 4

typedef struct {
	uint32_t job_id;
	uint32_t version;
	unsigned char prefix[64];
	unsigned char suffix[96];
	unsigned char merkle_path[3 * 32];
	uint8_t merkle_path_count;
	bool active;
} T_JOB;

typedef struct {
	bool setup_done;
	bool channel_open;
	bool extended;
	uint32_t setup_flags;
	unsigned char extranonce_prefix[EXTRANONCE_PREFIX_LEN];
	uint16_t extranonce_size;
	unsigned char target[32];
	unsigned char prev_hash[32];
	uint32_t nbits;
	uint32_t min_ntime;
	T_JOB jobs[MAX_JOBS];
	uint32_t next_job_id;
	uint32_t expected_seq;
	uint32_t accepted;
	uint32_t rejected;
	char user[256];
	// recent share fingerprints for duplicate detection
	unsigned char recent[64][32];
	unsigned int recent_next;
} T_CLIENT;

static unsigned int opt_diff_shift = 12;
static bool opt_once = false;
static bool opt_reject_all = false;

static void fill_random(unsigned char *p, size_t n) {
	sv2_crypto_random(p, n);
}

static int send_msg(T_SV2_TOOL_CONN *c, int len, const char *what) {
	int r;
	if (len < 0) {
		sv2_tool_log("encode %s failed: %d", what, len);
		return len;
	}
	r = sv2_tool_send_frame(c, c->tx + sizeof(c->tx) / 2, (uint32_t)len);
	if (r != SV2_OK) sv2_tool_log("send %s failed: %d", what, r);
	return r;
}

// Encoders write into the upper half of the tx buffer; the lower half is
// the encrypted output.  Keeps every message off the stack.
#define ENC_BUF(c) ((c)->tx + sizeof((c)->tx) / 2)
#define ENC_CAP(c) ((uint32_t)(sizeof((c)->tx) / 2))

static void new_job(T_CLIENT *cl, T_JOB *job) {
	memset(job, 0, sizeof(*job));
	job->job_id = cl->next_job_id++;
	job->version = 0x20000000;
	// A plausible looking coinbase: version, one input, prevout, a script
	// that leaves room for the extranonce, then outputs in the suffix.
	fill_random(job->prefix, sizeof(job->prefix));
	fill_random(job->suffix, sizeof(job->suffix));
	job->merkle_path_count = 3;
	fill_random(job->merkle_path, sizeof(job->merkle_path));
}

static int send_job_and_prev_hash(T_SV2_TOOL_CONN *c, T_CLIENT *cl) {
	T_JOB *job = &cl->jobs[cl->next_job_id % MAX_JOBS];
	int len, r;
	
	new_job(cl, job);
	
	if (cl->extended) {
		T_SV2_MSG_NEW_EXTENDED_MINING_JOB m;
		memset(&m, 0, sizeof(m));
		m.channel_id = CHANNEL_ID;
		m.job_id = job->job_id;
		m.has_min_ntime = false; // future job, activated below
		m.version = job->version;
		m.version_rolling_allowed = true;
		m.merkle_path_count = job->merkle_path_count;
		m.merkle_path = sv2_bytes(job->merkle_path, (uint32_t)job->merkle_path_count * 32);
		m.coinbase_tx_prefix = sv2_bytes(job->prefix, sizeof(job->prefix));
		m.coinbase_tx_suffix = sv2_bytes(job->suffix, sizeof(job->suffix));
		len = sv2_msg_new_extended_mining_job_encode(ENC_BUF(c), ENC_CAP(c), &m);
		r = send_msg(c, len, "NewExtendedMiningJob");
	} else {
		// Standard channel: the pool fixes the whole extranonce (the prefix
		// is all of it) and sends the merkle root it computed.
		T_SV2_MSG_NEW_MINING_JOB m;
		memset(&m, 0, sizeof(m));
		m.channel_id = CHANNEL_ID;
		m.job_id = job->job_id;
		m.has_min_ntime = false;
		m.version = job->version;
		sv2_share_merkle_root(sv2_bytes(job->prefix, sizeof(job->prefix)), sv2_bytes(cl->extranonce_prefix, EXTRANONCE_PREFIX_LEN), sv2_bytes(NULL, 0), sv2_bytes(job->suffix, sizeof(job->suffix)), job->merkle_path, job->merkle_path_count, m.merkle_root);
		len = sv2_msg_new_mining_job_encode(ENC_BUF(c), ENC_CAP(c), &m);
		r = send_msg(c, len, "NewMiningJob");
	}
	if (r != SV2_OK) return r;
	
	{
		T_SV2_MSG_SET_NEW_PREV_HASH m;
		fill_random(cl->prev_hash, 32);
		cl->nbits = 0x1d00ffff;
		cl->min_ntime = sv2_tool_now();
		m.channel_id = CHANNEL_ID;
		m.job_id = job->job_id;
		memcpy(m.prev_hash, cl->prev_hash, 32);
		m.min_ntime = cl->min_ntime;
		m.nbits = cl->nbits;
		len = sv2_msg_set_new_prev_hash_encode(ENC_BUF(c), ENC_CAP(c), &m);
		r = send_msg(c, len, "SetNewPrevHash");
		if (r != SV2_OK) return r;
	}
	{
		unsigned int i;
		for (i = 0; i < MAX_JOBS; i++) cl->jobs[i].active = false;
		job->active = true;
	}
	sv2_tool_log("sent job %u", job->job_id);
	return SV2_OK;
}

static T_JOB *find_job(T_CLIENT *cl, uint32_t job_id) {
	unsigned int i;
	for (i = 0; i < MAX_JOBS; i++) {
		if (cl->jobs[i].job_id == job_id && cl->jobs[i].active) return &cl->jobs[i];
	}
	return NULL;
}

static int reply_share_error(T_SV2_TOOL_CONN *c, uint32_t seq, const char *code) {
	T_SV2_MSG_SUBMIT_SHARES_ERROR e;
	e.channel_id = CHANNEL_ID;
	e.sequence_number = seq;
	e.error_code = sv2_str(code);
	sv2_tool_log("rejected share seq %u: %s", seq, code);
	return send_msg(c, sv2_msg_submit_shares_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "SubmitSharesError");
}

static int handle_share(T_SV2_TOOL_CONN *c, T_CLIENT *cl, uint32_t seq, uint32_t job_id, uint32_t nonce, uint32_t ntime, uint32_t version, T_SV2_BYTES extranonce) {
	T_JOB *job;
	unsigned char root[32], hash[32];
	
	if (!cl->channel_open) return reply_share_error(c, seq, SV2_ERROR_INVALID_CHANNEL_ID);
	job = find_job(cl, job_id);
	if (!job) return reply_share_error(c, seq, SV2_ERROR_INVALID_JOB_ID);
	if (cl->extended && extranonce.len != cl->extranonce_size) return reply_share_error(c, seq, "invalid-extranonce-size");
	if (ntime < cl->min_ntime) return reply_share_error(c, seq, SV2_ERROR_STALE_SHARE);
	// Only the general-purpose bits of the version may be rolled (BIP 320)
	if ((version & ~0x1fffe000u) != (job->version & ~0x1fffe000u)) return reply_share_error(c, seq, "invalid-version");
	
	sv2_share_merkle_root(sv2_bytes(job->prefix, sizeof(job->prefix)), sv2_bytes(cl->extranonce_prefix, EXTRANONCE_PREFIX_LEN), cl->extended ? extranonce : sv2_bytes(NULL, 0), sv2_bytes(job->suffix, sizeof(job->suffix)), job->merkle_path, job->merkle_path_count, root);
	sv2_share_header_hash(version, cl->prev_hash, root, ntime, cl->nbits, nonce, hash);
	if (opt_reject_all || !sv2_share_meets_target(hash, cl->target)) return reply_share_error(c, seq, SV2_ERROR_DIFFICULTY_TOO_LOW);
	
	// The header hash identifies the share completely: same job, nonce,
	// ntime, version and extranonce give the same hash.
	{
		unsigned int i;
		for (i = 0; i < 64; i++) {
			if (memcmp(cl->recent[i], hash, 32) == 0) return reply_share_error(c, seq, "duplicate-share");
		}
		memcpy(cl->recent[cl->recent_next % 64], hash, 32);
		cl->recent_next++;
	}
	
	{
		T_SV2_MSG_SUBMIT_SHARES_SUCCESS s;
		cl->accepted++;
		s.channel_id = CHANNEL_ID;
		s.last_sequence_number = seq;
		s.new_submits_accepted_count = 1;
		s.new_shares_sum = 1;
		sv2_tool_log("accepted share %u (seq %u job %u nonce %08x)", cl->accepted, seq, job_id, nonce);
		return send_msg(c, sv2_msg_submit_shares_success_encode(ENC_BUF(c), ENC_CAP(c), &s), "SubmitSharesSuccess");
	}
}

static int open_channel(T_SV2_TOOL_CONN *c, T_CLIENT *cl, uint32_t request_id, T_SV2_BYTES user, uint16_t min_extranonce_size, bool extended) {
	int len;
	
	if (cl->channel_open) {
		T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR e = { request_id, sv2_str("only-one-channel") };
		return send_msg(c, sv2_msg_open_mining_channel_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "OpenMiningChannelError");
	}
	if (!sv2_str_copy(cl->user, sizeof(cl->user), user) || !cl->user[0]) {
		T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR e = { request_id, sv2_str(SV2_ERROR_UNKNOWN_USER) };
		return send_msg(c, sv2_msg_open_mining_channel_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "OpenMiningChannelError");
	}
	
	cl->extended = extended;
	cl->extranonce_size = POOL_EXTRANONCE_SIZE;
	if (extended && min_extranonce_size > cl->extranonce_size) cl->extranonce_size = min_extranonce_size;
	if (extended && EXTRANONCE_PREFIX_LEN + cl->extranonce_size > SV2_EXTRANONCE_MAX) {
		T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR e = { request_id, sv2_str("extranonce-too-large") };
		return send_msg(c, sv2_msg_open_mining_channel_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "OpenMiningChannelError");
	}
	fill_random(cl->extranonce_prefix, EXTRANONCE_PREFIX_LEN);
	sv2_share_target_from_shift(opt_diff_shift, cl->target);
	cl->channel_open = true;
	cl->expected_seq = 0;
	
	if (extended) {
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS s;
		s.request_id = request_id;
		s.channel_id = CHANNEL_ID;
		memcpy(s.target, cl->target, 32);
		s.extranonce_size = cl->extranonce_size;
		s.extranonce_prefix = sv2_bytes(cl->extranonce_prefix, EXTRANONCE_PREFIX_LEN);
		s.group_channel_id = 0;
		len = sv2_msg_open_extended_mining_channel_success_encode(ENC_BUF(c), ENC_CAP(c), &s);
		if (send_msg(c, len, "OpenExtendedMiningChannelSuccess") != SV2_OK) return -1;
	} else {
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS s;
		s.request_id = request_id;
		s.channel_id = CHANNEL_ID;
		memcpy(s.target, cl->target, 32);
		s.extranonce_prefix = sv2_bytes(cl->extranonce_prefix, EXTRANONCE_PREFIX_LEN);
		s.group_channel_id = 0;
		len = sv2_msg_open_standard_mining_channel_success_encode(ENC_BUF(c), ENC_CAP(c), &s);
		if (send_msg(c, len, "OpenStandardMiningChannelSuccess") != SV2_OK) return -1;
	}
	sv2_tool_log("opened %s channel for %s", extended ? "extended" : "standard", cl->user);
	return send_job_and_prev_hash(c, cl);
}

// Returns SV2_OK to keep going, anything else closes the connection
static int handle_frame(T_SV2_TOOL_CONN *c, T_CLIENT *cl, const unsigned char *frame, uint32_t len) {
	T_SV2_FRAME_HEADER h;
	const unsigned char *payload = frame + SV2_FRAME_HEADER_SIZE;
	uint32_t plen;
	
	if (sv2_frame_header_parse(frame, len, &h) != SV2_OK) return SV2_ERR_INVALID;
	plen = h.msg_length;
	if (sv2_frame_extension(&h) != SV2_EXTENSION_BASE) {
		sv2_tool_log("ignoring extension %u message", sv2_frame_extension(&h));
		return SV2_OK;
	}
	if (sv2_frame_is_channel_msg(&h) != sv2_msg_has_channel_bit(h.msg_type)) {
		sv2_tool_log("channel bit wrong for msg 0x%02x", h.msg_type);
		return SV2_ERR_INVALID;
	}
	
	if (!cl->setup_done && h.msg_type != SV2_MSG_SETUP_CONNECTION) {
		sv2_tool_log("message 0x%02x before SetupConnection", h.msg_type);
		return SV2_ERR_STATE;
	}
	
	switch (h.msg_type) {
		case SV2_MSG_SETUP_CONNECTION: {
			T_SV2_MSG_SETUP_CONNECTION m;
			char vendor[256], firmware[256];
			if (sv2_msg_setup_connection_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			sv2_str_copy(vendor, sizeof(vendor), m.vendor);
			sv2_str_copy(firmware, sizeof(firmware), m.firmware);
			sv2_tool_log("SetupConnection protocol=%u versions=%u..%u flags=0x%x vendor=\"%s\" firmware=\"%s\"", m.protocol, m.min_version, m.max_version, m.flags, vendor, firmware);
			if (m.protocol != SV2_PROTOCOL_MINING) {
				T_SV2_MSG_SETUP_CONNECTION_ERROR e = { 0, sv2_str(SV2_ERROR_UNSUPPORTED_PROTOCOL) };
				send_msg(c, sv2_msg_setup_connection_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "SetupConnectionError");
				return SV2_ERR_INVALID;
			}
			if (m.min_version > SV2_PROTOCOL_VERSION || m.max_version < SV2_PROTOCOL_VERSION) {
				T_SV2_MSG_SETUP_CONNECTION_ERROR e = { 0, sv2_str(SV2_ERROR_PROTOCOL_VERSION_MISMATCH) };
				send_msg(c, sv2_msg_setup_connection_error_encode(ENC_BUF(c), ENC_CAP(c), &e), "SetupConnectionError");
				return SV2_ERR_INVALID;
			}
			cl->setup_flags = m.flags;
			cl->setup_done = true;
			{
				T_SV2_MSG_SETUP_CONNECTION_SUCCESS s = { SV2_PROTOCOL_VERSION, 0 };
				return send_msg(c, sv2_msg_setup_connection_success_encode(ENC_BUF(c), ENC_CAP(c), &s), "SetupConnectionSuccess");
			}
		}
		case SV2_MSG_OPEN_STANDARD_MINING_CHANNEL: {
			T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL m;
			if (sv2_msg_open_standard_mining_channel_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			return open_channel(c, cl, m.request_id, m.user_identity, 0, false);
		}
		case SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL: {
			T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL m;
			if (sv2_msg_open_extended_mining_channel_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			return open_channel(c, cl, m.request_id, m.user_identity, m.min_extranonce_size, true);
		}
		case SV2_MSG_SUBMIT_SHARES_STANDARD: {
			T_SV2_MSG_SUBMIT_SHARES_STANDARD m;
			if (sv2_msg_submit_shares_standard_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			if (m.channel_id != CHANNEL_ID) return reply_share_error(c, m.sequence_number, SV2_ERROR_INVALID_CHANNEL_ID);
			if (cl->extended) return reply_share_error(c, m.sequence_number, "wrong-channel-type");
			return handle_share(c, cl, m.sequence_number, m.job_id, m.nonce, m.ntime, m.version, sv2_bytes(NULL, 0));
		}
		case SV2_MSG_SUBMIT_SHARES_EXTENDED: {
			T_SV2_MSG_SUBMIT_SHARES_EXTENDED m;
			if (sv2_msg_submit_shares_extended_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			if (m.channel_id != CHANNEL_ID) return reply_share_error(c, m.sequence_number, SV2_ERROR_INVALID_CHANNEL_ID);
			if (!cl->extended) return reply_share_error(c, m.sequence_number, "wrong-channel-type");
			return handle_share(c, cl, m.sequence_number, m.job_id, m.nonce, m.ntime, m.version, m.extranonce);
		}
		case SV2_MSG_UPDATE_CHANNEL: {
			T_SV2_MSG_UPDATE_CHANNEL m;
			T_SV2_MSG_SET_TARGET t;
			if (sv2_msg_update_channel_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			sv2_tool_log("UpdateChannel hashrate=%g", (double)m.nominal_hash_rate);
			t.channel_id = CHANNEL_ID;
			memcpy(t.maximum_target, cl->target, 32);
			return send_msg(c, sv2_msg_set_target_encode(ENC_BUF(c), ENC_CAP(c), &t), "SetTarget");
		}
		case SV2_MSG_CLOSE_CHANNEL: {
			T_SV2_MSG_CLOSE_CHANNEL m;
			char reason[256];
			if (sv2_msg_close_channel_decode(payload, plen, &m) != SV2_OK) return SV2_ERR_INVALID;
			sv2_str_copy(reason, sizeof(reason), m.reason_code);
			sv2_tool_log("CloseChannel: %s", reason);
			cl->channel_open = false;
			return SV2_OK;
		}
		default: {
			sv2_tool_log("unhandled message type 0x%02x (%u bytes)", h.msg_type, plen);
			return SV2_OK;
		}
	}
}

static void serve_client(T_SV2_TOOL_CONN *c, secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys) {
	static T_CLIENT cl;
	int r;
	
	memset(&cl, 0, sizeof(cl));
	cl.next_job_id = 1;
	
	if (sv2_noise_init_responder(&c->noise, secp, keys) != SV2_OK) return;
	r = sv2_tool_handshake_responder(c, sv2_tool_now());
	if (r != SV2_OK) {
		sv2_tool_log("handshake failed: %d", r);
		return;
	}
	sv2_tool_log("handshake complete");
	
	for (;;) {
		r = sv2_tool_recv_frame(c);
		if (r < 0) {
			sv2_tool_log("connection closed (%d), accepted=%u", r, cl.accepted);
			break;
		}
		if (handle_frame(c, &cl, c->frame, (uint32_t)r) != SV2_OK) {
			sv2_tool_log("closing connection, accepted=%u", cl.accepted);
			break;
		}
	}
	sv2_noise_clear(&c->noise);
}

static int hex_to_bytes(const char *hex, unsigned char *out, size_t n) {
	size_t i;
	if (strlen(hex) != n * 2) return -1;
	for (i = 0; i < n; i++) {
		unsigned int v;
		if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
		out[i] = (unsigned char)v;
	}
	return 0;
}

static void usage(void) {
	fprintf(stderr,
		"usage: sv2_pool_sim [--addr A] [--port P] [--authority-sk HEX] [--diff-shift N] [--once] [--reject-all]\n"
		"  --addr          listen address (default 127.0.0.1)\n"
		"  --port          listen port (default 34254)\n"
		"  --authority-sk  32 byte authority secret key, hex (default random)\n"
		"  --diff-shift    share target is 2^(256-N)-1 (default 12)\n"
		"  --once          exit after the first client disconnects\n"
		"  --reject-all    reject every share, for client error handling tests\n");
}

int main(int argc, char **argv) {
	static T_SV2_TOOL_CONN conn;
	static const struct option opts[] = {
		{ "addr", required_argument, NULL, 'a' },
		{ "port", required_argument, NULL, 'p' },
		{ "authority-sk", required_argument, NULL, 'k' },
		{ "diff-shift", required_argument, NULL, 'd' },
		{ "once", no_argument, NULL, 'o' },
		{ "reject-all", no_argument, NULL, 'r' },
		{ "help", no_argument, NULL, 'h' },
		{ 0, 0, 0, 0 }
	};
	const char *addr = "127.0.0.1";
	uint16_t port = 34254;
	unsigned char authority_sk[32];
	bool have_sk = false;
	secp256k1_context *secp;
	T_SV2_NOISE_RESPONDER_KEYS keys;
	char b58[64];
	int listen_fd, ch;
	
	while ((ch = getopt_long(argc, argv, "a:p:k:d:orh", opts, NULL)) != -1) {
		switch (ch) {
			case 'a': addr = optarg; break;
			case 'p': port = (uint16_t)atoi(optarg); break;
			case 'k': if (hex_to_bytes(optarg, authority_sk, 32) != 0) { usage(); return 2; } have_sk = true; break;
			case 'd': opt_diff_shift = (unsigned int)atoi(optarg); break;
			case 'o': opt_once = true; break;
			case 'r': opt_reject_all = true; break;
			default: usage(); return 2;
		}
	}
	
	signal(SIGPIPE, SIG_IGN);
	if (sv2_crypto_init() != SV2_OK) return 1;
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	{
		unsigned char seed[32];
		sv2_crypto_random(seed, sizeof(seed));
		if (!secp256k1_context_randomize(secp, seed)) {
			sv2_tool_log("context randomize failed");
			return 1;
		}
	}
	// a test pool signs its own certificate, valid until 2106 like the
	// development credentials of SRI's examples
	if (sv2_noise_responder_keys_init(&keys, secp, have_sk ? authority_sk : NULL, UINT32_MAX, sv2_tool_now()) != SV2_OK) {
		sv2_tool_log("key setup failed");
		return 1;
	}
	sv2_crypto_memzero(authority_sk, sizeof(authority_sk));
	sv2_noise_authority_pk_to_base58(keys.authority_pk, b58, sizeof(b58));
	sv2_tool_log("authority: %s", b58);
	{
		char hex[65];
		sv2_share_hex(keys.authority_pk, 32, hex);
		sv2_tool_log("authority_hex: %s", hex);
	}
	
	listen_fd = sv2_tool_listen(addr, port);
	if (listen_fd < 0) {
		sv2_tool_log("cannot listen on %s:%u", addr, (unsigned)port);
		return 1;
	}
	sv2_tool_log("listening on %s:%u", addr, (unsigned)port);
	
	for (;;) {
		conn.fd = sv2_tool_accept(listen_fd);
		if (conn.fd < 0) continue;
		sv2_tool_log("client connected");
		serve_client(&conn, secp, &keys);
		close(conn.fd);
		if (opt_once) break;
	}
	
	close(listen_fd);
	secp256k1_context_destroy(secp);
	return 0;
}
