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

// sv2_miner_sim: a mining device that talks SV2 the way a Bitaxe does.
// Noise initiator with a pinned authority key, SetupConnection requiring
// version rolling, one extended (or standard) channel, and a CPU nonce loop
// that submits real shares against the job it was given.  With --channels
// it is a proxy's upstream connection instead: several channels on one
// connection, mined in turn, every message routed by its channel id.

#define _POSIX_C_SOURCE 200809L

#include <getopt.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_share.h"
#include "sv2_sha256.h"
#include "sv2_tool_net.h"

#define MAX_JOBS 8

typedef struct {
	bool valid;
	bool active;
	uint32_t job_id;
	uint32_t version;
	bool version_rolling_allowed;
	unsigned char merkle_root[32]; // standard channels
	unsigned char prefix[65536];
	uint32_t prefix_len;
	unsigned char suffix[65536];
	uint32_t suffix_len;
	unsigned char merkle_path[255 * 32];
	uint8_t merkle_path_count;
	uint32_t ntime_roll; // standard channels: ntime offsets already scanned
} T_MINER_JOB;

typedef struct {
	bool open;
	uint32_t request_id;
	bool extended;
	uint32_t channel_id;
	uint32_t group_channel_id; // 0: in no group, as DATUM's server answers
	unsigned char extranonce_prefix[32];
	uint8_t extranonce_prefix_len;
	uint16_t extranonce_size;
	unsigned char target[32];
	bool has_prev_hash;
	unsigned char prev_hash[32];
	uint32_t min_ntime;
	uint32_t nbits;
	T_MINER_JOB jobs[MAX_JOBS];
	uint32_t seq;
	uint32_t accepted;
	uint32_t rejected;
	uint32_t activations;
	// --update-max-target: the UpdateChannel sent once the channel has
	// work, and whether the SetTarget it calls for has come
	bool update_sent;
	bool update_done;
	unsigned char update_max[32];
	time_t update_deadline;
	// --late-job: the min_ntime of the channel's tip, and how long to wait
	// for a job that starts late enough past it
	uint32_t tip_ntime;
	time_t late_deadline;
	uint32_t jobs_received;
} T_MINER;

// --update-max-target's pool difficulty, 0 for none
static uint64_t update_diff;

// --late-job's seconds past the tip, 0 for none
static uint32_t late_job;


// Approximate pool difficulty for a little endian target, for logs only
static double target_to_diff(const unsigned char target[32]) {
	double t = 0.0;
	int i;
	for (i = 31; i >= 0; i--) t = t * 256.0 + (double)target[i];
	if (t <= 0.0) return 0.0;
	// difficulty 1 target is 0x00000000ffff0000000000000000000000000000000000000000000000000000
	return 26959535291011309493156476344723991336010898738574164086137773096960.0 / t;
}

// Bitcoin's CompactSize at *p, moving *p past it; false if it runs out
static bool read_compact_size(const unsigned char *b, size_t len, size_t *p, uint64_t *v) {
	size_t n, k;
	if (*p >= len) return false;
	n = b[*p] < 0xfd ? 0 : (size_t)1 << (b[*p] - 0xfc);
	if (len - *p - 1 < n) return false;
	*v = n ? 0 : b[*p];
	for (k = 0; k < n; k++) *v |= (uint64_t)b[*p + 1 + k] << (8 * k);
	*p += 1 + n;
	return true;
}

// Whether the coinbase is laid out the way SV2 describes it and ESP-Miner
// decodes it for the payouts it shows: the extranonce ends the scriptSig,
// so the suffix is the input's nSequence, the outputs and nLockTime.
static bool extranonce_ends_scriptsig(const T_MINER_JOB *j, size_t extranonce_len) {
	size_t p = 4 + 1 + 36; // version, input count, outpoint
	uint64_t n, l;
	if (j->prefix_len <= p || p + 1 + j->prefix[p] != j->prefix_len + extranonce_len) return false;
	p = 4; // the input's nSequence
	if (!read_compact_size(j->suffix, j->suffix_len, &p, &n)) return false;
	while (n--) {
		p += 8;
		if (!read_compact_size(j->suffix, j->suffix_len, &p, &l) || l > j->suffix_len - p) return false;
		p += (size_t)l;
	}
	return p + 4 == j->suffix_len;
}

#define ENC_BUF(c) ((c)->tx + sizeof((c)->tx) / 2)
#define ENC_CAP(c) ((uint32_t)(sizeof((c)->tx) / 2))

static T_MINER_JOB *job_slot(T_MINER *m, uint32_t job_id) {
	unsigned int i;
	for (i = 0; i < MAX_JOBS; i++) {
		if (m->jobs[i].valid && m->jobs[i].job_id == job_id) return &m->jobs[i];
	}
	for (i = 0; i < MAX_JOBS; i++) {
		if (!m->jobs[i].valid) return &m->jobs[i];
	}
	return &m->jobs[job_id % MAX_JOBS];
}

static T_MINER_JOB *active_job(T_MINER *m) {
	unsigned int i;
	for (i = 0; i < MAX_JOBS; i++) {
		if (m->jobs[i].valid && m->jobs[i].active) return &m->jobs[i];
	}
	return NULL;
}

// Jobs and prev hashes may be addressed to the channel itself or to the
// group channel the pool put it in; SRI's pool sends them to the group.
static bool for_channel(const T_MINER *m, uint32_t channel_id) {
	return channel_id == m->channel_id || (m->group_channel_id != 0 && channel_id == m->group_channel_id);
}

// Returns SV2_OK on a handled message, positive 2 when a share reply
// arrived (accepted or rejected), negative on a fatal problem.
// --late-job: a job that starts late enough past its tip to be mined
static void log_late_job(const T_MINER *m, bool has_min_ntime, uint32_t min_ntime, uint32_t job_id) {
	if (late_job && has_min_ntime && m->has_prev_hash && min_ntime >= m->tip_ntime + late_job) {
		sv2_tool_log("job %u starts %u s after its tip", job_id, min_ntime - m->tip_ntime);
	}
}

static int handle_frame(T_MINER *m, const unsigned char *frame, uint32_t len) {
	T_SV2_FRAME_HEADER h;
	const unsigned char *payload = frame + SV2_FRAME_HEADER_SIZE;
	uint32_t plen;
	
	if (sv2_frame_header_parse(frame, len, &h) != SV2_OK) return SV2_ERR_INVALID;
	plen = h.msg_length;
	if (sv2_frame_extension(&h) != SV2_EXTENSION_BASE) return SV2_OK;
	if (sv2_frame_is_channel_msg(&h) != sv2_msg_has_channel_bit(h.msg_type)) {
		sv2_tool_log("channel bit wrong for msg 0x%02x", h.msg_type);
		return SV2_ERR_INVALID;
	}
	
	switch (h.msg_type) {
		case SV2_MSG_NEW_EXTENDED_MINING_JOB: {
			T_SV2_MSG_NEW_EXTENDED_MINING_JOB j;
			T_MINER_JOB *slot;
			if (sv2_msg_new_extended_mining_job_decode(payload, plen, &j) != SV2_OK) return SV2_ERR_INVALID;
			if (!for_channel(m, j.channel_id)) return SV2_OK;
			slot = job_slot(m, j.job_id);
			memset(slot, 0, sizeof(*slot));
			slot->valid = true;
			slot->job_id = j.job_id;
			slot->version = j.version;
			slot->version_rolling_allowed = j.version_rolling_allowed;
			slot->prefix_len = j.coinbase_tx_prefix.len;
			memcpy(slot->prefix, j.coinbase_tx_prefix.data, slot->prefix_len);
			slot->suffix_len = j.coinbase_tx_suffix.len;
			memcpy(slot->suffix, j.coinbase_tx_suffix.data, slot->suffix_len);
			slot->merkle_path_count = j.merkle_path_count;
			memcpy(slot->merkle_path, j.merkle_path.data, j.merkle_path.len);
			if (!m->extended) {
				// a standard channel in a group gets the group's extended jobs and
				// builds the merkle root with its own extranonce prefix
				sv2_share_merkle_root(sv2_bytes(slot->prefix, slot->prefix_len), sv2_bytes(m->extranonce_prefix, m->extranonce_prefix_len), sv2_bytes(m->extranonce_prefix, 0), sv2_bytes(slot->suffix, slot->suffix_len), slot->merkle_path, slot->merkle_path_count, slot->merkle_root);
			}
			m->jobs_received++;
			if (j.has_min_ntime) {
				// a non-future job replaces the active one on the current chain tip
				unsigned int i;
				for (i = 0; i < MAX_JOBS; i++) m->jobs[i].active = false;
				slot->active = m->has_prev_hash;
				if (j.min_ntime > m->min_ntime) m->min_ntime = j.min_ntime;
			}
			sv2_tool_log("NewExtendedMiningJob id=%u channel=%u future=%d prefix=%u suffix=%u path=%u, extranonce %s", j.job_id, j.channel_id, !j.has_min_ntime, slot->prefix_len, slot->suffix_len, slot->merkle_path_count,
				extranonce_ends_scriptsig(slot, (size_t)m->extranonce_prefix_len + m->extranonce_size) ? "ends the scriptSig" : "not at the end of the scriptSig");
			log_late_job(m, j.has_min_ntime, j.min_ntime, j.job_id);
			return SV2_OK;
		}
		case SV2_MSG_NEW_MINING_JOB: {
			T_SV2_MSG_NEW_MINING_JOB j;
			T_MINER_JOB *slot;
			if (sv2_msg_new_mining_job_decode(payload, plen, &j) != SV2_OK) return SV2_ERR_INVALID;
			if (!for_channel(m, j.channel_id) || m->extended) return SV2_OK;
			slot = job_slot(m, j.job_id);
			memset(slot, 0, sizeof(*slot));
			slot->valid = true;
			slot->job_id = j.job_id;
			slot->version = j.version;
			memcpy(slot->merkle_root, j.merkle_root, 32);
			m->jobs_received++;
			if (j.has_min_ntime) {
				unsigned int i;
				for (i = 0; i < MAX_JOBS; i++) m->jobs[i].active = false;
				slot->active = m->has_prev_hash;
				if (j.min_ntime > m->min_ntime) m->min_ntime = j.min_ntime;
			}
			sv2_tool_log("NewMiningJob id=%u channel=%u future=%d", j.job_id, j.channel_id, !j.has_min_ntime);
			log_late_job(m, j.has_min_ntime, j.min_ntime, j.job_id);
			return SV2_OK;
		}
		case SV2_MSG_SET_NEW_PREV_HASH: {
			T_SV2_MSG_SET_NEW_PREV_HASH p;
			T_MINER_JOB *slot;
			unsigned int i;
			if (sv2_msg_set_new_prev_hash_decode(payload, plen, &p) != SV2_OK) return SV2_ERR_INVALID;
			if (!for_channel(m, p.channel_id)) return SV2_OK;
			memcpy(m->prev_hash, p.prev_hash, 32);
			m->min_ntime = p.min_ntime;
			m->tip_ntime = p.min_ntime;
			m->nbits = p.nbits;
			m->has_prev_hash = true;
			if (late_job && !m->late_deadline) m->late_deadline = time(NULL) + 120;
			for (i = 0; i < MAX_JOBS; i++) m->jobs[i].active = false;
			slot = job_slot(m, p.job_id);
			if (slot->valid && slot->job_id == p.job_id) {
				char hex[65];
				slot->active = true;
				m->activations++;
				sv2_share_hex(p.prev_hash, 32, hex);
				sv2_tool_log("SetNewPrevHash activates job %u on %s", p.job_id, hex);
			} else {
				sv2_tool_log("SetNewPrevHash for unknown job %u", p.job_id);
			}
			return SV2_OK;
		}
		case SV2_MSG_SET_TARGET: {
			T_SV2_MSG_SET_TARGET t;
			if (sv2_msg_set_target_decode(payload, plen, &t) != SV2_OK) return SV2_ERR_INVALID;
			if (t.channel_id != m->channel_id) return SV2_OK;
			memcpy(m->target, t.maximum_target, 32);
			sv2_tool_log("SetTarget diff=%g", target_to_diff(m->target));
			if (m->update_sent) {
				// after an UpdateChannel, no target above its max_target
				if (!sv2_share_meets_target(m->target, m->update_max)) {
					sv2_tool_log("SetTarget above the max_target of UpdateChannel");
					return SV2_ERR_INVALID;
				}
				if (!m->update_done) {
					// the jobs sent before it keep the target they were sent
					// at, so the next share waits for one sent after it
					unsigned int i;
					for (i = 0; i < MAX_JOBS; i++) m->jobs[i].active = false;
					sv2_tool_log("SetTarget at or below the new max_target");
				}
				m->update_done = true;
			}
			return SV2_OK;
		}
		case SV2_MSG_UPDATE_CHANNEL_ERROR: {
			T_SV2_MSG_UPDATE_CHANNEL_ERROR e;
			char code[256];
			if (sv2_msg_update_channel_error_decode(payload, plen, &e) != SV2_OK) return SV2_ERR_INVALID;
			sv2_str_copy(code, sizeof(code), e.error_code);
			sv2_tool_log("UpdateChannel.Error: %s channel=%08x", code, e.channel_id);
			return SV2_ERR_STATE;
		}
		case SV2_MSG_SUBMIT_SHARES_SUCCESS: {
			T_SV2_MSG_SUBMIT_SHARES_SUCCESS s;
			if (sv2_msg_submit_shares_success_decode(payload, plen, &s) != SV2_OK) return SV2_ERR_INVALID;
			m->accepted += s.new_submits_accepted_count;
			sv2_tool_log("SubmitSharesSuccess last_seq=%u accepted=%u sum=%llu channel=%08x", s.last_sequence_number, s.new_submits_accepted_count, (unsigned long long)s.new_shares_sum, s.channel_id);
			return 2;
		}
		case SV2_MSG_SUBMIT_SHARES_ERROR: {
			T_SV2_MSG_SUBMIT_SHARES_ERROR e;
			char code[256];
			if (sv2_msg_submit_shares_error_decode(payload, plen, &e) != SV2_OK) return SV2_ERR_INVALID;
			sv2_str_copy(code, sizeof(code), e.error_code);
			m->rejected++;
			sv2_tool_log("SubmitSharesError seq=%u: %s channel=%08x", e.sequence_number, code, e.channel_id);
			return 2;
		}
		case SV2_MSG_SET_EXTRANONCE_PREFIX: {
			T_SV2_MSG_SET_EXTRANONCE_PREFIX p;
			if (sv2_msg_set_extranonce_prefix_decode(payload, plen, &p) != SV2_OK) return SV2_ERR_INVALID;
			if (p.channel_id != m->channel_id) return SV2_OK;
			m->extranonce_prefix_len = (uint8_t)p.extranonce_prefix.len;
			memcpy(m->extranonce_prefix, p.extranonce_prefix.data, p.extranonce_prefix.len);
			sv2_tool_log("SetExtranoncePrefix");
			return SV2_OK;
		}
		case SV2_MSG_CLOSE_CHANNEL: {
			sv2_tool_log("CloseChannel from pool");
			return SV2_ERR_STATE;
		}
		case SV2_MSG_RECONNECT: {
			sv2_tool_log("Reconnect from pool");
			return SV2_ERR_STATE;
		}
		default: {
			sv2_tool_log("unhandled message type 0x%02x (%u bytes)", h.msg_type, plen);
			return SV2_OK;
		}
	}
}


// The connection's channels.  With one, messages for any other channel id
// are ignored as before; with several, a message for a channel that was
// never opened is a protocol error, and one for a channel we closed is
// dropped (it may have been sent before the server saw the close).
static T_MINER *miners;
static int nminers;
static uint32_t closed_ids[64];
static int nclosed;

static T_MINER *miner_by_channel(uint32_t channel_id) {
	int i;
	for (i = 0; i < nminers; i++) {
		if (miners[i].open && miners[i].channel_id == channel_id) return &miners[i];
	}
	return NULL;
}

static bool was_closed(uint32_t channel_id) {
	int i;
	for (i = 0; i < nclosed; i++) {
		if (closed_ids[i] == channel_id) return true;
	}
	return false;
}

// handle_frame() for the channel the message names
static int dispatch_frame(const unsigned char *frame, uint32_t len) {
	T_SV2_FRAME_HEADER h;
	T_MINER *m;
	uint32_t channel_id;
	
	if (sv2_frame_header_parse(frame, len, &h) != SV2_OK) return SV2_ERR_INVALID;
	if (!sv2_frame_is_channel_msg(&h) || h.msg_length < 4) return handle_frame(&miners[0], frame, len);
	channel_id = (uint32_t)frame[6] | ((uint32_t)frame[7] << 8) | ((uint32_t)frame[8] << 16) | ((uint32_t)frame[9] << 24);
	m = miner_by_channel(channel_id);
	if (m) return handle_frame(m, frame, len);
	if (channel_id != 0) {
		// a message for a group channel is for every channel in the group
		bool in_group = false;
		int i, r = SV2_OK;
		for (i = 0; i < nminers; i++) {
			if (!miners[i].open || miners[i].group_channel_id != channel_id) continue;
			in_group = true;
			r = handle_frame(&miners[i], frame, len);
			if (r < 0) return r;
		}
		if (in_group) return r;
	}
	if (nminers == 1 || was_closed(channel_id)) return SV2_OK;
	sv2_tool_log("message 0x%02x for channel %08x, which was never opened", h.msg_type, channel_id);
	return SV2_ERR_INVALID;
}

// the next frame, from what is buffered first
static int next_frame(T_SV2_TOOL_CONN *c) {
	int r = sv2_tool_buffered_frame(c);
	if (r != SV2_NEED_MORE) return r;
	return sv2_tool_recv_frame(c);
}

static int mine_threads = 0;
static uint32_t want_shares = 1;

typedef struct {
	uint32_t version;
	const unsigned char *prev_hash;
	const unsigned char *merkle_root;
	uint32_t ntime;
	uint32_t nbits;
	uint32_t nonce_start;
	uint32_t nonce_count;
	const unsigned char *target;
	volatile int *stop;
	volatile int *done;
	int found;
	uint32_t nonce;
	unsigned char hash[32];
} T_SCAN_JOB;

static void *scan_thread(void *arg) {
	T_SCAN_JOB *j = arg;
	j->found = sv2_share_scan(j->version, j->prev_hash, j->merkle_root, j->ntime, j->nbits, j->nonce_start, j->nonce_count, j->target, &j->nonce, j->hash, j->stop);
	if (j->found) *j->stop = 1;
	__sync_fetch_and_add(j->done, 1);
	return NULL;
}

// While the scan threads run, watch the socket: a SetNewPrevHash or a job
// that replaces the active one makes the current scan pointless, so it is
// abandoned the way a real miner drops stale work.  So is a share verdict
// that gives this channel all the shares it was asked for.  Messages for the
// other channels are handled on the way.  Returns 1 when the scan finished
// on its own, 0 when it was abandoned, negative on a connection problem.
static int watch_socket_while_scanning(T_SV2_TOOL_CONN *c, T_MINER *m, T_MINER_JOB *job, volatile int *stop, volatile int *done, int nthreads) {
	struct pollfd pfd;
	uint32_t activations = m->activations;
	for (;;) {
		int r;
		if (*done >= nthreads) return 1;
		r = sv2_tool_buffered_frame(c);
		if (r == SV2_NEED_MORE) {
			pfd.fd = c->fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			r = poll(&pfd, 1, 100);
			if (r <= 0) continue;
			r = sv2_tool_recv_frame(c);
		}
		if (r < 0) return r;
		r = dispatch_frame(c->frame, (uint32_t)r);
		if (r < 0) return -1;
		if (r == 2 && (m->accepted >= want_shares || m->rejected >= want_shares)) {
			*stop = 1;
			return 0;
		}
		if (m->activations != activations || !job->active) {
			sv2_tool_log("work changed, abandoning the current scan");
			*stop = 1;
			return 0;
		}
	}
}

static int mine_and_submit(T_SV2_TOOL_CONN *c, T_MINER *m, T_MINER_JOB *job) {
	unsigned char extranonce[32], root[32], hash[32];
	uint32_t nonce = 0, ntime = m->min_ntime, version = job->version;
	int nthreads = mine_threads > 0 ? mine_threads : (int)sysconf(_SC_NPROCESSORS_ONLN);
	pthread_t threads[64];
	T_SCAN_JOB jobs[64];
	volatile int stop = 0;
	volatile int done = 0;
	uint64_t t0, t1;
	bool found = false;
	int i, pass;
	
	if (nthreads < 1) nthreads = 1;
	if (nthreads > 64) nthreads = 64;
	
	if (job->version_rolling_allowed) version |= 0x00002000; // roll one BIP 320 bit to prove it is honoured
	t0 = (uint64_t)time(NULL);
	
	// Each pass covers the whole nonce space for one coinbase/ntime; when it
	// is exhausted, roll the extranonce (extended channel) or ntime
	// (standard channel, fixed coinbase) and go again, like a real miner.
	for (pass = 0; !found && pass < 64; pass++) {
	sv2_crypto_random(extranonce, sizeof(extranonce));
	if (m->extended) {
		sv2_share_merkle_root(sv2_bytes(job->prefix, job->prefix_len), sv2_bytes(m->extranonce_prefix, m->extranonce_prefix_len), sv2_bytes(extranonce, m->extranonce_size), sv2_bytes(job->suffix, job->suffix_len), job->merkle_path, job->merkle_path_count, root);
	} else {
		// a fresh ntime per pass, kept across calls so a second share on
		// the same job is not the first one found again
		memcpy(root, job->merkle_root, 32);
		ntime = m->min_ntime + job->ntime_roll++;
	}
	stop = 0;
	done = 0;
	for (i = 0; i < nthreads; i++) {
		jobs[i].done = &done;
		jobs[i].version = version;
		jobs[i].prev_hash = m->prev_hash;
		jobs[i].merkle_root = root;
		jobs[i].ntime = ntime;
		jobs[i].nbits = m->nbits;
		jobs[i].nonce_start = (uint32_t)(((uint64_t)0x100000000ULL * (uint64_t)i) / (uint64_t)nthreads);
		jobs[i].nonce_count = (uint32_t)(((uint64_t)0x100000000ULL * (uint64_t)(i + 1)) / (uint64_t)nthreads - jobs[i].nonce_start);
		jobs[i].target = m->target;
		jobs[i].stop = &stop;
		jobs[i].found = 0;
		if (pthread_create(&threads[i], NULL, scan_thread, &jobs[i]) != 0) {
			sv2_tool_log("cannot start scan thread %d", i);
			stop = 1;
			nthreads = i;
			break;
		}
	}
	{
		int w = watch_socket_while_scanning(c, m, job, &stop, &done, nthreads);
		for (i = 0; i < nthreads; i++) {
			pthread_join(threads[i], NULL);
			if (jobs[i].found && !found && w != 0) {
				found = true;
				nonce = jobs[i].nonce;
				memcpy(hash, jobs[i].hash, 32);
			}
		}
		if (w < 0) return SV2_ERR_TRUNCATED;
		if (w == 0) return SV2_NEED_MORE; // caller picks up the new job
	}
	if (!found) sv2_tool_log("nonce space exhausted on pass %d, rolling %s", pass + 1, m->extended ? "extranonce" : "ntime");
	}
	t1 = (uint64_t)time(NULL);
	if (!found) {
		sv2_tool_log("no share after %d passes (%d threads, %llu s)", pass, nthreads, (unsigned long long)(t1 - t0));
		return SV2_ERR_INVALID;
	}
	
	{
		char hex[65];
		sv2_share_hex(hash, 32, hex);
		sv2_tool_log("found share nonce %08x after %llu s on %d threads, channel %08x: %s", nonce, (unsigned long long)(t1 - t0), nthreads, m->channel_id, hex);
	}
	
	if (m->extended) {
		T_SV2_MSG_SUBMIT_SHARES_EXTENDED s;
		s.channel_id = m->channel_id;
		s.sequence_number = m->seq++;
		s.job_id = job->job_id;
		s.nonce = nonce;
		s.ntime = ntime;
		s.version = version;
		s.extranonce = sv2_bytes(extranonce, m->extranonce_size);
		return sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_submit_shares_extended_encode(ENC_BUF(c), ENC_CAP(c), &s));
	} else {
		T_SV2_MSG_SUBMIT_SHARES_STANDARD s;
		s.channel_id = m->channel_id;
		s.sequence_number = m->seq++;
		s.job_id = job->job_id;
		s.nonce = nonce;
		s.ntime = ntime;
		s.version = version;
		return sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_submit_shares_standard_encode(ENC_BUF(c), ENC_CAP(c), &s));
	}
}

// A miner that wants harder work than it was given: UpdateChannel with the
// max_target of --update-max-target.  The pool MUST accept a max_target
// below the channel's target and answer it with a SetTarget at or below
// it (spec 5.3.7); the miner waits for that before mining on.
static int update_channel(T_SV2_TOOL_CONN *c, T_MINER *m) {
	T_SV2_MSG_UPDATE_CHANNEL u;
	unsigned int shift = 32;
	u.channel_id = m->channel_id;
	u.nominal_hash_rate = 1.0e6f;
	// difficulty 2^k's target is just under 2^(224 - k), so the easiest
	// max_target that still asks for it has the top 32 + k bits clear
	while (shift < 95 && ((uint64_t)1 << (shift - 32)) < update_diff) shift++;
	sv2_share_target_from_shift(shift, u.maximum_target);
	memcpy(m->update_max, u.maximum_target, 32);
	m->update_sent = true;
	m->update_deadline = time(NULL) + 30;
	// a max_target that does not lower the target calls for no SetTarget
	m->update_done = sv2_share_meets_target(m->target, m->update_max);
	sv2_tool_log("UpdateChannel max_target diff=%llu on channel %08x, %s the target of diff=%g", (unsigned long long)update_diff, m->channel_id, m->update_done ? "at or above" : "below", target_to_diff(m->target));
	return sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_update_channel_encode(ENC_BUF(c), ENC_CAP(c), &u));
}

static const char *open_user;

// Ask for channel m; the answer comes back through open_channels()
static int request_channel(T_SV2_TOOL_CONN *c, T_MINER *m, uint32_t request_id) {
	m->request_id = request_id;
	if (m->extended) {
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL o;
		o.request_id = request_id;
		o.user_identity = sv2_str(open_user);
		o.nominal_hash_rate = 1.0e6f;
		memset(o.max_target, 0xFF, 32);
		o.min_extranonce_size = 8;
		return sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_open_extended_mining_channel_encode(ENC_BUF(c), ENC_CAP(c), &o));
	} else {
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL o;
		o.request_id = request_id;
		o.user_identity = sv2_str(open_user);
		o.nominal_hash_rate = 1.0e6f;
		memset(o.max_target, 0xFF, 32);
		return sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_open_standard_mining_channel_encode(ENC_BUF(c), ENC_CAP(c), &o));
	}
}

static T_MINER *miner_by_request(uint32_t request_id) {
	int i;
	for (i = 0; i < nminers; i++) {
		if (!miners[i].open && miners[i].request_id == request_id) return &miners[i];
	}
	return NULL;
}

// Read until every requested channel is open; the jobs of the channels that
// open first arrive in between and are handled as they come.
static int open_channels(T_SV2_TOOL_CONN *c) {
	int pending = 0, i, r;
	for (i = 0; i < nminers; i++) {
		if (!miners[i].open && miners[i].request_id) pending++;
	}
	while (pending > 0) {
		T_SV2_FRAME_HEADER h;
		T_MINER *m;
		r = next_frame(c);
		if (r < 0 || sv2_frame_header_parse(c->frame, (uint32_t)r, &h) != SV2_OK) return 1;
		if (h.msg_type == SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS) {
			T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS ok;
			if (sv2_msg_open_extended_mining_channel_success_decode(c->frame + 6, h.msg_length, &ok) != SV2_OK) return 1;
			m = miner_by_request(ok.request_id);
			if (!m || !m->extended) {
				sv2_tool_log("OpenExtendedMiningChannelSuccess for request %u, which did not ask for one", ok.request_id);
				return 1;
			}
			if (ok.extranonce_size < 8 || ok.extranonce_size + ok.extranonce_prefix.len > 32) {
				sv2_tool_log("unacceptable extranonce layout");
				return 1;
			}
			m->channel_id = ok.channel_id;
			m->group_channel_id = ok.group_channel_id;
			memcpy(m->target, ok.target, 32);
			m->extranonce_size = ok.extranonce_size;
			m->extranonce_prefix_len = (uint8_t)ok.extranonce_prefix.len;
			memcpy(m->extranonce_prefix, ok.extranonce_prefix.data, ok.extranonce_prefix.len);
			sv2_tool_log("OpenExtendedMiningChannelSuccess channel=%u group=%u extranonce_size=%u prefix_len=%u diff=%g", ok.channel_id, ok.group_channel_id, ok.extranonce_size, (unsigned)ok.extranonce_prefix.len, target_to_diff(m->target));
		} else if (h.msg_type == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS) {
			T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS ok;
			if (sv2_msg_open_standard_mining_channel_success_decode(c->frame + 6, h.msg_length, &ok) != SV2_OK) return 1;
			m = miner_by_request(ok.request_id);
			if (!m || m->extended) {
				sv2_tool_log("OpenStandardMiningChannelSuccess for request %u, which did not ask for one", ok.request_id);
				return 1;
			}
			m->channel_id = ok.channel_id;
			m->group_channel_id = ok.group_channel_id;
			memcpy(m->target, ok.target, 32);
			// the whole extranonce, also what a group's extended jobs need
			m->extranonce_prefix_len = (uint8_t)ok.extranonce_prefix.len;
			memcpy(m->extranonce_prefix, ok.extranonce_prefix.data, ok.extranonce_prefix.len);
			sv2_tool_log("OpenStandardMiningChannelSuccess channel=%u group=%u prefix_len=%u diff=%g", ok.channel_id, ok.group_channel_id, (unsigned)ok.extranonce_prefix.len, target_to_diff(m->target));
		} else if (h.msg_type == SV2_MSG_OPEN_MINING_CHANNEL_ERROR) {
			T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR e;
			char code[256] = "";
			if (sv2_msg_open_mining_channel_error_decode(c->frame + 6, h.msg_length, &e) == SV2_OK) sv2_str_copy(code, sizeof(code), e.error_code);
			sv2_tool_log("channel open rejected: %s", code);
			return 1;
		} else {
			if (dispatch_frame(c->frame, (uint32_t)r) < 0) return 1;
			continue;
		}
		// every channel the connection ever had is a different miner: its
		// own channel id and its own extranonce prefix
		if (was_closed(m->channel_id)) {
			sv2_tool_log("channel id %08x reused after its channel closed", m->channel_id);
			return 1;
		}
		for (i = 0; i < nminers; i++) {
			if (!miners[i].open) continue;
			if (miners[i].channel_id == m->channel_id) {
				sv2_tool_log("channel id %08x handed out twice on one connection", m->channel_id);
				return 1;
			}
			if (miners[i].extranonce_prefix_len >= 4 && m->extranonce_prefix_len >= 4 && memcmp(miners[i].extranonce_prefix, m->extranonce_prefix, 4) == 0) {
				sv2_tool_log("channels %08x and %08x share the extranonce prefix", miners[i].channel_id, m->channel_id);
				return 1;
			}
		}
		m->open = true;
		pending--;
	}
	return 0;
}

// Close the last channel, check that a share on it is refused as for an
// unknown channel while the connection stays up, then open a replacement
// on the same connection, which must get a channel id never used on it.
static int churn_last_channel(T_SV2_TOOL_CONN *c, uint32_t request_id) {
	T_MINER *m = &miners[nminers - 1];
	uint32_t closed = m->channel_id;
	int r;
	
	{
		T_SV2_MSG_CLOSE_CHANNEL cc;
		cc.channel_id = closed;
		cc.reason_code = sv2_str("sim-churn");
		if (sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_close_channel_encode(ENC_BUF(c), ENC_CAP(c), &cc)) != SV2_OK) return 1;
	}
	m->open = false;
	if (nclosed < (int)(sizeof(closed_ids) / sizeof(closed_ids[0]))) closed_ids[nclosed++] = closed;
	sv2_tool_log("CloseChannel sent for channel %08x", closed);
	
	if (m->extended) {
		T_SV2_MSG_SUBMIT_SHARES_EXTENDED s;
		unsigned char en[8] = { 0 };
		memset(&s, 0, sizeof(s));
		s.channel_id = closed;
		s.sequence_number = 0xC1053D;
		s.extranonce = sv2_bytes(en, 8);
		r = sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_submit_shares_extended_encode(ENC_BUF(c), ENC_CAP(c), &s));
	} else {
		T_SV2_MSG_SUBMIT_SHARES_STANDARD s;
		memset(&s, 0, sizeof(s));
		s.channel_id = closed;
		s.sequence_number = 0xC1053D;
		r = sv2_tool_send_frame(c, ENC_BUF(c), (uint32_t)sv2_msg_submit_shares_standard_encode(ENC_BUF(c), ENC_CAP(c), &s));
	}
	if (r != SV2_OK) return 1;
	for (;;) {
		T_SV2_FRAME_HEADER h;
		r = next_frame(c);
		if (r < 0 || sv2_frame_header_parse(c->frame, (uint32_t)r, &h) != SV2_OK) {
			sv2_tool_log("connection lost after closing a channel: %d", r);
			return 1;
		}
		if (h.msg_type == SV2_MSG_SUBMIT_SHARES_ERROR) {
			T_SV2_MSG_SUBMIT_SHARES_ERROR e;
			char code[256] = "";
			if (sv2_msg_submit_shares_error_decode(c->frame + 6, h.msg_length, &e) != SV2_OK) return 1;
			if (e.channel_id == closed && e.sequence_number == 0xC1053D) {
				sv2_str_copy(code, sizeof(code), e.error_code);
				if (strcmp(code, "invalid-channel-id") != 0) {
					sv2_tool_log("share on closed channel %08x answered with %s", closed, code);
					return 1;
				}
				sv2_tool_log("share on closed channel %08x refused: %s", closed, code);
				break;
			}
		} else if (h.msg_type == SV2_MSG_SUBMIT_SHARES_SUCCESS) {
			T_SV2_MSG_SUBMIT_SHARES_SUCCESS ok;
			if (sv2_msg_submit_shares_success_decode(c->frame + 6, h.msg_length, &ok) != SV2_OK) return 1;
			if (ok.channel_id == closed) {
				sv2_tool_log("share on closed channel %08x accepted", closed);
				return 1;
			}
		}
		if (dispatch_frame(c->frame, (uint32_t)r) < 0) return 1;
	}
	
	{
		bool extended = m->extended;
		memset(m, 0, sizeof(*m));
		m->extended = extended;
	}
	if (request_channel(c, m, request_id) != SV2_OK) return 1;
	if (open_channels(c)) return 1;
	sv2_tool_log("replacement channel %08x for closed %08x", m->channel_id, closed);
	return 0;
}

static void usage(void) {
	fprintf(stderr,
		"usage: sv2_miner_sim [--host H] [--port P] [--authority B58] [--user U] [--shares N] [--standard]\n"
		"  --host       pool host (default 127.0.0.1)\n"
		"  --port       pool port (default 34254)\n"
		"  --authority  pool authority public key, base58 (default: unauthenticated)\n"
		"  --authority-hex  the same key as 64 hex characters\n"
		"  --user       user identity (default bc1qexample.sim); with several channels\n"
		"               each gets it with .<n> appended\n"
		"  --shares     stop after N accepted shares on every channel (default 1)\n"
		"  --jobs       do not mine; exit 0 after N job activations (SetNewPrevHash)\n"
		"               on every channel\n"
		"  --new-jobs   do not mine; exit 0 after N jobs of any kind on every channel,\n"
		"               for pools that send a new job long before a new block\n"
		"  --threads    CPU threads for the nonce search (default: all)\n"
		"  --standard   open standard channels instead of extended ones\n"
		"  --channels   open N channels on the one connection (default 1)\n"
		"  --mixed      with --channels, every other channel is a standard one\n"
		"  --churn      with --channels, once every channel has a share: close the\n"
		"               last one, check a share on it is refused, open a replacement\n"
		"  --hold-answers MS  with --channels, send the opens with a receive buffer too\n"
		"               small for the answers and read nothing for MS ms, so the\n"
		"               pool's write buffer fills however the opens arrive\n"
		"  --vendor     the vendor in SetupConnection (default sv2.cc); bitaxe gets\n"
		"               what a gateway gives a Bitaxe\n"
		"  --update-max-target D  once a channel has work, send UpdateChannel with\n"
		"               the max_target of pool difficulty D, a power of two; fail\n"
		"               on UpdateChannel.Error or without a SetTarget at or below it\n"
		"  --late-job S  mine only on a job whose min_ntime is at least S seconds\n"
		"               past its tip's; fail without one in 120 s of the first tip\n");
}

int main(int argc, char **argv) {
	static T_SV2_TOOL_CONN conn;
	int hold_ms = 0;
	static const struct option opts[] = {
		{ "host", required_argument, NULL, 'H' },
		{ "port", required_argument, NULL, 'p' },
		{ "authority", required_argument, NULL, 'a' },
		{ "authority-hex", required_argument, NULL, 'x' },
		{ "user", required_argument, NULL, 'u' },
		{ "shares", required_argument, NULL, 's' },
		{ "jobs", required_argument, NULL, 'j' },
		{ "new-jobs", required_argument, NULL, 'N' },
		{ "threads", required_argument, NULL, 't' },
		{ "standard", no_argument, NULL, 'S' },
		{ "channels", required_argument, NULL, 'n' },
		{ "mixed", no_argument, NULL, 'M' },
		{ "churn", no_argument, NULL, 'C' },
		{ "hold-answers", required_argument, NULL, 'A' },
		{ "vendor", required_argument, NULL, 'V' },
		{ "update-max-target", required_argument, NULL, 'U' },
		{ "late-job", required_argument, NULL, 'L' },
		{ "help", no_argument, NULL, 'h' },
		{ 0, 0, 0, 0 }
	};
	const char *host = "127.0.0.1";
	const char *user = "bc1qexample.sim";
	const char *vendor = "sv2.cc";
	char **users;
	uint16_t port = 34254;
	uint32_t want_jobs = 0;
	uint32_t want_new_jobs = 0;
	bool standard = false, mixed = false, churn = false, churned = false;
	unsigned char authority_pk[32];
	bool have_authority = false;
	secp256k1_context *secp;
	int ch, r, i;
	
	nminers = 1;
	while ((ch = getopt_long(argc, argv, "H:p:a:x:u:s:j:N:t:Sn:MChA:V:U:L:", opts, NULL)) != -1) {
		switch (ch) {
			case 'H': host = optarg; break;
			case 'p': port = (uint16_t)atoi(optarg); break;
			case 'a':
				if (sv2_noise_authority_pk_from_base58(optarg, authority_pk) != SV2_OK) {
					sv2_tool_log("bad authority key");
					return 2;
				}
				have_authority = true;
				break;
			case 'x': {
				size_t k;
				if (strlen(optarg) != 64) { sv2_tool_log("bad authority hex"); return 2; }
				for (k = 0; k < 32; k++) {
					unsigned int v;
					if (sscanf(optarg + k * 2, "%2x", &v) != 1) { sv2_tool_log("bad authority hex"); return 2; }
					authority_pk[k] = (unsigned char)v;
				}
				have_authority = true;
				break;
			}
			case 'u': user = optarg; break;
			case 's': want_shares = (uint32_t)atoi(optarg); break;
			case 'j': want_jobs = (uint32_t)atoi(optarg); break;
			case 'N': want_new_jobs = (uint32_t)atoi(optarg); break;
			case 't': mine_threads = atoi(optarg); break;
			case 'S': standard = true; break;
			case 'n': nminers = atoi(optarg); break;
			case 'M': mixed = true; break;
			case 'C': churn = true; break;
			case 'A': hold_ms = atoi(optarg); break;
			case 'V': vendor = optarg; break;
			case 'U': update_diff = strtoull(optarg, NULL, 10); break;
			case 'L': late_job = (uint32_t)strtoul(optarg, NULL, 10); break;
			default: usage(); return 2;
		}
	}
	// --update-max-target and --late-job need a share to mine
	if (nminers < 1 || nminers > 1024 || (churn && nminers < 2) || ((update_diff || late_job) && (want_jobs || want_new_jobs))) {
		usage();
		return 2;
	}
	
	signal(SIGPIPE, SIG_IGN);
	if (sv2_crypto_init() != SV2_OK) return 1;
	if (!sv2_share_scan_selftest()) {
		sv2_tool_log("SHA-256 self-test failed (%s backend)", sv2_sha256_backend());
		return 1;
	}
	sv2_tool_log("hashing with %s", sv2_sha256_backend());
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	{
		unsigned char seed[32];
		sv2_crypto_random(seed, sizeof(seed));
		if (!secp256k1_context_randomize(secp, seed)) {
			sv2_tool_log("context randomize failed");
			return 1;
		}
	}
	
	miners = calloc((size_t)nminers, sizeof(*miners));
	users = calloc((size_t)nminers, sizeof(*users));
	if (!miners || !users) return 1;
	for (i = 0; i < nminers; i++) {
		miners[i].extended = !standard && !(mixed && (i & 1));
		// one worker per channel, the way a proxy passes on its miners
		users[i] = malloc(strlen(user) + 16);
		if (!users[i]) return 1;
		if (nminers == 1) {
			strcpy(users[i], user);
		} else {
			snprintf(users[i], strlen(user) + 16, "%s.%d", user, i + 1);
		}
	}
	
	// a receive buffer that cannot take the answers to a burst of opens:
	// with nothing read for a while, the pool's sends back up and its own
	// write buffer has to hold its jobs back
	if (hold_ms > 0) sv2_tool_connect_rcvbuf = 4096;
	conn.fd = sv2_tool_connect(host, port);
	if (conn.fd < 0) {
		sv2_tool_log("connect to %s:%u failed", host, (unsigned)port);
		return 1;
	}
	if (sv2_noise_init_initiator(&conn.noise, secp, have_authority ? authority_pk : NULL) != SV2_OK) return 1;
	r = sv2_tool_handshake_initiator(&conn, sv2_tool_now());
	if (r != SV2_OK) {
		sv2_tool_log("handshake failed: %d%s", r, r == SV2_ERR_CERT ? " (certificate rejected)" : "");
		return 1;
	}
	sv2_tool_log("handshake complete, responder %s", conn.noise.cert.authenticated ? "authenticated" : "NOT authenticated");
	
	{
		T_SV2_MSG_SETUP_CONNECTION s;
		memset(&s, 0, sizeof(s));
		s.protocol = SV2_PROTOCOL_MINING;
		s.min_version = SV2_PROTOCOL_VERSION;
		s.max_version = SV2_PROTOCOL_VERSION;
		s.flags = SV2_SETUP_FLAG_REQUIRES_VERSION_ROLLING;
		s.endpoint_host = sv2_str(host);
		s.endpoint_port = port;
		s.vendor = sv2_str(vendor);
		s.hardware_version = sv2_str("sim");
		s.firmware = sv2_str("sv2_miner_sim 0.1");
		s.device_id = sv2_str("");
		r = sv2_tool_send_frame(&conn, ENC_BUF(&conn), (uint32_t)sv2_msg_setup_connection_encode(ENC_BUF(&conn), ENC_CAP(&conn), &s));
		if (r != SV2_OK) return 1;
	}
	{
		T_SV2_FRAME_HEADER h;
		T_SV2_MSG_SETUP_CONNECTION_SUCCESS ok;
		r = sv2_tool_recv_frame(&conn);
		if (r < 0 || sv2_frame_header_parse(conn.frame, (uint32_t)r, &h) != SV2_OK) return 1;
		if (h.msg_type == SV2_MSG_SETUP_CONNECTION_ERROR) {
			T_SV2_MSG_SETUP_CONNECTION_ERROR e;
			char code[256] = "";
			if (sv2_msg_setup_connection_error_decode(conn.frame + 6, h.msg_length, &e) == SV2_OK) sv2_str_copy(code, sizeof(code), e.error_code);
			sv2_tool_log("SetupConnection rejected: %s", code);
			return 1;
		}
		if (h.msg_type != SV2_MSG_SETUP_CONNECTION_SUCCESS) {
			sv2_tool_log("SetupConnection rejected (msg 0x%02x)", h.msg_type);
			return 1;
		}
		if (sv2_msg_setup_connection_success_decode(conn.frame + 6, h.msg_length, &ok) != SV2_OK) return 1;
		if (ok.flags & SV2_SETUP_SUCCESS_FLAG_REQUIRES_FIXED_VERSION) {
			sv2_tool_log("pool requires a fixed version, giving up");
			return 1;
		}
		if ((standard || mixed) && (ok.flags & SV2_SETUP_SUCCESS_FLAG_REQUIRES_EXTENDED_CHANNELS)) {
			sv2_tool_log("pool requires extended channels, giving up");
			return 1;
		}
		sv2_tool_log("SetupConnectionSuccess version=%u flags=0x%x", ok.used_version, ok.flags);
	}
	
	// every open request goes out before the first answer is read, as a
	// proxy does when its miners connect at once
	sv2_tool_cork(&conn);
	for (i = 0; i < nminers; i++) {
		open_user = users[i];
		if (request_channel(&conn, &miners[i], (uint32_t)i + 1) != SV2_OK) return 1;
	}
	if (sv2_tool_uncork(&conn) != SV2_OK) return 1;
	if (hold_ms > 0) {
		struct timespec hold = { hold_ms / 1000, (hold_ms % 1000) * 1000000L };
		nanosleep(&hold, NULL);
	}
	if (open_channels(&conn)) return 1;
	if (nminers > 1) sv2_tool_log("%d channels open on one connection", nminers);
	
	for (;;) {
		T_MINER *m = NULL;
		T_MINER_JOB *job = NULL;
		bool all_done = true;
		
		// the channel with work that has submitted the fewest shares, so the
		// channels take turns while their verdicts are still on the way
		for (i = 0; i < nminers; i++) {
			T_MINER *x = &miners[i];
			T_MINER_JOB *xj = active_job(x);
			if (x->rejected >= want_shares) {
				sv2_tool_log("giving up: %u rejected on channel %08x", x->rejected, x->channel_id);
				return 1;
			}
			if (want_jobs ? x->activations < want_jobs : want_new_jobs ? x->jobs_received < want_new_jobs : x->accepted < want_shares) all_done = false;
			if (x->update_sent && !x->update_done) {
				if (time(NULL) > x->update_deadline) {
					sv2_tool_log("no SetTarget at or below the new max_target on channel %08x in 30 s", x->channel_id);
					return 1;
				}
				continue;
			}
			if (late_job && x->has_prev_hash && x->min_ntime < x->tip_ntime + late_job) {
				if (time(NULL) > x->late_deadline) {
					sv2_tool_log("no job %u s past the tip on channel %08x in 120 s", late_job, x->channel_id);
					return 1;
				}
				continue;
			}
			if (!want_jobs && !want_new_jobs && x->accepted < want_shares && xj && x->has_prev_hash && (!m || x->seq < m->seq)) {
				m = x;
				job = xj;
			}
		}
		if (all_done) {
			if (churn && !churned) {
				// once every channel has its shares, replace the last one
				// and mine the replacement's shares too
				open_user = users[nminers - 1];
				if (churn_last_channel(&conn, (uint32_t)nminers + 1)) return 1;
				churned = true;
				continue;
			}
			break;
		}
		if (m && update_diff && !m->update_sent) {
			if (update_channel(&conn, m) != SV2_OK) return 1;
			continue;
		}
		if (m) {
			// no waiting for the verdict before mining the next share: a pool
			// may acknowledge several in one SubmitShares.Success, and SRI's
			// acknowledges ten at a time
			r = mine_and_submit(&conn, m, job);
			if (r == SV2_NEED_MORE) continue; // new work or a verdict arrived mid-scan
			if (r != SV2_OK) return 1;
			continue;
		}
		r = next_frame(&conn);
		if (r < 0) {
			sv2_tool_log("connection lost: %d", r);
			return 1;
		}
		if (dispatch_frame(conn.frame, (uint32_t)r) < 0) return 1;
	}
	
	if (want_jobs) {
		sv2_tool_log("done: %u job activations observed", miners[0].activations);
	} else if (want_new_jobs) {
		sv2_tool_log("done: %u jobs received", miners[0].jobs_received);
	} else {
		uint32_t acc = 0, rej = 0, sub = 0;
		for (i = 0; i < nminers; i++) {
			acc += miners[i].accepted;
			rej += miners[i].rejected;
			sub += miners[i].seq;
		}
		if (nminers > 1) {
			for (i = 0; i < nminers; i++) sv2_tool_log("channel %08x (%s, %s): %u accepted, %u rejected", miners[i].channel_id, miners[i].extended ? "extended" : "standard", users[i], miners[i].accepted, miners[i].rejected);
		}
		sv2_tool_log("done: %u accepted, %u rejected, %u submitted", acc, rej, sub);
	}
	close(conn.fd);
	secp256k1_context_destroy(secp);
	for (i = 0; i < nminers; i++) free(users[i]);
	free(users);
	free(miners);
	return 0;
}
