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

// NOTE: Like the rest of DATUM Gateway this assumes a little endian host.

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "datum_blocktemplates.h"
#include "datum_conf.h"
#include "datum_gateway.h"
#include "datum_logger.h"
#include "datum_protocol.h"
#include "datum_sockets.h"
#include "datum_stratum.h"
#include "datum_stratum_dupes.h"
#include "datum_sv2.h"
#include "datum_utils.h"

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"

T_DATUM_SOCKET_APP *global_sv2_app = NULL;

static unsigned char sv2_authority_sk[32];
static unsigned char sv2_authority_pk[32];
static char sv2_authority_pk_b58[64];
static bool sv2_authority_ready = false;

// SV2 job IDs are 32 bits per channel.  We pack the same things the V1 job
// ID string carries so a share can be routed back to the DATUM job:
//   bits  0..7   global stratum job index
//   bits  8..15  coinbase index (255 = subsidy-only empty coinbase)
//   bit  16      quick diff job (coinbase tail tweaked, target from quickdiff)
//   bit  17      empty (new block) job
#define SV2_JOB_FLAG_QUICKDIFF DATUM_SV2_JOB_FLAG_QUICKDIFF
#define SV2_JOB_FLAG_EMPTY DATUM_SV2_JOB_FLAG_EMPTY
#define SV2_JOB_ID(gidx, cbidx, flags) datum_sv2_job_id_pack((gidx), (cbidx), (flags))

uint32_t datum_sv2_job_id_pack(unsigned int gidx, unsigned int cbidx, unsigned int flags) {
	return ((uint32_t)gidx & 0xFFu) | (((uint32_t)cbidx & 0xFFu) << 8) | (((uint32_t)flags & 0xFFu) << 16);
}

// False for ids that could never have been handed out: unused bits set,
// index out of range, unknown flags, or a coinbase index that does not
// match the empty flag.
bool datum_sv2_job_id_unpack(uint32_t job_id, unsigned int *gidx, unsigned int *cbidx, unsigned int *flags) {
	*gidx = job_id & 0xFFu;
	*cbidx = (job_id >> 8) & 0xFFu;
	*flags = (job_id >> 16) & 0xFFu;
	if (job_id >> 24) return false;
	if (*gidx >= MAX_STRATUM_JOBS) return false;
	if (*flags & ~(unsigned int)(SV2_JOB_FLAG_QUICKDIFF | SV2_JOB_FLAG_EMPTY)) return false;
	if (*flags & SV2_JOB_FLAG_EMPTY) {
		if (*cbidx != 255) return false;
	} else {
		if (*cbidx >= MAX_COINBASE_TYPES) return false;
	}
	return true;
}

// General purpose version bits a miner may roll (BIP 320)
#define SV2_VERSION_ROLLING_MASK 0x1fffe000u

/////////////////////////////////
// Authority key
/////////////////////////////////

static int hexnib(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int load_authority_key(const char *path) {
	char hex[80];
	FILE *f = fopen(path, "r");
	int i, hi, lo;
	
	if (!f) return -1;
	if (!fgets(hex, sizeof(hex), f)) {
		fclose(f);
		return -2;
	}
	fclose(f);
	
	for (i = 0; i < 32; i++) {
		hi = hexnib(hex[i * 2]);
		lo = hexnib(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0) return -3;
		sv2_authority_sk[i] = (unsigned char)((hi << 4) | lo);
	}
	return 0;
}

static int save_authority_key(const char *path) {
	static const char hexd[] = "0123456789abcdef";
	char hex[66];
	int fd, i;
	ssize_t w;
	
	for (i = 0; i < 32; i++) {
		hex[i * 2] = hexd[sv2_authority_sk[i] >> 4];
		hex[i * 2 + 1] = hexd[sv2_authority_sk[i] & 15];
	}
	hex[64] = '\n';
	hex[65] = 0;
	
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0) return -1;
	w = write(fd, hex, 65);
	close(fd);
	sodium_memzero(hex, sizeof(hex));
	return (w == 65) ? 0 : -2;
}

int datum_sv2_init(void) {
	secp256k1_context *secp;
	T_SV2_NOISE_RESPONDER_KEYS probe;
	const char *path = datum_config.stratum_v2_authority_key_file;
	int r;
	
	if (sv2_crypto_init() != SV2_OK) {
		DLOG_FATAL("Could not initialize crypto for Stratum V2");
		return -1;
	}
	
	if (!path[0]) {
		DLOG_FATAL("stratum_v2.authority_key_file must be set");
		return -1;
	}
	
	r = load_authority_key(path);
	if (r == -1 && errno == ENOENT) {
		secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
		r = sv2_noise_responder_keys_init(&probe, secp, NULL, 3600, (uint32_t)time(NULL));
		secp256k1_context_destroy(secp);
		if (r != SV2_OK) {
			DLOG_FATAL("Could not generate a Stratum V2 authority key");
			return -1;
		}
		memcpy(sv2_authority_sk, probe.authority_sk, 32);
		sodium_memzero(&probe, sizeof(probe));
		if (save_authority_key(path) != 0) {
			DLOG_FATAL("Could not write the Stratum V2 authority key to %s: %s", path, strerror(errno));
			return -1;
		}
		DLOG_INFO("Generated a new Stratum V2 authority key in %s", path);
	} else if (r != 0) {
		DLOG_FATAL("Could not read the Stratum V2 authority key from %s (%d)", path, r);
		return -1;
	}
	
	// derive the public key once and keep the text form for logs and the API
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	r = sv2_noise_responder_keys_init(&probe, secp, sv2_authority_sk, 3600, (uint32_t)time(NULL));
	secp256k1_context_destroy(secp);
	if (r != SV2_OK) {
		DLOG_FATAL("The Stratum V2 authority key in %s is not a valid secp256k1 secret key", path);
		return -1;
	}
	memcpy(sv2_authority_pk, probe.authority_pk, 32);
	sodium_memzero(&probe, sizeof(probe));
	sv2_noise_authority_pk_to_base58(sv2_authority_pk, sv2_authority_pk_b58, sizeof(sv2_authority_pk_b58));
	sv2_authority_ready = true;
	
	DLOG_INFO("Stratum V2 authority public key: %s", sv2_authority_pk_b58);
	return 0;
}

const char *datum_sv2_authority_pubkey_base58(void) {
	return sv2_authority_ready ? sv2_authority_pk_b58 : "";
}

/////////////////////////////////
// Sending
/////////////////////////////////

// Encrypt the frame in the thread's scratch buffer and queue it on the
// client's write buffer.  Unlike the V1 string sender this never truncates:
// a truncated ciphertext would desynchronise the Noise stream, so a client
// whose buffer is full is dropped instead.
static int sv2_queue_frame(T_DATUM_CLIENT_DATA *c, int frame_len) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	int n;
	
	if (frame_len < 0) {
		DLOG_ERROR("SV2 frame encode failed (%d) for client %d/%d", frame_len, c->datum_thread->thread_id, c->cid);
		return -1;
	}
	// Check the room before encrypting: encryption consumes a nonce, and a
	// frame that is encrypted but never sent would desynchronise the stream.
	n = (int)sv2_noise_encrypted_frame_size((uint32_t)frame_len);
	if (c->out_buf + n >= CLIENT_BUFFER) {
		DLOG_WARN("SV2 client %d/%d (%s) write buffer full (%d + %d), dropping client", c->datum_thread->thread_id, c->cid, c->rem_host, c->out_buf, n);
		return -1;
	}
	n = sv2_noise_encrypt_frame(&cl->noise, td->frame, (uint32_t)frame_len, td->wire, sizeof(td->wire));
	if (n < 0) {
		DLOG_ERROR("SV2 frame encrypt failed (%d) for client %d/%d", n, c->datum_thread->thread_id, c->cid);
		return -1;
	}
	return datum_socket_send_chars_to_client(c, (char *)td->wire, n) == n ? 0 : -1;
}

static void sv2_kill(T_DATUM_CLIENT_DATA *c) {
	c->kill_request = true;
	c->datum_thread->has_client_kill_request = true;
}

// Queue SetupConnection.Error and let the thread loop drop the client once
// the reply has left the write buffer; returning an error from the receive
// callback would close the socket before the reply is flushed.  flags are
// the requested features we do not support (§3.6.3), 0 for other reasons.
static int sv2_send_setup_error(T_DATUM_CLIENT_DATA *c, const char *code, uint32_t flags) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_SV2_MSG_SETUP_CONNECTION_ERROR e;
	e.flags = flags;
	e.error_code = sv2_str(code);
	if (sv2_queue_frame(c, sv2_msg_setup_connection_error_encode(td->frame, sizeof(td->frame), &e)) < 0) return -1;
	cl->state = DATUM_SV2_STATE_CLOSING;
	return 0;
}

static int sv2_send_open_channel_error(T_DATUM_CLIENT_DATA *c, uint32_t request_id, const char *code) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR e;
	e.request_id = request_id;
	e.error_code = sv2_str(code);
	return sv2_queue_frame(c, sv2_msg_open_mining_channel_error_encode(td->frame, sizeof(td->frame), &e));
}

static int sv2_send_update_channel_error(T_DATUM_CLIENT_DATA *c, uint32_t channel_id, const char *code) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_SV2_MSG_UPDATE_CHANNEL_ERROR e;
	e.channel_id = channel_id;
	e.error_code = sv2_str(code);
	return sv2_queue_frame(c, sv2_msg_update_channel_error_encode(td->frame, sizeof(td->frame), &e));
}

static int sv2_send_share_error(T_DATUM_CLIENT_DATA *c, uint32_t seq, const char *code) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_SV2_MSG_SUBMIT_SHARES_ERROR e;
	e.channel_id = cl->channel_id;
	e.sequence_number = seq;
	e.error_code = sv2_str(code);
	return sv2_queue_frame(c, sv2_msg_submit_shares_error_encode(td->frame, sizeof(td->frame), &e));
}

static int sv2_send_set_target(T_DATUM_CLIENT_DATA *c) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_SV2_MSG_SET_TARGET t;
	
	if (!cl->m.current_diff) {
		cl->m.current_diff = datum_config.stratum_v1_vardiff_min;
	}
	t.channel_id = cl->channel_id;
	get_target_from_diff(t.maximum_target, cl->m.current_diff);
	cl->m.last_sent_diff = cl->m.current_diff;
	return sv2_queue_frame(c, sv2_msg_set_target_encode(td->frame, sizeof(td->frame), &t));
}

/////////////////////////////////
// Vardiff
/////////////////////////////////

static int sv2_send_job(T_DATUM_CLIENT_DATA *c, bool activate_prev_hash, bool quickdiff, bool new_block);

// Same policy as stratum_update_vardiff(), except a quick diff bump sends
// an SV2 job instead of a V1 notify.
static void sv2_update_vardiff(T_DATUM_CLIENT_DATA *c, bool no_quick) {
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_DATUM_MINER_DATA *m = &cl->m;
	uint64_t delta_tsms;
	uint64_t ms_per_share;
	uint64_t target_ms_share;
	
	if (m->current_diff != m->last_sent_diff) return;
	if ((!no_quick) && (m->share_count_since_snap < (uint64_t)datum_config.stratum_v1_vardiff_quickdiff_count)) return;
	
	delta_tsms = m->sdata->loop_tsms - m->share_snap_tsms;
	
	if (!m->share_count_since_snap) {
		if (delta_tsms > 60000) {
			m->current_diff = m->current_diff >> 1;
			if (m->current_diff < m->forced_high_min_diff) m->current_diff = m->forced_high_min_diff;
			if (m->current_diff < (uint64_t)datum_config.stratum_v1_vardiff_min) m->current_diff = datum_config.stratum_v1_vardiff_min;
			m->share_count_since_snap = 0;
			m->share_diff_since_snap = 0;
			m->share_snap_tsms = m->sdata->loop_tsms;
		}
		return;
	}
	
	if (delta_tsms < 1000) return;
	
	ms_per_share = delta_tsms / m->share_count_since_snap;
	if (!ms_per_share) ms_per_share = 1;
	target_ms_share = (uint64_t)60000 / (uint64_t)datum_config.stratum_v1_vardiff_target_shares_min;
	
	if ((!m->quickdiff_active) && (!no_quick) && (ms_per_share < (target_ms_share / (uint64_t)datum_config.stratum_v1_vardiff_quickdiff_delta))) {
		delta_tsms = roundDownToPowerOfTwo_64((target_ms_share / ms_per_share) * m->current_diff);
		if (delta_tsms < (m->current_diff << 2)) delta_tsms = (m->current_diff << 2);
		m->current_diff = delta_tsms;
		if (sv2_send_job(c, false, true, false) < 0) sv2_kill(c);
		m->share_count_since_snap = 0;
		m->share_diff_since_snap = 0;
		m->share_snap_tsms = m->sdata->loop_tsms;
		return;
	}
	
	if (ms_per_share > (target_ms_share * 2)) {
		m->current_diff = m->current_diff >> 1;
		if (m->current_diff < m->forced_high_min_diff) m->current_diff = m->forced_high_min_diff;
		if (m->current_diff < (uint64_t)datum_config.stratum_v1_vardiff_min) m->current_diff = datum_config.stratum_v1_vardiff_min;
		m->share_count_since_snap = 0;
		m->share_diff_since_snap = 0;
		m->share_snap_tsms = m->sdata->loop_tsms;
		return;
	}
	
	if (m->share_count_since_snap < 16) return;
	
	if (ms_per_share < (target_ms_share / 2)) {
		m->current_diff = m->current_diff << 1;
		m->share_count_since_snap = 0;
		m->share_diff_since_snap = 0;
		m->share_snap_tsms = m->sdata->loop_tsms;
		return;
	}
}

/////////////////////////////////
// Jobs
/////////////////////////////////

// Build the client's coinbase prefix (coinb1 with the PoT difficulty byte
// and, for quick diff jobs, the tweaked tail) into out.  Returns its length.
static int sv2_build_prefix(const T_DATUM_STRATUM_JOB *j, const T_DATUM_STRATUM_COINBASE *cb, uint64_t diff, bool quickdiff, unsigned char *out) {
	memcpy(out, cb->coinb1_bin, cb->coinb1_len);
	out[j->target_pot_index] = floorPoT(diff);
	if (quickdiff) {
		// NOTE: These constants are also used by the DATUM server.  DO NOT CHANGE THEM.
		if (upk_u16le(cb->coinb1_bin, cb->coinb1_len - 2) != 0x5144) {
			pk_u16le(out, cb->coinb1_len - 2, 0x5144);
		} else {
			pk_u16le(out, cb->coinb1_len - 2, 0xAEBB);
		}
	}
	return cb->coinb1_len;
}

// Mirrors send_mining_notify().  activate_prev_hash sends the job as a
// future job followed by SetNewPrevHash, which is how a channel gets its
// first job and how a new block is announced.
static int sv2_send_job(T_DATUM_CLIENT_DATA *c, bool activate_prev_hash, bool quickdiff, bool new_block) {
	T_DATUM_THREAD_DATA *t = c->datum_thread;
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)t->app_thread_data;
	T_DATUM_STRATUM_JOB *j = td->sdata.cur_stratum_job;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_DATUM_MINER_DATA *m = &cl->m;
	T_DATUM_STRATUM_COINBASE *cb;
	static __thread unsigned char prefix[STRATUM_COINBASE1_MAX_LEN / 2 + 16];
	unsigned int cbselect;
	unsigned int flags = 0;
	uint32_t job_id;
	int prefix_len, len;
	
	if (!j || !cl->channel_open) return -1;
	
	if (new_block) {
		quickdiff = false;
		activate_prev_hash = true;
	}
	
	// V1 repeats the prev hash and nbits in every mining.notify, and the
	// template thread waits only for the V1 threads to send the empty
	// new-block job.  An SV2 thread can therefore go straight from the old
	// block's job to the new block's full job; without a SetNewPrevHash the
	// miner would keep hashing on the old prev hash and every share would be
	// rejected.  The same holds for nbits alone, which testnet's
	// minimum-difficulty rule changes without a new block.
	if (!cl->has_active_prevhash || memcmp(cl->active_prevhash, j->prevhash_bin, 32) != 0 || cl->active_nbits != j->nbits_uint) {
		quickdiff = false;
		activate_prev_hash = true;
	}
	
	if (!quickdiff) {
		sv2_update_vardiff(c, true);
	}
	if (j->is_datum_job && m->current_diff < datum_config.override_vardiff_min) {
		m->current_diff = datum_config.override_vardiff_min;
	}
	if (m->last_sent_diff != m->current_diff) {
		if (sv2_send_set_target(c) < 0) return -1;
	}
	
	if (!quickdiff) {
		get_target_from_diff(m->stratum_job_targets[j->global_index], m->last_sent_diff);
		m->stratum_job_diffs[j->global_index] = m->last_sent_diff;
		m->quickdiff_active = false;
	} else {
		m->quickdiff_active = true;
		m->quickdiff_value = m->last_sent_diff;
		get_target_from_diff(m->quickdiff_target, m->quickdiff_value);
		flags |= SV2_JOB_FLAG_QUICKDIFF;
	}
	
	// coinbase selection follows the V1 rules exactly
	if (new_block) {
		cbselect = 255;
		cb = &j->subsidy_only_coinbase;
		flags |= SV2_JOB_FLAG_EMPTY;
	} else {
		cbselect = 0;
		if (j->job_state >= JOB_STATE_FULL_PRIORITY_WAIT_COINBASER && td->sdata.full_coinbase_ready) {
			cbselect = m->coinbase_selection;
		}
		cb = &j->coinbase[cbselect];
	}
	
	job_id = SV2_JOB_ID(j->global_index, cbselect, flags);
	prefix_len = sv2_build_prefix(j, cb, m->last_sent_diff, quickdiff, prefix);
	cl->job_tsms_sent[j->global_index] = j->tsms;
	
	if (cl->channel_extended) {
		T_SV2_MSG_NEW_EXTENDED_MINING_JOB msg;
		msg.channel_id = cl->channel_id;
		msg.job_id = job_id;
		msg.has_min_ntime = !activate_prev_hash;
		msg.min_ntime = (uint32_t)j->block_template->curtime;
		msg.version = j->version_uint;
		msg.version_rolling_allowed = true;
		msg.merkle_path_count = new_block ? 0 : j->merklebranch_count;
		msg.merkle_path = sv2_bytes(j->merklebranches_bin, (uint32_t)msg.merkle_path_count * 32);
		msg.coinbase_tx_prefix = sv2_bytes(prefix, (uint32_t)prefix_len);
		msg.coinbase_tx_suffix = sv2_bytes(cb->coinb2_bin, (uint32_t)cb->coinb2_len);
		len = sv2_msg_new_extended_mining_job_encode(td->frame, sizeof(td->frame), &msg);
	} else {
		// Standard channel: the whole extranonce is fixed, so the merkle
		// root is ours to compute.
		T_SV2_MSG_NEW_MINING_JOB msg;
		static __thread unsigned char full_cb[MAX_COINBASE_TXN_SIZE_BYTES];
		unsigned char cb_hash[32];
		memcpy(full_cb, prefix, prefix_len);
		memcpy(full_cb + prefix_len, cl->extranonce_prefix, 12);
		memcpy(full_cb + prefix_len + 12, cb->coinb2_bin, cb->coinb2_len);
		double_sha256(cb_hash, full_cb, prefix_len + 12 + cb->coinb2_len);
		msg.channel_id = cl->channel_id;
		msg.job_id = job_id;
		msg.has_min_ntime = !activate_prev_hash;
		msg.min_ntime = (uint32_t)j->block_template->curtime;
		msg.version = j->version_uint;
		if (j->merklebranch_count && !new_block) {
			stratum_job_merkle_root_calc(j, cb_hash, msg.merkle_root);
		} else {
			memcpy(msg.merkle_root, cb_hash, 32);
		}
		len = sv2_msg_new_mining_job_encode(td->frame, sizeof(td->frame), &msg);
	}
	if (sv2_queue_frame(c, len) < 0) return -1;
	
	if (activate_prev_hash) {
		T_SV2_MSG_SET_NEW_PREV_HASH p;
		p.channel_id = cl->channel_id;
		p.job_id = job_id;
		memcpy(p.prev_hash, j->prevhash_bin, 32);
		p.min_ntime = (uint32_t)j->block_template->curtime;
		p.nbits = j->nbits_uint;
		if (sv2_queue_frame(c, sv2_msg_set_new_prev_hash_encode(td->frame, sizeof(td->frame), &p)) < 0) return -1;
		memcpy(cl->active_prevhash, j->prevhash_bin, 32);
		cl->active_nbits = j->nbits_uint;
		cl->has_active_prevhash = true;
	}
	
	m->last_sent_stratum_job_index = j->global_index;
	return 0;
}

/////////////////////////////////
// Shares
/////////////////////////////////

static int sv2_reject_share(T_DATUM_CLIENT_DATA *c, uint32_t seq, uint64_t diff, const char *code) {
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	cl->m.share_count_rejected++;
	cl->m.share_diff_rejected += diff;
	return sv2_send_share_error(c, seq, code);
}

// The SV2 twin of client_mining_submit(): same checks in the same order,
// same helpers, binary inputs instead of JSON strings.
static int sv2_handle_share(T_DATUM_CLIENT_DATA *c, uint32_t seq, uint32_t job_id, uint32_t nonce_val, uint32_t ntime_val, uint32_t bver, T_SV2_BYTES extranonce) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_DATUM_MINER_DATA *m = &cl->m;
	T_DATUM_STRATUM_JOB *job;
	T_DATUM_STRATUM_COINBASE *cb;
	unsigned int g_job_index, coinbase_index, flags;
	bool quickdiff, empty_work;
	bool was_block = false;
	unsigned char extranonce_bin[12];
	unsigned char block_header[80];
	unsigned char digest_temp[32];
	unsigned char share_hash[32];
	static __thread unsigned char full_cb_txn[MAX_COINBASE_TXN_SIZE_BYTES];
	char new_notify_blockhash[65];
	char username_buf[0x100];
	const char *username_s = m->last_auth_username;
	uint64_t job_diff;
	size_t cb_len;
	int i;
	
	if (!cl->channel_open) return sv2_reject_share(c, seq, m->last_sent_diff, SV2_ERROR_INVALID_CHANNEL_ID);
	
	if (!datum_sv2_job_id_unpack(job_id, &g_job_index, &coinbase_index, &flags)) {
		return sv2_reject_share(c, seq, m->last_sent_diff, SV2_ERROR_INVALID_JOB_ID);
	}
	quickdiff = (flags & SV2_JOB_FLAG_QUICKDIFF) != 0;
	empty_work = (flags & SV2_JOB_FLAG_EMPTY) != 0;
	job = global_cur_stratum_jobs[g_job_index];
	if (!job || cl->job_tsms_sent[g_job_index] != job->tsms) {
		return sv2_reject_share(c, seq, m->last_sent_diff, SV2_ERROR_INVALID_JOB_ID);
	}
	
	job_diff = quickdiff ? m->quickdiff_value : m->stratum_job_diffs[g_job_index];
	
	if ((bver & ~SV2_VERSION_ROLLING_MASK) != (job->version_uint & ~SV2_VERSION_ROLLING_MASK)) {
		return sv2_reject_share(c, seq, job_diff, "invalid-version");
	}
	
	// extranonce: session id prefix, then the miner's rollable bytes
	if (cl->channel_extended) {
		if (extranonce.len != cl->extranonce_size) return sv2_reject_share(c, seq, job_diff, "invalid-extranonce-size");
		memcpy(extranonce_bin, cl->extranonce_prefix, 4);
		memcpy(extranonce_bin + 4, extranonce.data, 8);
	} else {
		memcpy(extranonce_bin, cl->extranonce_prefix, 12);
	}
	
	cb = empty_work ? &job->subsidy_only_coinbase : &job->coinbase[coinbase_index];

	// Mirrors client_mining_submit(): never-generated coinbase slots have
	// coinb1_len == 0, and quickdiff patches at coinb1_len - 2, so a share
	// against an empty slot would read before the buffer.
	if (cb->coinb1_len < 2) {
		return sv2_reject_share(c, seq, job_diff, SV2_ERROR_INVALID_JOB_ID);
	}

	pk_u32le(block_header, 0, bver);
	memcpy(&block_header[4], job->prevhash_bin, 32);
	
	memcpy(&full_cb_txn[0], cb->coinb1_bin, cb->coinb1_len);
	memcpy(&full_cb_txn[cb->coinb1_len], extranonce_bin, 12);
	memcpy(&full_cb_txn[cb->coinb1_len + 12], cb->coinb2_bin, cb->coinb2_len);
	cb_len = cb->coinb1_len + 12 + cb->coinb2_len;
	
	if (quickdiff) {
		if (upk_u16le(full_cb_txn, cb->coinb1_len - 2) != 0x5144) {
			pk_u16le(full_cb_txn, cb->coinb1_len - 2, 0x5144);
		} else {
			pk_u16le(full_cb_txn, cb->coinb1_len - 2, 0xAEBB);
		}
		full_cb_txn[job->target_pot_index] = floorPoT(m->quickdiff_value);
	} else {
		full_cb_txn[job->target_pot_index] = floorPoT(m->stratum_job_diffs[g_job_index]);
	}
	
	if (job->merklebranch_count && !empty_work) {
		double_sha256(digest_temp, full_cb_txn, cb_len);
		stratum_job_merkle_root_calc(job, digest_temp, &block_header[36]);
	} else {
		double_sha256(&block_header[36], full_cb_txn, cb_len);
	}
	
	pk_u32le(block_header, 68, ntime_val);
	memcpy(&block_header[72], &job->nbits_bin[0], sizeof(uint32_t));
	pk_u32le(block_header, 76, nonce_val);
	
	my_sha256(digest_temp, block_header, 80);
	my_sha256(share_hash, digest_temp, 32);
	
	if (upk_u32le(share_hash, 28) != 0) {
		return sv2_reject_share(c, seq, job_diff, SV2_ERROR_DIFFICULTY_TOO_LOW);
	}
	
	if (datum_config.stratum_username_mod) {
		const char *tilde = strchr(username_s, '~');
		if (tilde) {
			const char *modname = &tilde[1];
			const size_t modname_len = strlen(modname);
			const uint16_t share_rnd = upk_u16le(share_hash, 0);
			username_s = datum_stratum_mod_username(username_s, username_buf, sizeof(username_buf), share_rnd, modname, modname_len);
		}
	}
	
	if (compare_hashes(share_hash, job->block_target) <= 0) {
		was_block = true;
		new_notify_blockhash[64] = 0;
		for (i = 0; i < 32; i++) {
			uchar_to_hex((char *)&new_notify_blockhash[(31 - i) << 1], share_hash[i]);
		}
		DLOG_WARN("************************************************************************************************");
		DLOG_WARN("******** BLOCK FOUND (SV2) - %s ********", new_notify_blockhash);
		DLOG_WARN("************************************************************************************************");
		
		i = assembleBlockAndSubmit(block_header, full_cb_txn, cb_len, job, &td->sdata, new_notify_blockhash, empty_work);
		if (i) {
			datum_blocktemplates_notifynew(new_notify_blockhash, job->height + 1);
		}
		if (job->is_datum_job) {
			datum_protocol_pow_submit(c, job, username_s, was_block, empty_work, quickdiff, block_header, job_diff, full_cb_txn, cb, extranonce_bin, (unsigned char)coinbase_index);
		}
	}
	
	if (job->is_stale_prevblock) return sv2_reject_share(c, seq, job_diff, SV2_ERROR_STALE_SHARE);
	if (ntime_val < job->block_template->mintime) return sv2_reject_share(c, seq, job_diff, "time-too-old");
	if (ntime_val > (job->block_template->curtime + 7200)) return sv2_reject_share(c, seq, job_diff, "time-too-new");
	
	if (!quickdiff) {
		if (compare_hashes(share_hash, m->stratum_job_targets[g_job_index]) > 0) return sv2_reject_share(c, seq, job_diff, SV2_ERROR_DIFFICULTY_TOO_LOW);
	} else {
		if (compare_hashes(share_hash, m->quickdiff_target) > 0) return sv2_reject_share(c, seq, job_diff, SV2_ERROR_DIFFICULTY_TOO_LOW);
	}
	
	if (m->sdata->loop_tsms > (job->tsms + ((datum_config.stratum_v1_share_stale_seconds + datum_config.bitcoind_work_update_seconds) * 1000))) {
		return sv2_reject_share(c, seq, job_diff, SV2_ERROR_STALE_SHARE);
	}
	
	if (datum_stratum_check_for_dupe(m->sdata, nonce_val, (unsigned short)g_job_index, quickdiff ? (~ntime_val) : ntime_val, bver, &extranonce_bin[0])) {
		return sv2_reject_share(c, seq, job_diff, "duplicate-share");
	}
	
	if (!was_block && job->is_datum_job) {
		datum_protocol_pow_submit(c, job, username_s, was_block, empty_work, quickdiff, block_header, job_diff, full_cb_txn, cb, extranonce_bin, (unsigned char)coinbase_index);
	}
	
	{
		T_SV2_MSG_SUBMIT_SHARES_SUCCESS s;
		s.channel_id = cl->channel_id;
		s.last_sequence_number = seq;
		s.new_submits_accepted_count = 1;
		s.new_shares_sum = job_diff;
		if (sv2_queue_frame(c, sv2_msg_submit_shares_success_encode(td->frame, sizeof(td->frame), &s)) < 0) return -1;
	}
	
	m->share_diff_accepted += job_diff;
	m->share_count_accepted++;
	m->share_count_since_snap++;
	m->share_diff_since_snap += job_diff;
	
	stratum_update_miner_stats_accepted(c, job_diff);
	sv2_update_vardiff(c, false);
	return 0;
}

/////////////////////////////////
// Connection setup and channels
/////////////////////////////////

uint32_t datum_sv2_session_id(int thread_id, int cid) {
	// Same construction as get_new_session_id(), offset so an SV2 thread can
	// never collide with a V1 thread of the same index.  The extranonce
	// prefix is derived from this, and it has to be unique per gateway.
	uint32_t i = ((uint32_t)cid) & 0x003FFFFFu;
	i |= (((uint32_t)thread_id + 512u) << 22) & 0xFFC00000u;
	return i ^ 0xB10CF00Du;
}

static uint32_t sv2_session_id(T_DATUM_CLIENT_DATA *c) {
	return datum_sv2_session_id(c->datum_thread->thread_id, c->cid);
}

// Difficulty implied by a miner's max_target (the hardest work it will
// accept), as a power of two (DATUM's difficulties are) whose target does
// not exceed it: SetTarget.target MUST NOT exceed the max_target accepted
// for the channel (spec 5.3.21), so the work handed out is never easier
// than asked.
uint64_t datum_sv2_diff_from_max_target(const unsigned char max_target[32]) {
	unsigned char t[32];
	uint64_t d;
	int hb = -1, i, b;
	for (i = 31; i >= 0 && hb < 0; i--) {
		for (b = 7; b >= 0; b--) {
			if (max_target[i] & (1 << b)) {
				hb = i * 8 + b;
				break;
			}
		}
	}
	// difficulty 1 has its highest bit at 223 (0x00000000FFFF0000...);
	// anything easier than that is "no floor", and nothing is at or
	// below zero
	if (hb < 0) return DATUM_SV2_DIFF_UNREACHABLE;
	if (hb > 223) return 0;
	if (223 - hb > 63) return DATUM_SV2_DIFF_UNREACHABLE;
	d = (uint64_t)1 << (223 - hb);
	// the highest bit alone rounds the difficulty down, and that
	// difficulty's target can still be above max_target (0x5555... has
	// the top bit of difficulty 2, whose target 0x7FFF8000... is easier);
	// the next power of two is always below it
	get_target_from_diff(t, d);
	if (compare_hashes(t, max_target) > 0) {
		if (d == (uint64_t)1 << 63) return DATUM_SV2_DIFF_UNREACHABLE;
		d <<= 1;
	}
	return d;
}

static int sv2_handle_setup_connection(T_DATUM_CLIENT_DATA *c, const T_SV2_MSG_SETUP_CONNECTION *m) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_SV2_MSG_SETUP_CONNECTION_SUCCESS ok;
	char vendor[64], firmware[64];
	
	if (cl->state != DATUM_SV2_STATE_SETUP) return -1;
	
	if (m->protocol != SV2_PROTOCOL_MINING) return sv2_send_setup_error(c, SV2_ERROR_UNSUPPORTED_PROTOCOL, 0);
	if (m->min_version > SV2_PROTOCOL_VERSION || m->max_version < SV2_PROTOCOL_VERSION) return sv2_send_setup_error(c, SV2_ERROR_PROTOCOL_VERSION_MISMATCH, 0);
	if (m->flags & SV2_SETUP_FLAG_REQUIRES_WORK_SELECTION) return sv2_send_setup_error(c, SV2_ERROR_UNSUPPORTED_FEATURE_FLAGS, SV2_SETUP_FLAG_REQUIRES_WORK_SELECTION);
	
	// Strings from the wire are only used after the same character filter
	// V1 applies to user agents, so they cannot forge log lines.
	{
		char raw[130];
		vendor[0] = 0;
		firmware[0] = 0;
		if (sv2_str_copy(raw, sizeof(raw), m->vendor)) strncpy_uachars(vendor, raw, sizeof(vendor) - 1);
		if (sv2_str_copy(raw, sizeof(raw), m->firmware)) strncpy_uachars(firmware, raw, sizeof(firmware) - 1);
		vendor[sizeof(vendor) - 1] = 0;
		firmware[sizeof(firmware) - 1] = 0;
	}
	
	// Feed the V1 fingerprinting the same way a user agent would, so the
	// coinbase size and any per-model minimum difficulty carry over.
	snprintf(cl->m.useragent, sizeof(cl->m.useragent), "%s %s", vendor, firmware);
	cl->m.coinbase_selection = 2;
	cl->m.current_diff = datum_config.stratum_v1_vardiff_min;
	if (datum_config.stratum_v1_fingerprint_miners) {
		if (strncasecmp(vendor, "bitaxe", 6) == 0) {
			// ESP-Miner receives SV2 frames into an 8 KB buffer and drops
			// anything larger.  A 6.5 KB coinbase plus merkle path would sit
			// right at that edge, so the 2.25 KB coinbase is used instead.
			cl->m.coinbase_selection = 5;
		} else {
			datum_stratum_fingerprint_by_UA(&cl->m);
		}
		if (cl->m.current_diff < (uint64_t)datum_config.stratum_v1_vardiff_min) cl->m.current_diff = datum_config.stratum_v1_vardiff_min;
	}
	cl->fingerprint_min_diff = cl->m.forced_high_min_diff;
	
	cl->setup_flags = m->flags;
	cl->state = DATUM_SV2_STATE_READY;
	DLOG_DEBUG("SV2 SetupConnection from %s: vendor=\"%s\" firmware=\"%s\" flags=0x%x", c->rem_host, vendor, firmware, m->flags);
	
	ok.used_version = SV2_PROTOCOL_VERSION;
	ok.flags = 0;
	return sv2_queue_frame(c, sv2_msg_setup_connection_success_encode(td->frame, sizeof(td->frame), &ok));
}

static int sv2_open_channel(T_DATUM_CLIENT_DATA *c, uint32_t request_id, T_SV2_BYTES user_identity, float nominal_hash_rate, const unsigned char max_target[32], uint16_t min_extranonce_size, bool extended) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_DATUM_MINER_DATA *m = &cl->m;
	uint32_t sid;
	uint64_t d, max_diff;
	int len;
	
	if (cl->state != DATUM_SV2_STATE_READY) return -1;
	// Both refusals are what a misconfigured SRI Translator Proxy runs
	// into, and it exits on them, so say why here.
	if (cl->channel_open) {
		DLOG_WARN("SV2 client %s asked for a second channel; one channel per connection is supported (SRI Translator Proxy: aggregate_channels = true)", c->rem_host);
		return sv2_send_open_channel_error(c, request_id, "channel-limit-reached");
	}
	if (extended && min_extranonce_size > 8) {
		DLOG_WARN("SV2 client %s asked for %u rollable extranonce bytes; DATUM rolls 8 (SRI Translator Proxy: downstream_extranonce2_size at most 6)", c->rem_host, (unsigned int)min_extranonce_size);
		return sv2_send_open_channel_error(c, request_id, "extranonce-size-unsupported");
	}
	max_diff = datum_sv2_diff_from_max_target(max_target);
	if (max_diff == DATUM_SV2_DIFF_UNREACHABLE) {
		DLOG_WARN("SV2 client %s asked for a max_target no difficulty meets", c->rem_host);
		return sv2_send_open_channel_error(c, request_id, SV2_ERROR_MAX_TARGET_OUT_OF_RANGE);
	}
	
	if (!sv2_str_copy(m->last_auth_username, sizeof(m->last_auth_username), user_identity) || !m->last_auth_username[0]) {
		return sv2_send_open_channel_error(c, request_id, SV2_ERROR_UNKNOWN_USER);
	}
	m->authorized = true;
	
	// session id doubles as channel id and as the extranonce prefix, laid
	// out exactly like V1's extranonce1
	sid = sv2_session_id(c);
	m->sid = sid;
	m->sid_inv = ((sid >> 24) & 0xff) | (((sid >> 16) & 0xff) << 8) | (((sid >> 8) & 0xff) << 16) | ((sid & 0xff) << 24);
	pk_u32le(cl->extranonce_prefix, 0, m->sid_inv);
	if (extended) {
		cl->extranonce_prefix_len = 4;
		cl->extranonce_size = 8;
	} else {
		// the fixed half of a standard channel's extranonce is random so two
		// channels of one connection lifetime never repeat work
		sv2_crypto_random(cl->extranonce_prefix + 4, 8);
		cl->extranonce_prefix_len = 12;
		cl->extranonce_size = 0;
	}
	cl->channel_id = sid;
	cl->channel_extended = extended;
	
	// a miner that only accepts hard work sets a low max_target; the
	// fingerprint floor stays in force underneath it
	m->forced_high_min_diff = (max_diff > cl->fingerprint_min_diff) ? max_diff : cl->fingerprint_min_diff;
	if (m->current_diff < m->forced_high_min_diff) m->current_diff = m->forced_high_min_diff;
	
	// start vardiff near the right place from the declared hashrate:
	// shares per minute target -> hashes per share -> difficulty
	if (nominal_hash_rate > 0.0f && nominal_hash_rate < 1.0e18f) {
		double per_share = ((double)nominal_hash_rate * 60.0) / (double)datum_config.stratum_v1_vardiff_target_shares_min;
		d = (uint64_t)(per_share / 4294967296.0);
		if (d) {
			d = roundDownToPowerOfTwo_64(d);
			if (d > m->current_diff) m->current_diff = d;
		}
	}
	
	cl->channel_open = true;
	m->subscribed = true;
	m->subscribe_tsms = td->sdata.loop_tsms;
	
	// fresh vardiff window before the first job, or the "no shares for a
	// minute" rule would halve the starting difficulty immediately
	m->share_count_since_snap = 0;
	m->share_diff_since_snap = 0;
	m->share_snap_tsms = td->sdata.loop_tsms;
	
	if (extended) {
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS ok;
		ok.request_id = request_id;
		ok.channel_id = cl->channel_id;
		get_target_from_diff(ok.target, m->current_diff);
		ok.extranonce_size = cl->extranonce_size;
		ok.extranonce_prefix = sv2_bytes(cl->extranonce_prefix, cl->extranonce_prefix_len);
		ok.group_channel_id = 0;
		len = sv2_msg_open_extended_mining_channel_success_encode(td->frame, sizeof(td->frame), &ok);
	} else {
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS ok;
		ok.request_id = request_id;
		ok.channel_id = cl->channel_id;
		get_target_from_diff(ok.target, m->current_diff);
		ok.extranonce_prefix = sv2_bytes(cl->extranonce_prefix, cl->extranonce_prefix_len);
		ok.group_channel_id = 0;
		len = sv2_msg_open_standard_mining_channel_success_encode(td->frame, sizeof(td->frame), &ok);
	}
	m->last_sent_diff = m->current_diff;
	if (sv2_queue_frame(c, len) < 0) return -1;
	
	DLOG_DEBUG("SV2 %s channel %08x opened for %s (%s), diff %"PRIu64, extended ? "extended" : "standard", cl->channel_id, m->last_auth_username, c->rem_host, m->current_diff);
	
	// first job: future job plus SetNewPrevHash
	return sv2_send_job(c, true, false, false);
}

static int sv2_handle_frame(T_DATUM_CLIENT_DATA *c, const unsigned char *frame, uint32_t len) {
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	T_SV2_MESSAGE m;
	int r;
	
	// an error reply is queued; nothing more from this client matters
	if (cl->state == DATUM_SV2_STATE_CLOSING) return 0;
	
	r = sv2_msg_decode_frame(frame, len, &m);
	if (r == SV2_ERR_UNSUPPORTED) {
		// A well-formed frame the protocol layer has no decoder for: an
		// extension (we negotiated none, so its frames are ignored, spec
		// section 3.4.1) or a message type outside the mining protocol.
		// Before SetupConnection nothing else is acceptable.
		if (cl->state == DATUM_SV2_STATE_SETUP) return -1;
		DLOG_DEBUG("SV2 client %s sent extension 0x%04x message type 0x%02x (%u bytes), ignored", c->rem_host, (unsigned int)(m.extension_type & SV2_EXTENSION_MASK), m.msg_type, len - SV2_FRAME_HEADER_SIZE);
		return 0;
	}
	if (r != SV2_OK) return -1;
	
	if (cl->state == DATUM_SV2_STATE_SETUP) {
		if (m.msg_type != SV2_MSG_SETUP_CONNECTION) return -1;
		return sv2_handle_setup_connection(c, &m.u.setup_connection);
	}
	
	switch (m.msg_type) {
		case SV2_MSG_SETUP_CONNECTION: {
			return -1;
		}
		case SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL: {
			const T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL *o = &m.u.open_extended_mining_channel;
			return sv2_open_channel(c, o->request_id, o->user_identity, o->nominal_hash_rate, o->max_target, o->min_extranonce_size, true);
		}
		case SV2_MSG_OPEN_STANDARD_MINING_CHANNEL: {
			const T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL *o = &m.u.open_standard_mining_channel;
			return sv2_open_channel(c, o->request_id, o->user_identity, o->nominal_hash_rate, o->max_target, 0, false);
		}
		case SV2_MSG_SUBMIT_SHARES_EXTENDED: {
			const T_SV2_MSG_SUBMIT_SHARES_EXTENDED *s = &m.u.submit_shares_extended;
			if (!cl->channel_open || s->channel_id != cl->channel_id) return sv2_reject_share(c, s->sequence_number, cl->m.last_sent_diff, SV2_ERROR_INVALID_CHANNEL_ID);
			if (!cl->channel_extended) return sv2_reject_share(c, s->sequence_number, cl->m.last_sent_diff, SV2_ERROR_INVALID_CHANNEL_ID);
			return sv2_handle_share(c, s->sequence_number, s->job_id, s->nonce, s->ntime, s->version, s->extranonce);
		}
		case SV2_MSG_SUBMIT_SHARES_STANDARD: {
			const T_SV2_MSG_SUBMIT_SHARES_STANDARD *s = &m.u.submit_shares_standard;
			if (!cl->channel_open || s->channel_id != cl->channel_id) return sv2_reject_share(c, s->sequence_number, cl->m.last_sent_diff, SV2_ERROR_INVALID_CHANNEL_ID);
			if (cl->channel_extended) return sv2_reject_share(c, s->sequence_number, cl->m.last_sent_diff, SV2_ERROR_INVALID_CHANNEL_ID);
			return sv2_handle_share(c, s->sequence_number, s->job_id, s->nonce, s->ntime, s->version, sv2_bytes(NULL, 0));
		}
		case SV2_MSG_UPDATE_CHANNEL: {
			const T_SV2_MSG_UPDATE_CHANNEL *u = &m.u.update_channel;
			uint64_t d;
			if (!cl->channel_open || u->channel_id != cl->channel_id) return 0;
			d = datum_sv2_diff_from_max_target(u->maximum_target);
			if (d == DATUM_SV2_DIFF_UNREACHABLE) return sv2_send_update_channel_error(c, u->channel_id, SV2_ERROR_MAX_TARGET_OUT_OF_RANGE);
			cl->m.forced_high_min_diff = (d > cl->fingerprint_min_diff) ? d : cl->fingerprint_min_diff;
			if (cl->m.current_diff < cl->m.forced_high_min_diff) {
				cl->m.current_diff = cl->m.forced_high_min_diff;
				return sv2_send_job(c, false, true, false);
			}
			return 0;
		}
		case SV2_MSG_CLOSE_CHANNEL: {
			DLOG_DEBUG("SV2 client %s closed its channel", c->rem_host);
			return -1;
		}
		default: {
			DLOG_DEBUG("SV2 client %s sent unhandled message type 0x%02x (%u bytes)", c->rem_host, m.msg_type, len - SV2_FRAME_HEADER_SIZE);
			return 0;
		}
	}
}

/////////////////////////////////
// Socket app callbacks
/////////////////////////////////

// Binary-mode receive callback: consume as many complete units as the
// buffer holds and return how many bytes were used, or negative to drop
// the client.
int datum_sv2_socket_thread_client_data(T_DATUM_CLIENT_DATA *c, unsigned char *buf, int len) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	int consumed = 0;
	int r;
	
	if (cl->state == DATUM_SV2_STATE_HANDSHAKE) {
		unsigned char act2[SV2_NOISE_ACT2_SIZE];
		if (len < SV2_NOISE_ACT1_SIZE) return 0;
		r = sv2_noise_responder_act2(&cl->noise, buf, act2, (uint32_t)time(NULL));
		if (r != SV2_OK) {
			DLOG_DEBUG("SV2 handshake failed for %s (%d)", c->rem_host, r);
			return -1;
		}
		if (c->out_buf + (int)sizeof(act2) >= CLIENT_BUFFER) return -1;
		datum_socket_send_chars_to_client(c, (char *)act2, sizeof(act2));
		cl->state = DATUM_SV2_STATE_SETUP;
		consumed = SV2_NOISE_ACT1_SIZE;
		buf += SV2_NOISE_ACT1_SIZE;
		len -= SV2_NOISE_ACT1_SIZE;
	}
	
	while (len > 0) {
		uint32_t out_len = 0, used = 0;
		r = sv2_noise_read_frame(&cl->noise, buf, (uint32_t)len, cl->rx_frame, sizeof(cl->rx_frame), &out_len, &used);
		consumed += (int)used;
		buf += used;
		len -= (int)used;
		if (r == SV2_NEED_MORE) break;
		if (r != SV2_OK) {
			DLOG_DEBUG("SV2 frame from %s rejected (%d)", c->rem_host, r);
			return -1;
		}
		if (sv2_handle_frame(c, cl->rx_frame, out_len) < 0) return -1;
	}
	(void)td;
	return consumed;
}

void datum_sv2_socket_thread_client_new(T_DATUM_CLIENT_DATA *c) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)c->datum_thread->app_thread_data;
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	static uint64_t unique_id_ctr = 0;
	
	memset(cl, 0, sizeof(*cl));
	cl->m.sdata = &td->sdata;
	cl->m.unique_id = 0x5200000000000000ULL | unique_id_ctr++;
	cl->m.connect_tsms = td->sdata.loop_tsms > 0 ? td->sdata.loop_tsms : current_time_millis();
	cl->m.stats.last_swap_tsms = cl->m.stats.last_share_tsms;
	cl->state = DATUM_SV2_STATE_HANDSHAKE;
	
	if (sv2_noise_init_responder(&cl->noise, td->secp, &td->keys) != SV2_OK) {
		DLOG_ERROR("Could not initialise Noise for SV2 client %s", c->rem_host);
		sv2_kill(c);
		return;
	}
	DLOG_DEBUG("New SV2 client connected. %d (%s)", c->fd, c->rem_host);
}

void datum_sv2_socket_thread_client_closed(T_DATUM_CLIENT_DATA *c, const char *msg) {
	T_DATUM_SV2_CLIENT *cl = c->app_client_data;
	sv2_noise_clear(&cl->noise);
	cl->channel_open = false;
	cl->m.subscribed = false;
	DLOG_DEBUG("SV2 client connection closed. (%s)", msg);
}

void datum_sv2_socket_thread_init(T_DATUM_THREAD_DATA *my) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)my->app_thread_data;
	unsigned char seed[32];
	
	pthread_rwlock_rdlock(&stratum_global_job_ptr_lock);
	td->sdata.latest_stratum_job_index = global_latest_stratum_job_index;
	td->sdata.cur_stratum_job = global_cur_stratum_jobs[global_latest_stratum_job_index];
	pthread_rwlock_unlock(&stratum_global_job_ptr_lock);
	td->sdata.new_job = false;
	td->sdata.last_sent_job_state = 0;
	td->sdata.next_kick_check_tsms = current_time_millis() + 10000;
	
	datum_stratum_dupes_init(&td->sdata);
	
	td->secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	sv2_crypto_random(seed, sizeof(seed));
	if (!td->secp || !secp256k1_context_randomize(td->secp, seed)) {
		DLOG_FATAL("Could not create a secp256k1 context for SV2 thread %d", my->thread_id);
		panic_from_thread(__LINE__);
		return;
	}
	sodium_memzero(seed, sizeof(seed));
	
	if (sv2_noise_responder_keys_init(&td->keys, td->secp, sv2_authority_sk, (uint32_t)datum_config.stratum_v2_certificate_validity_hours * 3600u, (uint32_t)time(NULL)) != SV2_OK) {
		DLOG_FATAL("Could not derive SV2 keys for thread %d", my->thread_id);
		panic_from_thread(__LINE__);
		return;
	}
	td->next_cert_check_tsms = current_time_millis() + 60000;
}

static int sv2_thread_channel_count(T_DATUM_THREAD_DATA *my) {
	int i, n = 0;
	for (i = 0; i < my->app->max_clients_thread; i++) {
		T_DATUM_SV2_CLIENT *cl = my->client_data[i].app_client_data;
		if (my->client_data[i].fd && cl->channel_open) n++;
	}
	return n;
}

static void sv2_send_job_to_all(T_DATUM_THREAD_DATA *my, bool activate_prev_hash, bool new_block) {
	int i;
	for (i = 0; i < my->app->max_clients_thread; i++) {
		T_DATUM_SV2_CLIENT *cl = my->client_data[i].app_client_data;
		if (my->client_data[i].fd && cl->channel_open) {
			if (sv2_send_job(&my->client_data[i], activate_prev_hash, false, new_block) < 0) sv2_kill(&my->client_data[i]);
		}
	}
}

// The V1 thread loop, with SV2 sends.  The job state machine and the pacing
// of routine updates are kept identical so both servers behave the same
// way on a new block.
void datum_sv2_socket_thread_loop(T_DATUM_THREAD_DATA *my) {
	T_DATUM_SV2_THREAD_DATA *td = (T_DATUM_SV2_THREAD_DATA *)my->app_thread_data;
	T_DATUM_STRATUM_THREADPOOL_DATA *sdata = &td->sdata;
	T_DATUM_STRATUM_JOB *job;
	bool change_ready = true;
	uint64_t tsms, tsms2, tsms3;
	int i;
	
	pthread_rwlock_rdlock(&stratum_global_job_ptr_lock);
	if (global_latest_stratum_job_index != sdata->latest_stratum_job_index) {
		change_ready = true;
		if (sdata->last_was_empty && global_cur_stratum_jobs[global_latest_stratum_job_index]->job_state >= JOB_STATE_FULL_PRIORITY_WAIT_COINBASER) {
			if (!stratum_job_coinbaser_ready(sdata, global_cur_stratum_jobs[global_latest_stratum_job_index])) {
				if (sdata->last_job_height == global_cur_stratum_jobs[global_latest_stratum_job_index]->height) {
					change_ready = false;
				}
			}
		}
		if (change_ready) {
			sdata->cur_stratum_job = global_cur_stratum_jobs[global_latest_stratum_job_index];
			sdata->latest_stratum_job_index = global_latest_stratum_job_index;
			sdata->new_job = true;
			if (sdata->cur_stratum_job->job_state == JOB_STATE_EMPTY_PLUS) {
				sdata->last_was_empty = false;
			}
			sdata->notify_remaining_count = 0;
			sdata->full_coinbase_ready = false;
			sdata->last_job_height = sdata->cur_stratum_job->height;
		}
	}
	pthread_rwlock_unlock(&stratum_global_job_ptr_lock);
	
	sdata->loop_tsms = current_time_millis();
	
	job = sdata->cur_stratum_job;
	if (sdata->new_job && job) {
		switch (job->job_state) {
			case JOB_STATE_EMPTY_ONLY: {
				sdata->full_coinbase_ready = false;
				sv2_send_job_to_all(my, true, true);
				sdata->new_job = false;
				sdata->last_was_empty = true;
				sdata->last_sent_job_state = JOB_STATE_EMPTY_ONLY;
				break;
			}
			case JOB_STATE_EMPTY_PLUS: {
				sdata->full_coinbase_ready = false;
				if (!sdata->last_was_empty) {
					sv2_send_job_to_all(my, true, true);
					sdata->last_was_empty = true;
					sdata->last_sent_job_state = JOB_STATE_EMPTY_PLUS;
					break;
				}
				if (stratum_latest_empty_check_ready_for_full()) {
					sv2_send_job_to_all(my, false, false);
					sdata->new_job = false;
					sdata->last_was_empty = false;
					sdata->last_sent_job_state = JOB_STATE_EMPTY_PLUS;
				}
				break;
			}
			case JOB_STATE_FULL_PRIORITY: {
				sdata->full_coinbase_ready = false;
				sv2_send_job_to_all(my, false, false);
				sdata->new_job = false;
				sdata->last_was_empty = false;
				sdata->last_sent_job_state = JOB_STATE_FULL_PRIORITY;
				break;
			}
			case JOB_STATE_FULL_PRIORITY_WAIT_COINBASER: {
				sdata->full_coinbase_ready = false;
				if (stratum_job_coinbaser_ready(sdata, job)) {
					sv2_send_job_to_all(my, false, false);
					sdata->new_job = false;
					sdata->last_was_empty = false;
					sdata->last_sent_job_state = JOB_STATE_FULL_PRIORITY_WAIT_COINBASER;
				}
				break;
			}
			case JOB_STATE_FULL_NORMAL_WAIT_COINBASER: {
				sdata->full_coinbase_ready = false;
				if (stratum_job_coinbaser_ready(sdata, job)) {
					if (sdata->last_was_empty) {
						sv2_send_job_to_all(my, false, false);
					} else {
						sdata->notify_remaining_count = sv2_thread_channel_count(my);
						if (sdata->notify_remaining_count > 0) {
							sdata->notify_last_cid = -1;
							sdata->notify_start_time = sdata->loop_tsms;
							sdata->notify_delay_per_slot_tsms = ((datum_config.bitcoind_work_update_seconds - 3) * 1000) / sdata->notify_remaining_count;
							if (!sdata->notify_delay_per_slot_tsms) sdata->notify_delay_per_slot_tsms = 1;
							sdata->notify_last_time = sdata->loop_tsms - ((sdata->notify_delay_per_slot_tsms / my->app->max_threads) * my->thread_id);
						}
					}
					sdata->new_job = false;
					sdata->last_was_empty = false;
					sdata->last_sent_job_state = JOB_STATE_FULL_NORMAL_WAIT_COINBASER;
				}
				break;
			}
			default: break;
		}
	}
	
	// routine job updates are spread over the work update interval
	if (sdata->notify_remaining_count > 0) {
		tsms = sdata->loop_tsms - sdata->notify_last_time;
		if ((!tsms) || (tsms >= sdata->notify_delay_per_slot_tsms)) {
			tsms = tsms / sdata->notify_delay_per_slot_tsms;
			if (!tsms) tsms = 1;
			for (i = (sdata->notify_last_cid + 1); i < my->app->max_clients_thread; i++) {
				T_DATUM_SV2_CLIENT *cl = my->client_data[i].app_client_data;
				if (my->client_data[i].fd && cl->channel_open && cl->m.subscribe_tsms <= sdata->notify_start_time) {
					if (sv2_send_job(&my->client_data[i], false, false, false) < 0) sv2_kill(&my->client_data[i]);
					sdata->notify_remaining_count--;
					sdata->notify_last_cid = i;
					tsms--;
					if (!tsms) break;
				}
			}
			if (i == my->app->max_clients_thread) sdata->notify_remaining_count = 0;
			sdata->notify_last_time = sdata->loop_tsms;
		}
	}
	
	// clients that were sent a fatal error reply go once it is flushed
	for (i = 0; i < my->app->max_clients_thread; i++) {
		T_DATUM_SV2_CLIENT *cl = my->client_data[i].app_client_data;
		if (my->client_data[i].fd && cl->state == DATUM_SV2_STATE_CLOSING && my->client_data[i].out_buf == 0) {
			sv2_kill(&my->client_data[i]);
		}
	}
	
	// certificate renewal, well before expiry
	if (sdata->loop_tsms >= td->next_cert_check_tsms) {
		bool renewed = false;
		if (sv2_noise_responder_keys_refresh(&td->keys, td->secp, (uint32_t)time(NULL), &renewed) != SV2_OK) {
			DLOG_ERROR("SV2 certificate renewal failed on thread %d", my->thread_id);
		} else if (renewed) {
			DLOG_DEBUG("SV2 certificate renewed on thread %d", my->thread_id);
		}
		td->next_cert_check_tsms = sdata->loop_tsms + 60000;
	}
	
	// idle kicks, same policy and settings as V1
	if (sdata->loop_tsms >= sdata->next_kick_check_tsms) {
		if ((datum_config.stratum_v1_idle_timeout_no_subscribe > 0) || (datum_config.stratum_v1_idle_timeout_no_share > 0) || (datum_config.stratum_v1_idle_timeout_max_last_work)) {
			tsms = 1;
			tsms2 = 1;
			tsms3 = 1;
			if (datum_config.stratum_v1_idle_timeout_no_subscribe > 0) tsms = sdata->loop_tsms - (datum_config.stratum_v1_idle_timeout_no_subscribe * 1000);
			if (datum_config.stratum_v1_idle_timeout_no_share > 0) tsms2 = sdata->loop_tsms - (datum_config.stratum_v1_idle_timeout_no_share * 1000);
			if (datum_config.stratum_v1_idle_timeout_max_last_work > 0) tsms3 = sdata->loop_tsms - (datum_config.stratum_v1_idle_timeout_max_last_work * 1000);
			
			for (i = 0; i < my->app->max_clients_thread; i++) {
				T_DATUM_SV2_CLIENT *cl = my->client_data[i].app_client_data;
				if (!my->client_data[i].fd) continue;
				if (cl->channel_open) {
					if (cl->m.share_count_accepted > 0) {
						if (cl->m.stats.last_share_tsms < tsms3) {
							DLOG_DEBUG("Kicking SV2 client %d/%d (%s) for being idle > %d seconds without submitting any new shares.", my->thread_id, i, my->client_data[i].rem_host, datum_config.stratum_v1_idle_timeout_max_last_work);
							sv2_kill(&my->client_data[i]);
						}
					} else if (cl->m.connect_tsms < tsms2) {
						DLOG_DEBUG("Kicking SV2 client %d/%d (%s) for being idle > %d seconds without submitting any shares.", my->thread_id, i, my->client_data[i].rem_host, datum_config.stratum_v1_idle_timeout_no_share);
						sv2_kill(&my->client_data[i]);
					}
				} else if (cl->m.connect_tsms < tsms) {
					DLOG_DEBUG("Kicking SV2 client %d/%d (%s) for being idle > %d seconds without opening a channel.", my->thread_id, i, my->client_data[i].rem_host, datum_config.stratum_v1_idle_timeout_no_subscribe);
					sv2_kill(&my->client_data[i]);
				}
			}
		}
		sdata->next_kick_check_tsms = sdata->loop_tsms + 11150;
	}
}

/////////////////////////////////
// Server
/////////////////////////////////

int datum_sv2_global_client_count(void) {
	int j, ii, n = 0;
	if (!global_sv2_app) return 0;
	for (j = 0; j < global_sv2_app->max_threads; j++) {
		for (ii = 0; ii < global_sv2_app->max_clients_thread; ii++) {
			if (global_sv2_app->datum_threads[j].client_data[ii].fd > 0) {
				T_DATUM_SV2_CLIENT *cl = global_sv2_app->datum_threads[j].client_data[ii].app_client_data;
				if (cl->channel_open) n++;
			}
		}
	}
	return n;
}

double datum_sv2_est_total_th_sec(void) {
	double hr, thr = 0.0;
	unsigned char astat;
	uint64_t tsms;
	int j, ii;
	
	if (!global_sv2_app) return 0;
	tsms = current_time_millis();
	for (j = 0; j < global_sv2_app->max_threads; j++) {
		for (ii = 0; ii < global_sv2_app->max_clients_thread; ii++) {
			if (global_sv2_app->datum_threads[j].client_data[ii].fd > 0) {
				T_DATUM_SV2_CLIENT *cl = global_sv2_app->datum_threads[j].client_data[ii].app_client_data;
				T_DATUM_MINER_DATA *m = &cl->m;
				if (!cl->channel_open) continue;
				astat = m->stats.active_index ? 0 : 1;
				hr = 0.0;
				if ((m->stats.last_swap_ms > 0) && (m->stats.diff_accepted[astat] > 0)) {
					hr = ((double)m->stats.diff_accepted[astat] / (double)((double)m->stats.last_swap_ms / 1000.0)) * 0.004294967296;
				}
				if (((double)(tsms - m->stats.last_swap_tsms) / 1000.0) < 180.0) thr += hr;
			}
		}
	}
	return thr;
}

void datum_sv2_shutdown_all(void) {
	int tid;
	if (!global_sv2_app) return;
	for (tid = 0; tid < global_sv2_app->max_threads; ++tid) {
		if (!global_sv2_app->datum_threads[tid].is_active) continue;
		pthread_mutex_lock(&global_sv2_app->datum_threads[tid].thread_data_lock);
		global_sv2_app->datum_threads[tid].empty_request = true;
		pthread_mutex_unlock(&global_sv2_app->datum_threads[tid].thread_data_lock);
	}
}

void *datum_sv2_socket_server(void *arg) {
	T_DATUM_SOCKET_APP *app;
	pthread_t listener;
	int i, j, ret;
	uint64_t ram_allocated = 0;
	
	(void)arg;
	DLOG_DEBUG("Stratum V2 server startup");
	
	if (!sv2_authority_ready) {
		DLOG_FATAL("datum_sv2_init() must run before the SV2 server starts");
		panic_from_thread(__LINE__);
		return NULL;
	}
	
	app = (T_DATUM_SOCKET_APP *)calloc(1, sizeof(T_DATUM_SOCKET_APP));
	if (!app) {
		DLOG_FATAL("Could not allocate memory for Stratum V2 server app metadata!");
		panic_from_thread(__LINE__);
		return NULL;
	}
	ram_allocated += sizeof(T_DATUM_SOCKET_APP);
	
	strcpy(app->name, "Stratum V2 Server");
	app->init_func = datum_sv2_socket_thread_init;
	app->loop_func = datum_sv2_socket_thread_loop;
	app->client_cmd_func = NULL;
	app->client_data_func = datum_sv2_socket_thread_client_data;
	app->closed_client_func = datum_sv2_socket_thread_client_closed;
	app->new_client_func = datum_sv2_socket_thread_client_new;
	
	strncpy(app->listen_addr, datum_config.stratum_v2_listen_addr, sizeof(app->listen_addr) - 1);
	app->listen_port = datum_config.stratum_v2_listen_port;
	app->max_clients_thread = datum_config.stratum_v2_max_clients_per_thread;
	app->max_threads = datum_config.stratum_v2_max_threads;
	app->max_clients = datum_config.stratum_v2_max_clients;
	
	app->datum_threads = (T_DATUM_THREAD_DATA *)calloc(app->max_threads + 1, sizeof(T_DATUM_THREAD_DATA));
	if (!app->datum_threads) {
		DLOG_FATAL("Could not allocate memory for Stratum V2 server thread pool data!");
		panic_from_thread(__LINE__);
		return NULL;
	}
	ram_allocated += sizeof(T_DATUM_THREAD_DATA) * (app->max_threads + 1);
	
	app->datum_threads[0].app_thread_data = calloc(app->max_threads + 1, sizeof(T_DATUM_SV2_THREAD_DATA));
	if (!app->datum_threads[0].app_thread_data) {
		DLOG_FATAL("Could not allocate memory for Stratum V2 server thread pool app data!");
		panic_from_thread(__LINE__);
		return NULL;
	}
	for (i = 1; i < app->max_threads; i++) {
		app->datum_threads[i].app_thread_data = &((char *)app->datum_threads[0].app_thread_data)[sizeof(T_DATUM_SV2_THREAD_DATA) * i];
	}
	ram_allocated += sizeof(T_DATUM_SV2_THREAD_DATA) * (app->max_threads + 1);
	
	app->datum_threads[0].client_data[0].app_client_data = calloc((app->max_threads * app->max_clients_thread) + 1, sizeof(T_DATUM_SV2_CLIENT));
	if (!app->datum_threads[0].client_data[0].app_client_data) {
		DLOG_FATAL("Could not allocate memory for Stratum V2 server per-client data!");
		panic_from_thread(__LINE__);
		return NULL;
	}
	ram_allocated += ((app->max_threads * app->max_clients_thread) + 1) * sizeof(T_DATUM_SV2_CLIENT);
	for (i = 0; i < app->max_threads; i++) {
		for (j = 0; j < app->max_clients_thread; j++) {
			if (!((i == 0) && (j == 0))) {
				app->datum_threads[i].client_data[j].app_client_data = &((char *)app->datum_threads[0].client_data[0].app_client_data)[((i * app->max_clients_thread) + j) * sizeof(T_DATUM_SV2_CLIENT)];
			}
		}
	}
	
	// the V1 server owns the job locks and the submitblock thread; wait for
	// it to have a job before we accept anyone
	pthread_rwlock_rdlock(&stratum_global_job_ptr_lock);
	i = global_latest_stratum_job_index;
	pthread_rwlock_unlock(&stratum_global_job_ptr_lock);
	j = 0;
	while (i < 0 || !need_coinbaser_rwlocks_init_done) {
		usleep(50000);
		pthread_rwlock_rdlock(&stratum_global_job_ptr_lock);
		i = global_latest_stratum_job_index;
		pthread_rwlock_unlock(&stratum_global_job_ptr_lock);
		j++;
		if (j > 500 && j % 100 == 1) {
			DLOG_ERROR("SV2 server has not seen an initial stratum job after ~%d seconds.", j / 20);
		}
	}
	
	ret = pthread_create(&listener, NULL, datum_gateway_listener_thread, app);
	if (ret != 0) {
		DLOG_FATAL("Could not pthread_create for SV2 socket listener!: %s", strerror(ret));
		panic_from_thread(__LINE__);
		return NULL;
	}
	
	global_sv2_app = app;
	DLOG_INFO("Stratum V2 Server Init complete. Authority key: %s", sv2_authority_pk_b58);
	DLOG_DEBUG("%"PRIu64" MB of RAM allocated for Stratum V2 server data.", ram_allocated >> 20);
	
	while (1) {
		sleep(1);
	}
	return NULL;
}
