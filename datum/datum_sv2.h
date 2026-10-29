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

#ifndef _DATUM_SV2_H_
#define _DATUM_SV2_H_

// Stratum V2 mining-protocol server for DATUM Gateway.
//
// A second socket app next to the Stratum V1 server: same epoll thread
// pool, same job pipeline, same share validation and DATUM pool
// submission, but the wire protocol is SV2 over Noise.  Each connection
// gets one mining channel (extended by default, standard on request) whose
// extranonce layout matches what DATUM already uses on V1:
//
//   extended:  extranonce_prefix = 4 byte session id, 8 rollable bytes
//   standard:  extranonce_prefix = 4 byte session id + 8 fixed bytes
//
// so the 12 byte extranonce, the coinbase parts and the DATUM protocol
// share path are untouched.

#include <secp256k1.h>
#include <stdbool.h>
#include <stdint.h>

#include "datum_sockets.h"
#include "datum_stratum.h"
#include "sv2_noise.h"

// Largest plaintext frame we accept from a miner.  SetupConnection with
// every string at its 255 byte maximum is about 1.3 KB; SubmitShares is
// under 64 bytes.
#define DATUM_SV2_MAX_RX_FRAME 4096

// Largest frame we send: NewExtendedMiningJob with a maximum size coinbase
// and 24 merkle branches.
#define DATUM_SV2_MAX_TX_FRAME (SV2_FRAME_HEADER_SIZE + 64 + (24 * 32) + (STRATUM_COINBASE1_MAX_LEN / 2) + (STRATUM_COINBASE2_MAX_LEN / 2))
#define DATUM_SV2_MAX_TX_WIRE (DATUM_SV2_MAX_TX_FRAME + SV2_NOISE_ENC_HEADER_SIZE + (2 * SV2_AEAD_MAC_SIZE))

#define DATUM_SV2_STATE_HANDSHAKE 0 // waiting for the initiator's 64 byte act 1
#define DATUM_SV2_STATE_SETUP 1     // transport up, waiting for SetupConnection
#define DATUM_SV2_STATE_READY 2     // SetupConnection done
#define DATUM_SV2_STATE_CLOSING 3   // an error reply is queued; drop the client once it is flushed

// Per thread data.  T_DATUM_MINER_DATA.sdata points at the first member,
// so everything that works on a V1 thread's data works here too.
typedef struct {
	T_DATUM_STRATUM_THREADPOOL_DATA sdata;
	
	secp256k1_context *secp;
	T_SV2_NOISE_RESPONDER_KEYS keys;
	uint64_t next_cert_check_tsms;
	
	// scratch for encoding and encrypting one frame
	unsigned char frame[DATUM_SV2_MAX_TX_FRAME];
	unsigned char wire[DATUM_SV2_MAX_TX_WIRE];
} T_DATUM_SV2_THREAD_DATA;

// Per client data.  T_DATUM_MINER_DATA comes first so the vardiff, stats,
// target table and DATUM submission code see an ordinary miner.
typedef struct {
	T_DATUM_MINER_DATA m;
	
	T_SV2_NOISE noise;
	int state;
	uint32_t setup_flags;
	
	// per-model difficulty floor from fingerprinting, kept apart from the
	// floor a miner asks for with max_target so neither can erase the other
	uint64_t fingerprint_min_diff;
	
	bool channel_open;
	bool channel_extended;
	uint32_t channel_id;
	uint16_t extranonce_size; // rollable bytes the miner owns
	unsigned char extranonce_prefix[12];
	unsigned char extranonce_prefix_len;
	
	// job->tsms at the time each job index was sent, so a share against a
	// recycled index is rejected instead of validated against the wrong job
	uint64_t job_tsms_sent[MAX_STRATUM_JOBS];
	
	// previous block hash and nbits the channel last received in
	// SetNewPrevHash.  SV2 carries both only there, so a job on any other
	// prev hash or nbits must activate them, even when this thread never saw
	// the empty new-block job.  nbits can change on the same prev hash: the
	// testnet minimum-difficulty rule does exactly that after 20 minutes.
	unsigned char active_prevhash[32];
	uint32_t active_nbits;
	bool has_active_prevhash;
	
	unsigned char rx_frame[DATUM_SV2_MAX_RX_FRAME];
} T_DATUM_SV2_CLIENT;

// Load or create the authority key.  Call once before starting the server.
int datum_sv2_init(void);

// Server thread entry point (pthread)
void *datum_sv2_socket_server(void *arg);

// Socket app callbacks
void datum_sv2_socket_thread_init(T_DATUM_THREAD_DATA *my);
void datum_sv2_socket_thread_loop(T_DATUM_THREAD_DATA *my);
int datum_sv2_socket_thread_client_data(T_DATUM_CLIENT_DATA *c, unsigned char *buf, int len);
void datum_sv2_socket_thread_client_closed(T_DATUM_CLIENT_DATA *c, const char *msg);
void datum_sv2_socket_thread_client_new(T_DATUM_CLIENT_DATA *c);

// SV2 job ids pack the DATUM job index, the coinbase index and two flags;
// exposed for the self-tests and the API.
#define DATUM_SV2_JOB_FLAG_QUICKDIFF 1
#define DATUM_SV2_JOB_FLAG_EMPTY 2
uint32_t datum_sv2_job_id_pack(unsigned int gidx, unsigned int cbidx, unsigned int flags);
bool datum_sv2_job_id_unpack(uint32_t job_id, unsigned int *gidx, unsigned int *cbidx, unsigned int *flags);

// Difficulty for a miner's max_target: a power of two whose target is at
// or below it, 0 when any target is (the usual all-ones), and
// DATUM_SV2_DIFF_UNREACHABLE when none is (zero, or below what a 64-bit
// difficulty reaches), which the caller answers with max-target-out-of-range.
#define DATUM_SV2_DIFF_UNREACHABLE UINT64_MAX
uint64_t datum_sv2_diff_from_max_target(const unsigned char max_target[32]);

// Session id for a client slot; unique across the V1 and V2 servers
uint32_t datum_sv2_session_id(int thread_id, int cid);

int datum_sv2_global_client_count(void);
double datum_sv2_est_total_th_sec(void);
const char *datum_sv2_authority_pubkey_base58(void);
void datum_sv2_shutdown_all(void);

extern T_DATUM_SOCKET_APP *global_sv2_app;

#endif
