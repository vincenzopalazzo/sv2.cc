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

#ifndef _SV2_SHARE_H_
#define _SV2_SHARE_H_

#include "sv2_types.h"

// Proof-of-work arithmetic shared by the simulators.  Byte orders follow
// the wire: prev_hash, merkle path entries and the merkle root are the raw
// SHA256d outputs exactly as they sit in the 80 byte block header; targets
// and hashes compare as little endian 256 bit integers.

void sv2_share_sha256d(const unsigned char *in, size_t len, unsigned char out[32]);

// Merkle root for a coinbase assembled from the extended job parts:
//   coinbase = prefix || extranonce_prefix || extranonce || suffix
int sv2_share_merkle_root(T_SV2_BYTES prefix, T_SV2_BYTES extranonce_prefix, T_SV2_BYTES extranonce, T_SV2_BYTES suffix, const unsigned char *merkle_path, uint8_t merkle_path_count, unsigned char root[32]);

// Serialise the header and return its SHA256d
void sv2_share_header_hash(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce, unsigned char hash[32]);

// hash <= target, both little endian
bool sv2_share_meets_target(const unsigned char hash[32], const unsigned char target[32]);

// Target with the top `shift` bits clear: 2^(256-shift) - 1.  shift 32 is
// close to difficulty 1; shift 12 needs about 4096 hashes per share.
void sv2_share_target_from_shift(unsigned int shift, unsigned char target[32]);

void sv2_share_hex(const unsigned char *in, size_t len, char *out);

// Scan nonce_count nonces from nonce_start for a header hash at or below
// target, keeping the midstate of the constant first 64 bytes.  Returns 1
// with *found_nonce and hash filled in, 0 when the range is exhausted or
// *stop became non-zero.
int sv2_share_scan(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce_start, uint32_t nonce_count, const unsigned char target[32], uint32_t *found_nonce, unsigned char hash[32], volatile int *stop);

// Cross-check sv2_share_scan() against the reference hash on a few inputs;
// returns true when they agree.
bool sv2_share_scan_selftest(void);

#endif
