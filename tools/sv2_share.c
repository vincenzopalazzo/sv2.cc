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

#include <string.h>

#include "sv2_codec.h"
#include "sv2_crypto.h"
#include "sv2_share.h"
#include "sv2_sha256.h"

void sv2_share_sha256d(const unsigned char *in, size_t len, unsigned char out[32]) {
	unsigned char tmp[32];
	sv2_crypto_sha256(in, len, tmp);
	sv2_crypto_sha256(tmp, 32, out);
}

int sv2_share_merkle_root(T_SV2_BYTES prefix, T_SV2_BYTES extranonce_prefix, T_SV2_BYTES extranonce, T_SV2_BYTES suffix, const unsigned char *merkle_path, uint8_t merkle_path_count, unsigned char root[32]) {
	unsigned char tmp[32], pair[64];
	unsigned int i;
	{
		// Assemble the coinbase in a bounded static buffer; the simulators
		// are single threaded so this is safe, and it keeps a 64 KB
		// coinbase off the stack.
		static unsigned char cb[65536 + 64 + 65536];
		size_t n = 0;
		if ((size_t)prefix.len + extranonce_prefix.len + extranonce.len + suffix.len > sizeof(cb)) return SV2_ERR_OVERFLOW;
		if (prefix.len) memcpy(cb + n, prefix.data, prefix.len);
		n += prefix.len;
		if (extranonce_prefix.len) memcpy(cb + n, extranonce_prefix.data, extranonce_prefix.len);
		n += extranonce_prefix.len;
		if (extranonce.len) memcpy(cb + n, extranonce.data, extranonce.len);
		n += extranonce.len;
		if (suffix.len) memcpy(cb + n, suffix.data, suffix.len);
		n += suffix.len;
		sv2_share_sha256d(cb, n, tmp);
	}
	for (i = 0; i < merkle_path_count; i++) {
		memcpy(pair, tmp, 32);
		memcpy(pair + 32, merkle_path + (i * 32), 32);
		sv2_share_sha256d(pair, 64, tmp);
	}
	memcpy(root, tmp, 32);
	return SV2_OK;
}

void sv2_share_header_hash(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce, unsigned char hash[32]) {
	unsigned char header[80];
	sv2_put_u32(header, version);
	memcpy(header + 4, prev_hash, 32);
	memcpy(header + 36, merkle_root, 32);
	sv2_put_u32(header + 68, ntime);
	sv2_put_u32(header + 72, nbits);
	sv2_put_u32(header + 76, nonce);
	sv2_share_sha256d(header, 80, hash);
}

bool sv2_share_meets_target(const unsigned char hash[32], const unsigned char target[32]) {
	int i;
	for (i = 31; i >= 0; i--) {
		if (hash[i] < target[i]) return true;
		if (hash[i] > target[i]) return false;
	}
	return true;
}

void sv2_share_target_from_shift(unsigned int shift, unsigned char target[32]) {
	unsigned int bits = 256 - (shift > 255 ? 255 : shift);
	unsigned int i;
	memset(target, 0, 32);
	for (i = 0; i < bits; i++) {
		target[i / 8] |= (unsigned char)(1u << (i % 8));
	}
}

void sv2_share_hex(const unsigned char *in, size_t len, char *out) {
	static const char hexd[] = "0123456789abcdef";
	size_t i;
	for (i = 0; i < len; i++) {
		out[i * 2] = hexd[in[i] >> 4];
		out[i * 2 + 1] = hexd[in[i] & 15];
	}
	out[len * 2] = 0;
}

/////////////////////////////////
// Nonce scanning
/////////////////////////////////

int sv2_share_scan(uint32_t version, const unsigned char prev_hash[32], const unsigned char merkle_root[32], uint32_t ntime, uint32_t nbits, uint32_t nonce_start, uint32_t nonce_count, const unsigned char target[32], uint32_t *found_nonce, unsigned char hash[32], volatile int *stop) {
	unsigned char header[80];
	unsigned char tail[64];
	unsigned char second[64];
	uint32_t midstate[8], s1[8], s2[8];
	uint32_t nonce = nonce_start;
	uint32_t left = nonce_count;
	uint32_t top = sv2_get_u32(target + 28), w;
	
	sv2_put_u32(header, version);
	memcpy(header + 4, prev_hash, 32);
	memcpy(header + 36, merkle_root, 32);
	sv2_put_u32(header + 68, ntime);
	sv2_put_u32(header + 72, nbits);
	
	sv2_sha256_init(midstate);
	sv2_sha256_transform(midstate, header);
	
	// second block of the first hash: bytes 64..79, padding, 640 bit length
	memset(tail, 0, sizeof(tail));
	memcpy(tail, header + 64, 12);
	tail[16] = 0x80;
	tail[62] = 0x02;
	tail[63] = 0x80;
	
	// the single block of the second hash: 32 byte digest, padding, 256 bits
	memset(second, 0, sizeof(second));
	second[32] = 0x80;
	second[62] = 0x01;
	second[63] = 0x00;
	
	while (left) {
		sv2_put_u32(tail + 12, nonce);
		memcpy(s1, midstate, sizeof(s1));
		sv2_sha256_transform(s1, tail);
		sv2_sha256_state_to_bytes(s1, second);
		sv2_sha256_init(s2);
		sv2_sha256_transform(s2, second);
		// The last state word holds the top 32 bits of the little endian
		// hash, byte swapped; comparing it with the target's top word
		// rejects almost every candidate without serialising anything.
		w = s2[7];
		w = (w >> 24) | ((w >> 8) & 0xff00u) | ((w << 8) & 0xff0000u) | (w << 24);
		if (w <= top) {
			sv2_sha256_state_to_bytes(s2, hash);
			if (sv2_share_meets_target(hash, target)) {
				*found_nonce = nonce;
				return 1;
			}
		}
		nonce++;
		left--;
		if ((left & 0xFFF) == 0 && stop && *stop) return 0;
	}
	return 0;
}

bool sv2_share_scan_selftest(void) {
	unsigned char prev[32], root[32], target[32], want[32], got[32];
	uint32_t nonce, i;
	int r;
	
	for (i = 0; i < 32; i++) {
		prev[i] = (unsigned char)(i * 3 + 1);
		root[i] = (unsigned char)(0xA0 - i);
	}
	// an all-ones target accepts every hash, so the scan must stop at the
	// first nonce with 32 leading zero bits... which is too rare to test.
	// Instead compare the hash the scan reports against the reference for
	// a target that only the scan's own hash can satisfy.
	for (i = 0; i < 8; i++) {
		uint32_t start = i * 7919u;
		sv2_share_header_hash(0x20000000, prev, root, 1700000000, 0x1d00ffff, start, want);
		// force the scan to report this exact nonce: target = its own hash,
		// and make the top-word check pass by only running when it does
		if (sv2_get_u32(want + 28) != 0) continue;
		memcpy(target, want, 32);
		r = sv2_share_scan(0x20000000, prev, root, 1700000000, 0x1d00ffff, start, 1, target, &nonce, got, NULL);
		if (r != 1 || nonce != start || memcmp(got, want, 32) != 0) return false;
	}
	// the scan must find the first nonce whose reference hash meets an easy
	// target, and report the same hash
	{
		unsigned char easy[32];
		uint32_t n;
		memset(easy, 0xFF, 32);
		easy[31] = 0x00;
		easy[30] = 0x0F; // top word 0x000FFFFF: about one hash in 4096
		for (n = 0; n < 1000000; n++) {
			sv2_share_header_hash(0x20000000, prev, root, 1700000000, 0x1d00ffff, n, want);
			if (sv2_share_meets_target(want, easy)) break;
		}
		if (n == 1000000) return false;
		r = sv2_share_scan(0x20000000, prev, root, 1700000000, 0x1d00ffff, 0, 1000000, easy, &nonce, got, NULL);
		if (r != 1 || nonce != n || memcmp(got, want, 32) != 0) return false;
	}
	// full comparison of the two hash paths on ordinary inputs, via the
	// portable state export: hash the same header both ways
	for (i = 0; i < 64; i++) {
		unsigned char header[80];
		uint32_t st[8];
		unsigned char blk[64], mid[32];
		sv2_put_u32(header, 0x20000000);
		memcpy(header + 4, prev, 32);
		memcpy(header + 36, root, 32);
		sv2_put_u32(header + 68, 1700000000 + i);
		sv2_put_u32(header + 72, 0x1d00ffff);
		sv2_put_u32(header + 76, i * 65537u);
		sv2_share_header_hash(0x20000000, prev, root, 1700000000 + i, 0x1d00ffff, i * 65537u, want);
		sv2_sha256_init(st);
		sv2_sha256_transform(st, header);
		memset(blk, 0, sizeof(blk));
		memcpy(blk, header + 64, 16);
		blk[16] = 0x80;
		blk[62] = 0x02;
		blk[63] = 0x80;
		sv2_sha256_transform(st, blk);
		sv2_sha256_state_to_bytes(st, mid);
		memset(blk, 0, sizeof(blk));
		memcpy(blk, mid, 32);
		blk[32] = 0x80;
		blk[62] = 0x01;
		sv2_sha256_init(st);
		sv2_sha256_transform(st, blk);
		sv2_sha256_state_to_bytes(st, got);
		if (memcmp(got, want, 32) != 0) return false;
	}
	return true;
}
