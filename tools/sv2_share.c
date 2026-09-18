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
