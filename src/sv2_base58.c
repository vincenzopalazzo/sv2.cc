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

#include "sv2_base58.h"
#include "sv2_crypto.h"

#define CHECKSUM_SIZE 4
#define RAW_MAX (SV2_BASE58CHECK_MAX_DATA + CHECKSUM_SIZE)

static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static void checksum(const unsigned char *data, size_t len, unsigned char out[CHECKSUM_SIZE]) {
	unsigned char once[SV2_HASH_SIZE], twice[SV2_HASH_SIZE];
	sv2_crypto_sha256(data, len, once);
	sv2_crypto_sha256(once, sizeof(once), twice);
	memcpy(out, twice, CHECKSUM_SIZE);
	sv2_crypto_memzero(once, sizeof(once));
	sv2_crypto_memzero(twice, sizeof(twice));
}

int sv2_base58check_encode(const unsigned char *data, size_t len, char *out, size_t out_sz) {
	// the data can be a secret key: every local copy is wiped on return
	unsigned char raw[RAW_MAX];
	unsigned char digits[SV2_BASE58CHECK_MAX_TEXT]; // base 58, least significant first
	size_t raw_len = len + CHECKSUM_SIZE, digits_len = 0, zeros = 0, i, j, pos = 0;
	int r = SV2_ERR_OVERFLOW;

	if (len > SV2_BASE58CHECK_MAX_DATA) return SV2_ERR_INVALID;
	memcpy(raw, data, len);
	checksum(data, len, raw + len);

	while (zeros < raw_len && raw[zeros] == 0) zeros++;
	for (i = zeros; i < raw_len; i++) {
		unsigned int carry = raw[i];
		for (j = 0; j < digits_len; j++) {
			carry += (unsigned int)digits[j] << 8;
			digits[j] = (unsigned char)(carry % 58);
			carry /= 58;
		}
		// RAW_MAX bytes need at most 137 digits, fewer than digits holds
		while (carry) {
			digits[digits_len++] = (unsigned char)(carry % 58);
			carry /= 58;
		}
	}

	if (zeros + digits_len < out_sz) {
		for (i = 0; i < zeros; i++) out[pos++] = '1';
		for (i = 0; i < digits_len; i++) out[pos++] = alphabet[digits[digits_len - 1 - i]];
		out[pos] = 0;
		r = (int)pos;
	}
	sv2_crypto_memzero(raw, sizeof(raw));
	sv2_crypto_memzero(digits, sizeof(digits));
	return r;
}

int sv2_base58check_decode(const char *in, unsigned char *out, size_t len) {
	unsigned char acc[RAW_MAX]; // base 256, least significant first
	unsigned char raw[RAW_MAX];
	unsigned char check[CHECKSUM_SIZE];
	size_t acc_len = 0, zeros = 0, i, j;
	int r = SV2_ERR_INVALID;

	if (len > SV2_BASE58CHECK_MAX_DATA) return SV2_ERR_INVALID;
	while (in[zeros] == '1') zeros++;

	for (i = zeros; in[i]; i++) {
		const char *p = strchr(alphabet, in[i]);
		unsigned int carry;
		if (!p) goto done;
		carry = (unsigned int)(p - alphabet);
		for (j = 0; j < acc_len; j++) {
			carry += (unsigned int)acc[j] * 58;
			acc[j] = (unsigned char)(carry & 0xFF);
			carry >>= 8;
		}
		while (carry) {
			if (acc_len == sizeof(acc)) goto done;
			acc[acc_len++] = (unsigned char)(carry & 0xFF);
			carry >>= 8;
		}
	}
	if (zeros + acc_len != len + CHECKSUM_SIZE) goto done;

	memset(raw, 0, zeros);
	for (i = 0; i < acc_len; i++) raw[zeros + i] = acc[acc_len - 1 - i];
	checksum(raw, len, check);
	if (memcmp(check, raw + len, CHECKSUM_SIZE) != 0) goto done;
	memcpy(out, raw, len);
	r = SV2_OK;

done:
	sv2_crypto_memzero(acc, sizeof(acc));
	sv2_crypto_memzero(raw, sizeof(raw));
	return r;
}
