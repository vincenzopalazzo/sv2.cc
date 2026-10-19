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

#include <stdbool.h>
#include <string.h>

#include "sv2_sha256.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define SV2_HAVE_SHANI 1
#include <cpuid.h>
#include <immintrin.h>
#endif

#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__)) && (defined(__linux__) || defined(__APPLE__))
#define SV2_HAVE_ARMSHA 1
#include <arm_neon.h>
#ifdef __linux__
#include <sys/auxv.h>
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#endif
#endif

static const uint32_t K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

void sv2_sha256_init(uint32_t s[8]) {
	s[0] = 0x6a09e667; s[1] = 0xbb67ae85; s[2] = 0x3c6ef372; s[3] = 0xa54ff53a;
	s[4] = 0x510e527f; s[5] = 0x9b05688c; s[6] = 0x1f83d9ab; s[7] = 0x5be0cd19;
}

void sv2_sha256_state_to_bytes(const uint32_t s[8], unsigned char out[32]) {
	int i;
	for (i = 0; i < 8; i++) {
		out[i * 4] = (unsigned char)(s[i] >> 24);
		out[i * 4 + 1] = (unsigned char)(s[i] >> 16);
		out[i * 4 + 2] = (unsigned char)(s[i] >> 8);
		out[i * 4 + 3] = (unsigned char)(s[i]);
	}
}

/////////////////////////////////
// Portable
/////////////////////////////////

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static void transform_portable(uint32_t state[8], const unsigned char block[64]) {
	uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
	int i;
	
	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) | ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
	}
	for (; i < 64; i++) {
		w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
	}
	a = state[0]; b = state[1]; c = state[2]; d = state[3];
	e = state[4]; f = state[5]; g = state[6]; h = state[7];
	for (i = 0; i < 64; i++) {
		t1 = h + EP1(e) + CH(e, f, g) + K[i] + w[i];
		t2 = EP0(a) + MAJ(a, b, c);
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	state[0] += a; state[1] += b; state[2] += c; state[3] += d;
	state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/////////////////////////////////
// x86-64 SHA extensions
/////////////////////////////////

#ifdef SV2_HAVE_SHANI
__attribute__((target("sha,sse4.1,ssse3")))
static void transform_shani(uint32_t state[8], const unsigned char block[64]) {
	__m128i state0, state1, msg, tmp, w[4], abef_save, cdgh_save;
	const __m128i mask = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
	int j;
	
	tmp = _mm_loadu_si128((const __m128i *)&state[0]);
	state1 = _mm_loadu_si128((const __m128i *)&state[4]);
	tmp = _mm_shuffle_epi32(tmp, 0xB1);
	state1 = _mm_shuffle_epi32(state1, 0x1B);
	state0 = _mm_alignr_epi8(tmp, state1, 8);
	state1 = _mm_blend_epi16(state1, tmp, 0xF0);
	abef_save = state0;
	cdgh_save = state1;
	
	// Sixteen groups of four rounds.  Group j consumes message schedule
	// words W[4j..4j+3], held in w[j % 4]; the schedule for later groups is
	// produced with the msg1/msg2 instructions as the reference code does.
	for (j = 0; j < 16; j++) {
		if (j < 4) {
			w[j] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + j * 16)), mask);
		}
		msg = _mm_add_epi32(w[j & 3], _mm_loadu_si128((const __m128i *)&K[j * 4]));
		state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
		if (j >= 3 && j <= 14) {
			tmp = _mm_alignr_epi8(w[j & 3], w[(j - 1) & 3], 4);
			w[(j + 1) & 3] = _mm_add_epi32(w[(j + 1) & 3], tmp);
			w[(j + 1) & 3] = _mm_sha256msg2_epu32(w[(j + 1) & 3], w[j & 3]);
		}
		msg = _mm_shuffle_epi32(msg, 0x0E);
		state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
		if (j >= 1 && j <= 12) {
			w[(j - 1) & 3] = _mm_sha256msg1_epu32(w[(j - 1) & 3], w[j & 3]);
		}
	}
	
	state0 = _mm_add_epi32(state0, abef_save);
	state1 = _mm_add_epi32(state1, cdgh_save);
	tmp = _mm_shuffle_epi32(state0, 0x1B);
	state1 = _mm_shuffle_epi32(state1, 0xB1);
	state0 = _mm_blend_epi16(tmp, state1, 0xF0);
	state1 = _mm_alignr_epi8(state1, tmp, 8);
	_mm_storeu_si128((__m128i *)&state[0], state0);
	_mm_storeu_si128((__m128i *)&state[4], state1);
}
#endif

/////////////////////////////////
// ARMv8 SHA-2 instructions
/////////////////////////////////

#ifdef SV2_HAVE_ARMSHA
__attribute__((target("+crypto")))
static void transform_armsha(uint32_t state[8], const unsigned char block[64]) {
	uint32x4_t abcd, efgh, abcd_save, efgh_save, wk, prev, w[4];
	int j;
	
	abcd = abcd_save = vld1q_u32(&state[0]);
	efgh = efgh_save = vld1q_u32(&state[4]);
	for (j = 0; j < 4; j++) {
		w[j] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + j * 16)));
	}
	
	// Sixteen groups of four rounds.  Group j consumes W[4j..4j+3] from
	// w[j % 4] and then, for the first twelve groups, overwrites it with
	// W[4j+16..4j+19], which group j + 4 consumes.
	for (j = 0; j < 16; j++) {
		wk = vaddq_u32(w[j & 3], vld1q_u32(&K[j * 4]));
		prev = abcd;
		abcd = vsha256hq_u32(abcd, efgh, wk);
		efgh = vsha256h2q_u32(efgh, prev, wk);
		if (j < 12) {
			w[j & 3] = vsha256su1q_u32(vsha256su0q_u32(w[j & 3], w[(j + 1) & 3]), w[(j + 2) & 3], w[(j + 3) & 3]);
		}
	}
	
	vst1q_u32(&state[0], vaddq_u32(abcd, abcd_save));
	vst1q_u32(&state[4], vaddq_u32(efgh, efgh_save));
}
#endif

static void (*transform_impl)(uint32_t *, const unsigned char *) = NULL;
static const char *backend_name = "portable";

static void resolve(void) {
	transform_impl = transform_portable;
#ifdef SV2_HAVE_SHANI
	{
		// CPUID leaf 1 ECX: SSSE3 bit 9, SSE4.1 bit 19; leaf 7 EBX: SHA bit 29
		unsigned int a = 0, b = 0, c = 0, d = 0;
		bool ok = false;
		if (__get_cpuid(1, &a, &b, &c, &d)) {
			ok = ((c >> 9) & 1) && ((c >> 19) & 1);
		}
		if (ok) {
			ok = __get_cpuid_count(7, 0, &a, &b, &c, &d) && ((b >> 29) & 1);
		}
		if (ok) {
			transform_impl = transform_shani;
			backend_name = "x86-64 SHA extensions";
		}
	}
#endif
#ifdef SV2_HAVE_ARMSHA
	{
#ifdef __linux__
		bool ok = (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#else
		// every Apple arm64 CPU has the SHA-2 instructions
		bool ok = true;
#endif
		if (ok) {
			transform_impl = transform_armsha;
			backend_name = "ARMv8 SHA-2 instructions";
		}
	}
#endif
}

void sv2_sha256_transform(uint32_t state[8], const unsigned char block[64]) {
	if (!transform_impl) resolve();
	transform_impl(state, block);
}

const char *sv2_sha256_backend(void) {
	if (!transform_impl) resolve();
	return backend_name;
}
