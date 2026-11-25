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

#ifndef _SV2_BASE58_H_
#define _SV2_BASE58_H_

#include <stddef.h>

#include "sv2_types.h"

// Base58check, the text form SRI gives its keys and certificates: the data,
// then the first 4 bytes of its double SHA-256, in base58.  Backend-neutral:
// it uses only sv2_crypto_sha256(), which both backends provide.

// Longest data this encodes (a 74 byte certificate needs the most)
#define SV2_BASE58CHECK_MAX_DATA 96
// Buffer size that holds the text of SV2_BASE58CHECK_MAX_DATA bytes and its NUL
#define SV2_BASE58CHECK_MAX_TEXT 140

// Writes the NUL-terminated text and returns its length, or a negative
// SV2_ERR_*: SV2_ERR_OVERFLOW when out_sz is too small, SV2_ERR_INVALID
// when len exceeds SV2_BASE58CHECK_MAX_DATA.
int sv2_base58check_encode(const unsigned char *data, size_t len, char *out, size_t out_sz);

// Decodes exactly len bytes into out.  SV2_ERR_INVALID for a character
// outside the alphabet, a wrong checksum or a different length.
int sv2_base58check_decode(const char *in, unsigned char *out, size_t len);

#endif
