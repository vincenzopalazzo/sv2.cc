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

#ifndef _SV2_SHA256_H_
#define _SV2_SHA256_H_

#include <stddef.h>
#include <stdint.h>

// SHA-256 compression with a midstate interface, for the simulators' nonce
// loop.  A block header is 80 bytes: the first 64 are constant while the
// nonce rolls, so hashing one candidate costs two compressions instead of
// three when the midstate is kept.  Uses the SHA extensions on x86-64 and
// the SHA-2 instructions on ARMv8 when the CPU has them, a portable
// implementation otherwise.

void sv2_sha256_init(uint32_t state[8]);
void sv2_sha256_transform(uint32_t state[8], const unsigned char block[64]);
void sv2_sha256_state_to_bytes(const uint32_t state[8], unsigned char out[32]);

// Which implementation sv2_sha256_transform() resolved to
const char *sv2_sha256_backend(void);

#endif
