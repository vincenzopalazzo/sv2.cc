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

// sv2.cc's protocol interface on top of libsv2_sri (sri-capi/), so that
// datum_sv2.c and the tools build unchanged against the SRI crates.
//
// This file replaces src/sv2_codec.c, sv2_crypto_sodium.c, sv2_frame.c,
// sv2_msg_common.c, sv2_msg_mining.c and sv2_noise.c, and goes with
// sri-capi/shim/sv2_noise.h in place of src/sv2_noise.h.  Everything the
// protocol does (Noise, framing, binary encoding) happens in the SRI crates;
// what is here only moves fields between sv2.cc's structs and sv2_sri.h's.
//
// Provided: every sv2_noise_* and sv2_msg_* function, sv2_frame_header_*,
// the little endian and string helpers of sv2_codec.h, and
// sv2_crypto_init/random/sha256/memzero.  Not provided: the T_SV2_READER /
// T_SV2_WRITER field codec and sv2_frame_begin/finish (sv2.cc's own
// encoder internals) and the AEAD/HMAC primitives of sv2_crypto.h, which
// nothing outside src/ calls.

#include <stdint.h>
#include <string.h>

#include <sv2_sri.h>

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_noise.h"

// The error codes are shared by value, so they pass straight through.
_Static_assert(SV2_SRI_OK == SV2_OK, "error codes");
_Static_assert(SV2_SRI_NEED_MORE == SV2_NEED_MORE, "error codes");
_Static_assert(SV2_SRI_ERR_TRUNCATED == SV2_ERR_TRUNCATED, "error codes");
_Static_assert(SV2_SRI_ERR_OVERFLOW == SV2_ERR_OVERFLOW, "error codes");
_Static_assert(SV2_SRI_ERR_INVALID == SV2_ERR_INVALID, "error codes");
_Static_assert(SV2_SRI_ERR_CRYPTO == SV2_ERR_CRYPTO, "error codes");
_Static_assert(SV2_SRI_ERR_STATE == SV2_ERR_STATE, "error codes");
_Static_assert(SV2_SRI_ERR_CERT == SV2_ERR_CERT, "error codes");
_Static_assert(SV2_SRI_ERR_TRAILING == SV2_ERR_TRAILING, "error codes");
_Static_assert(SV2_SRI_ACT1_SIZE == SV2_NOISE_ACT1_SIZE, "handshake sizes");
_Static_assert(SV2_SRI_ACT2_SIZE == SV2_NOISE_ACT2_SIZE, "handshake sizes");
_Static_assert(SV2_SRI_ENCRYPTED_HEADER_SIZE == SV2_NOISE_ENC_HEADER_SIZE, "frame sizes");

// binary_sv2 decodes from a mutable slice and never writes to it; sv2.cc's
// decoders take a const payload.
#define PAYLOAD(p) ((uint8_t *)(uintptr_t)(p))

static inline Sv2SriBytes to_sri(T_SV2_BYTES b) {
	Sv2SriBytes s;
	s.data = b.data;
	s.len = b.len;
	return s;
}

static inline T_SV2_BYTES from_sri(Sv2SriBytes s) {
	return sv2_bytes(s.data, s.len);
}

/////////////////////////////////
// Crypto and codec helpers
/////////////////////////////////

int sv2_crypto_init(void) {
	return SV2_OK;
}

void sv2_crypto_random(unsigned char *buf, size_t len) {
	sv2_sri_random(buf, len);
}

void sv2_crypto_sha256(const unsigned char *in, size_t len, unsigned char out[SV2_HASH_SIZE]) {
	sv2_sri_sha256(in, len, out);
}

void sv2_crypto_memzero(void *p, size_t len) {
	volatile unsigned char *v = p;
	while (len--) *v++ = 0;
}

uint16_t sv2_get_u16(const unsigned char *p) {
	return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t sv2_get_u24(const unsigned char *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

uint32_t sv2_get_u32(const unsigned char *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t sv2_get_u64(const unsigned char *p) {
	return (uint64_t)sv2_get_u32(p) | ((uint64_t)sv2_get_u32(p + 4) << 32);
}

void sv2_put_u16(unsigned char *p, uint16_t v) {
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
}

void sv2_put_u24(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
}

void sv2_put_u32(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

void sv2_put_u64(unsigned char *p, uint64_t v) {
	sv2_put_u32(p, (uint32_t)v);
	sv2_put_u32(p + 4, (uint32_t)(v >> 32));
}

bool sv2_str_copy(char *dst, size_t dst_sz, T_SV2_BYTES src) {
	if (!dst_sz) return false;
	if (src.len >= dst_sz || (src.len && memchr(src.data, 0, src.len))) {
		dst[0] = 0;
		return false;
	}
	if (src.len) memcpy(dst, src.data, src.len);
	dst[src.len] = 0;
	return true;
}

T_SV2_BYTES sv2_str(const char *s) {
	size_t n = s ? strlen(s) : 0;
	if (n > 0xFFFFFFFFu) n = 0xFFFFFFFFu;
	return sv2_bytes(s, (uint32_t)n);
}

/////////////////////////////////
// Framing
/////////////////////////////////

int sv2_frame_header_parse(const unsigned char *buf, uint32_t len, T_SV2_FRAME_HEADER *h) {
	Sv2SriFrameHeader s;
	int r = sv2_sri_frame_header_decode(buf, len, &s);
	if (r != SV2_OK) return r;
	h->extension_type = s.extension_type;
	h->msg_type = s.msg_type;
	h->msg_length = s.msg_length;
	return SV2_OK;
}

int sv2_frame_header_write(unsigned char *buf, uint32_t cap, const T_SV2_FRAME_HEADER *h) {
	Sv2SriFrameHeader s;
	int r;
	s.extension_type = h->extension_type;
	s.msg_type = h->msg_type;
	s.msg_length = h->msg_length;
	r = sv2_sri_frame_header_encode(&s, buf, cap);
	return r < 0 ? r : SV2_OK;
}

bool sv2_msg_has_channel_bit(uint8_t msg_type) {
	return sv2_sri_msg_has_channel_bit(msg_type);
}

/////////////////////////////////
// Noise
/////////////////////////////////

int sv2_noise_responder_keys_init(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char *authority_sk, uint32_t cert_validity_seconds, uint32_t now) {
	(void)secp;
	(void)now;
	memset(keys, 0, sizeof(*keys));
	if (!cert_validity_seconds) return SV2_ERR_INVALID;
	keys->cert_validity_seconds = cert_validity_seconds;
	if (!authority_sk) return sv2_sri_authority_keypair_generate(keys->authority_sk, keys->authority_pk);
	memcpy(keys->authority_sk, authority_sk, 32);
	return sv2_sri_authority_pubkey(keys->authority_sk, keys->authority_pk);
}

int sv2_noise_responder_keys_refresh(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, uint32_t now, bool *renewed) {
	(void)keys;
	(void)secp;
	(void)now;
	*renewed = false;
	return SV2_OK;
}

int sv2_noise_authority_pk_to_base58(const unsigned char pk[32], char *out, size_t out_sz) {
	return sv2_sri_authority_pubkey_to_base58(pk, out, out_sz);
}

int sv2_noise_authority_pk_from_base58(const char *in, unsigned char pk[32]) {
	return sv2_sri_authority_pubkey_from_base58(in, pk);
}

void sv2_noise_clear(T_SV2_NOISE *n) {
	sv2_sri_noise_free(n->sri);
	memset(n, 0, sizeof(*n));
	n->state = SV2_NOISE_STATE_DEAD;
}

int sv2_noise_init_responder(T_SV2_NOISE *n, secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys) {
	(void)secp;
	memset(n, 0, sizeof(*n));
	n->sri = sv2_sri_noise_responder_new(keys->authority_pk, keys->authority_sk, keys->cert_validity_seconds);
	n->state = n->sri ? SV2_NOISE_STATE_INIT : SV2_NOISE_STATE_DEAD;
	return n->sri ? SV2_OK : SV2_ERR_INVALID;
}

int sv2_noise_init_initiator(T_SV2_NOISE *n, secp256k1_context *secp, const unsigned char *authority_pk) {
	(void)secp;
	memset(n, 0, sizeof(*n));
	n->is_initiator = true;
	n->sri = sv2_sri_noise_initiator_new(authority_pk);
	n->state = n->sri ? SV2_NOISE_STATE_INIT : SV2_NOISE_STATE_DEAD;
	return n->sri ? SV2_OK : SV2_ERR_INVALID;
}

int sv2_noise_initiator_act1(T_SV2_NOISE *n, unsigned char out[SV2_NOISE_ACT1_SIZE]) {
	int r;
	if (!n->is_initiator || n->state != SV2_NOISE_STATE_INIT) return SV2_ERR_STATE;
	r = sv2_sri_noise_initiator_step0(n->sri, out);
	if (r != SV2_OK) {
		sv2_noise_clear(n);
		return r;
	}
	n->state = SV2_NOISE_STATE_ACT1_SENT;
	return SV2_OK;
}

int sv2_noise_responder_act2(T_SV2_NOISE *n, const unsigned char in[SV2_NOISE_ACT1_SIZE], unsigned char out[SV2_NOISE_ACT2_SIZE], uint32_t now) {
	int r;
	if (n->is_initiator || n->state != SV2_NOISE_STATE_INIT) return SV2_ERR_STATE;
	r = sv2_sri_noise_responder_step1(n->sri, in, now, out);
	if (r != SV2_OK) {
		sv2_noise_clear(n);
		return r;
	}
	n->state = SV2_NOISE_STATE_TRANSPORT;
	return SV2_OK;
}

int sv2_noise_initiator_act2(T_SV2_NOISE *n, const unsigned char in[SV2_NOISE_ACT2_SIZE], uint32_t now) {
	int r;
	if (!n->is_initiator || n->state != SV2_NOISE_STATE_ACT1_SENT) return SV2_ERR_STATE;
	r = sv2_sri_noise_initiator_step2(n->sri, in, now);
	if (r != SV2_OK) {
		sv2_noise_clear(n);
		return r;
	}
	n->cert.authenticated = sv2_sri_noise_is_authenticated(n->sri);
	n->state = SV2_NOISE_STATE_TRANSPORT;
	return SV2_OK;
}

uint32_t sv2_noise_encrypted_payload_size(uint32_t payload_len) {
	return sv2_sri_noise_encrypted_payload_size(payload_len);
}

uint32_t sv2_noise_encrypted_frame_size(uint32_t frame_len) {
	return sv2_sri_noise_encrypted_frame_size(frame_len);
}

int sv2_noise_encrypt_frame(T_SV2_NOISE *n, const unsigned char *frame, uint32_t frame_len, unsigned char *out, uint32_t out_cap) {
	int r;
	if (n->state != SV2_NOISE_STATE_TRANSPORT) return SV2_ERR_STATE;
	r = sv2_sri_noise_encrypt_frame(n->sri, frame, frame_len, out, out_cap);
	if (r < 0 && !sv2_sri_noise_is_transport(n->sri)) n->state = SV2_NOISE_STATE_DEAD;
	return r;
}

int sv2_noise_read_frame(T_SV2_NOISE *n, const unsigned char *in, uint32_t in_len, unsigned char *out, uint32_t out_cap, uint32_t *out_len, uint32_t *consumed) {
	int r;
	*out_len = 0;
	*consumed = 0;
	if (n->state != SV2_NOISE_STATE_TRANSPORT) return SV2_ERR_STATE;
	r = sv2_sri_noise_read_frame(n->sri, in, in_len, out, out_cap, out_len, consumed);
	if (r < 0 && !sv2_sri_noise_is_transport(n->sri)) n->state = SV2_NOISE_STATE_DEAD;
	return r;
}

/////////////////////////////////
// Common messages
/////////////////////////////////

int sv2_msg_setup_connection_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SETUP_CONNECTION *m) {
	Sv2SriSetupConnection s;
	s.protocol = m->protocol;
	s.min_version = m->min_version;
	s.max_version = m->max_version;
	s.flags = m->flags;
	s.endpoint_host = to_sri(m->endpoint_host);
	s.endpoint_port = m->endpoint_port;
	s.vendor = to_sri(m->vendor);
	s.hardware_version = to_sri(m->hardware_version);
	s.firmware = to_sri(m->firmware);
	s.device_id = to_sri(m->device_id);
	return sv2_sri_setup_connection_encode(&s, buf, cap);
}

int sv2_msg_setup_connection_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SETUP_CONNECTION *m) {
	Sv2SriSetupConnection s;
	int r = sv2_sri_setup_connection_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->protocol = s.protocol;
	m->min_version = s.min_version;
	m->max_version = s.max_version;
	m->flags = s.flags;
	m->endpoint_host = from_sri(s.endpoint_host);
	m->endpoint_port = s.endpoint_port;
	m->vendor = from_sri(s.vendor);
	m->hardware_version = from_sri(s.hardware_version);
	m->firmware = from_sri(s.firmware);
	m->device_id = from_sri(s.device_id);
	return SV2_OK;
}

int sv2_msg_setup_connection_success_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SETUP_CONNECTION_SUCCESS *m) {
	Sv2SriSetupConnectionSuccess s;
	s.used_version = m->used_version;
	s.flags = m->flags;
	return sv2_sri_setup_connection_success_encode(&s, buf, cap);
}

int sv2_msg_setup_connection_success_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SETUP_CONNECTION_SUCCESS *m) {
	Sv2SriSetupConnectionSuccess s;
	int r = sv2_sri_setup_connection_success_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->used_version = s.used_version;
	m->flags = s.flags;
	return SV2_OK;
}

int sv2_msg_setup_connection_error_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SETUP_CONNECTION_ERROR *m) {
	Sv2SriSetupConnectionError s;
	s.flags = m->flags;
	s.error_code = to_sri(m->error_code);
	return sv2_sri_setup_connection_error_encode(&s, buf, cap);
}

int sv2_msg_setup_connection_error_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SETUP_CONNECTION_ERROR *m) {
	Sv2SriSetupConnectionError s;
	int r = sv2_sri_setup_connection_error_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->flags = s.flags;
	m->error_code = from_sri(s.error_code);
	return SV2_OK;
}

int sv2_msg_channel_endpoint_changed_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED *m) {
	Sv2SriChannelEndpointChanged s;
	s.channel_id = m->channel_id;
	return sv2_sri_channel_endpoint_changed_encode(&s, buf, cap);
}

int sv2_msg_channel_endpoint_changed_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED *m) {
	Sv2SriChannelEndpointChanged s;
	int r = sv2_sri_channel_endpoint_changed_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	return SV2_OK;
}

int sv2_msg_reconnect_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_RECONNECT *m) {
	Sv2SriReconnect s;
	s.new_host = to_sri(m->new_host);
	s.new_port = m->new_port;
	return sv2_sri_reconnect_encode(&s, buf, cap);
}

int sv2_msg_reconnect_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_RECONNECT *m) {
	Sv2SriReconnect s;
	int r = sv2_sri_reconnect_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->new_host = from_sri(s.new_host);
	m->new_port = s.new_port;
	return SV2_OK;
}

/////////////////////////////////
// Mining: channels
/////////////////////////////////

int sv2_msg_open_standard_mining_channel_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL *m) {
	Sv2SriOpenStandardMiningChannel s;
	s.request_id = m->request_id;
	s.user_identity = to_sri(m->user_identity);
	s.nominal_hash_rate = m->nominal_hash_rate;
	memcpy(s.max_target, m->max_target, 32);
	return sv2_sri_open_standard_mining_channel_encode(&s, buf, cap);
}

int sv2_msg_open_standard_mining_channel_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL *m) {
	Sv2SriOpenStandardMiningChannel s;
	int r = sv2_sri_open_standard_mining_channel_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->request_id = s.request_id;
	m->user_identity = from_sri(s.user_identity);
	m->nominal_hash_rate = s.nominal_hash_rate;
	memcpy(m->max_target, s.max_target, 32);
	return SV2_OK;
}

int sv2_msg_open_standard_mining_channel_success_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS *m) {
	Sv2SriOpenStandardMiningChannelSuccess s;
	s.request_id = m->request_id;
	s.channel_id = m->channel_id;
	memcpy(s.target, m->target, 32);
	s.extranonce_prefix = to_sri(m->extranonce_prefix);
	s.group_channel_id = m->group_channel_id;
	return sv2_sri_open_standard_mining_channel_success_encode(&s, buf, cap);
}

int sv2_msg_open_standard_mining_channel_success_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS *m) {
	Sv2SriOpenStandardMiningChannelSuccess s;
	int r = sv2_sri_open_standard_mining_channel_success_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->request_id = s.request_id;
	m->channel_id = s.channel_id;
	memcpy(m->target, s.target, 32);
	m->extranonce_prefix = from_sri(s.extranonce_prefix);
	m->group_channel_id = s.group_channel_id;
	return SV2_OK;
}

int sv2_msg_open_mining_channel_error_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR *m) {
	Sv2SriOpenMiningChannelError s;
	s.request_id = m->request_id;
	s.error_code = to_sri(m->error_code);
	return sv2_sri_open_mining_channel_error_encode(&s, buf, cap);
}

int sv2_msg_open_mining_channel_error_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR *m) {
	Sv2SriOpenMiningChannelError s;
	int r = sv2_sri_open_mining_channel_error_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->request_id = s.request_id;
	m->error_code = from_sri(s.error_code);
	return SV2_OK;
}

int sv2_msg_open_extended_mining_channel_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL *m) {
	Sv2SriOpenExtendedMiningChannel s;
	s.request_id = m->request_id;
	s.user_identity = to_sri(m->user_identity);
	s.nominal_hash_rate = m->nominal_hash_rate;
	memcpy(s.max_target, m->max_target, 32);
	s.min_extranonce_size = m->min_extranonce_size;
	return sv2_sri_open_extended_mining_channel_encode(&s, buf, cap);
}

int sv2_msg_open_extended_mining_channel_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL *m) {
	Sv2SriOpenExtendedMiningChannel s;
	int r = sv2_sri_open_extended_mining_channel_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->request_id = s.request_id;
	m->user_identity = from_sri(s.user_identity);
	m->nominal_hash_rate = s.nominal_hash_rate;
	memcpy(m->max_target, s.max_target, 32);
	m->min_extranonce_size = s.min_extranonce_size;
	return SV2_OK;
}

int sv2_msg_open_extended_mining_channel_success_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS *m) {
	Sv2SriOpenExtendedMiningChannelSuccess s;
	s.request_id = m->request_id;
	s.channel_id = m->channel_id;
	memcpy(s.target, m->target, 32);
	s.extranonce_size = m->extranonce_size;
	s.extranonce_prefix = to_sri(m->extranonce_prefix);
	s.group_channel_id = m->group_channel_id;
	return sv2_sri_open_extended_mining_channel_success_encode(&s, buf, cap);
}

int sv2_msg_open_extended_mining_channel_success_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS *m) {
	Sv2SriOpenExtendedMiningChannelSuccess s;
	int r = sv2_sri_open_extended_mining_channel_success_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->request_id = s.request_id;
	m->channel_id = s.channel_id;
	memcpy(m->target, s.target, 32);
	m->extranonce_size = s.extranonce_size;
	m->extranonce_prefix = from_sri(s.extranonce_prefix);
	m->group_channel_id = s.group_channel_id;
	return SV2_OK;
}

int sv2_msg_update_channel_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_UPDATE_CHANNEL *m) {
	Sv2SriUpdateChannel s;
	s.channel_id = m->channel_id;
	s.nominal_hash_rate = m->nominal_hash_rate;
	memcpy(s.maximum_target, m->maximum_target, 32);
	return sv2_sri_update_channel_encode(&s, buf, cap);
}

int sv2_msg_update_channel_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_UPDATE_CHANNEL *m) {
	Sv2SriUpdateChannel s;
	int r = sv2_sri_update_channel_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->nominal_hash_rate = s.nominal_hash_rate;
	memcpy(m->maximum_target, s.maximum_target, 32);
	return SV2_OK;
}

int sv2_msg_update_channel_error_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_UPDATE_CHANNEL_ERROR *m) {
	Sv2SriUpdateChannelError s;
	s.channel_id = m->channel_id;
	s.error_code = to_sri(m->error_code);
	return sv2_sri_update_channel_error_encode(&s, buf, cap);
}

int sv2_msg_update_channel_error_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_UPDATE_CHANNEL_ERROR *m) {
	Sv2SriUpdateChannelError s;
	int r = sv2_sri_update_channel_error_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->error_code = from_sri(s.error_code);
	return SV2_OK;
}

int sv2_msg_close_channel_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_CLOSE_CHANNEL *m) {
	Sv2SriCloseChannel s;
	s.channel_id = m->channel_id;
	s.reason_code = to_sri(m->reason_code);
	return sv2_sri_close_channel_encode(&s, buf, cap);
}

int sv2_msg_close_channel_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_CLOSE_CHANNEL *m) {
	Sv2SriCloseChannel s;
	int r = sv2_sri_close_channel_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->reason_code = from_sri(s.reason_code);
	return SV2_OK;
}

int sv2_msg_set_extranonce_prefix_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SET_EXTRANONCE_PREFIX *m) {
	Sv2SriSetExtranoncePrefix s;
	s.channel_id = m->channel_id;
	s.extranonce_prefix = to_sri(m->extranonce_prefix);
	return sv2_sri_set_extranonce_prefix_encode(&s, buf, cap);
}

int sv2_msg_set_extranonce_prefix_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SET_EXTRANONCE_PREFIX *m) {
	Sv2SriSetExtranoncePrefix s;
	int r = sv2_sri_set_extranonce_prefix_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->extranonce_prefix = from_sri(s.extranonce_prefix);
	return SV2_OK;
}

int sv2_msg_set_target_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SET_TARGET *m) {
	Sv2SriSetTarget s;
	s.channel_id = m->channel_id;
	memcpy(s.maximum_target, m->maximum_target, 32);
	return sv2_sri_set_target_encode(&s, buf, cap);
}

int sv2_msg_set_target_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SET_TARGET *m) {
	Sv2SriSetTarget s;
	int r = sv2_sri_set_target_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	memcpy(m->maximum_target, s.maximum_target, 32);
	return SV2_OK;
}

int sv2_msg_set_group_channel_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SET_GROUP_CHANNEL *m) {
	Sv2SriSetGroupChannel s;
	s.group_channel_id = m->group_channel_id;
	s.channel_ids_count = m->channel_ids_count;
	s.channel_ids = to_sri(m->channel_ids);
	return sv2_sri_set_group_channel_encode(&s, buf, cap);
}

int sv2_msg_set_group_channel_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SET_GROUP_CHANNEL *m) {
	Sv2SriSetGroupChannel s;
	int r = sv2_sri_set_group_channel_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->group_channel_id = s.group_channel_id;
	m->channel_ids_count = s.channel_ids_count;
	m->channel_ids = from_sri(s.channel_ids);
	return SV2_OK;
}

/////////////////////////////////
// Mining: jobs and shares
/////////////////////////////////

int sv2_msg_new_mining_job_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_NEW_MINING_JOB *m) {
	Sv2SriNewMiningJob s;
	s.channel_id = m->channel_id;
	s.job_id = m->job_id;
	s.has_min_ntime = m->has_min_ntime;
	s.min_ntime = m->min_ntime;
	s.version = m->version;
	memcpy(s.merkle_root, m->merkle_root, 32);
	return sv2_sri_new_mining_job_encode(&s, buf, cap);
}

int sv2_msg_new_mining_job_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_NEW_MINING_JOB *m) {
	Sv2SriNewMiningJob s;
	int r = sv2_sri_new_mining_job_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->job_id = s.job_id;
	m->has_min_ntime = s.has_min_ntime;
	m->min_ntime = s.min_ntime;
	m->version = s.version;
	memcpy(m->merkle_root, s.merkle_root, 32);
	return SV2_OK;
}

int sv2_msg_new_extended_mining_job_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_NEW_EXTENDED_MINING_JOB *m) {
	Sv2SriNewExtendedMiningJob s;
	s.channel_id = m->channel_id;
	s.job_id = m->job_id;
	s.has_min_ntime = m->has_min_ntime;
	s.min_ntime = m->min_ntime;
	s.version = m->version;
	s.version_rolling_allowed = m->version_rolling_allowed;
	s.merkle_path_count = m->merkle_path_count;
	s.merkle_path = to_sri(m->merkle_path);
	s.coinbase_tx_prefix = to_sri(m->coinbase_tx_prefix);
	s.coinbase_tx_suffix = to_sri(m->coinbase_tx_suffix);
	return sv2_sri_new_extended_mining_job_encode(&s, buf, cap);
}

int sv2_msg_new_extended_mining_job_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_NEW_EXTENDED_MINING_JOB *m) {
	Sv2SriNewExtendedMiningJob s;
	int r = sv2_sri_new_extended_mining_job_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->job_id = s.job_id;
	m->has_min_ntime = s.has_min_ntime;
	m->min_ntime = s.min_ntime;
	m->version = s.version;
	m->version_rolling_allowed = s.version_rolling_allowed;
	m->merkle_path_count = s.merkle_path_count;
	m->merkle_path = from_sri(s.merkle_path);
	m->coinbase_tx_prefix = from_sri(s.coinbase_tx_prefix);
	m->coinbase_tx_suffix = from_sri(s.coinbase_tx_suffix);
	return SV2_OK;
}

int sv2_msg_set_new_prev_hash_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SET_NEW_PREV_HASH *m) {
	Sv2SriSetNewPrevHash s;
	s.channel_id = m->channel_id;
	s.job_id = m->job_id;
	memcpy(s.prev_hash, m->prev_hash, 32);
	s.min_ntime = m->min_ntime;
	s.nbits = m->nbits;
	return sv2_sri_set_new_prev_hash_encode(&s, buf, cap);
}

int sv2_msg_set_new_prev_hash_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SET_NEW_PREV_HASH *m) {
	Sv2SriSetNewPrevHash s;
	int r = sv2_sri_set_new_prev_hash_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->job_id = s.job_id;
	memcpy(m->prev_hash, s.prev_hash, 32);
	m->min_ntime = s.min_ntime;
	m->nbits = s.nbits;
	return SV2_OK;
}

int sv2_msg_submit_shares_standard_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SUBMIT_SHARES_STANDARD *m) {
	Sv2SriSubmitSharesStandard s;
	s.channel_id = m->channel_id;
	s.sequence_number = m->sequence_number;
	s.job_id = m->job_id;
	s.nonce = m->nonce;
	s.ntime = m->ntime;
	s.version = m->version;
	return sv2_sri_submit_shares_standard_encode(&s, buf, cap);
}

int sv2_msg_submit_shares_standard_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SUBMIT_SHARES_STANDARD *m) {
	Sv2SriSubmitSharesStandard s;
	int r = sv2_sri_submit_shares_standard_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->sequence_number = s.sequence_number;
	m->job_id = s.job_id;
	m->nonce = s.nonce;
	m->ntime = s.ntime;
	m->version = s.version;
	return SV2_OK;
}

int sv2_msg_submit_shares_extended_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SUBMIT_SHARES_EXTENDED *m) {
	Sv2SriSubmitSharesExtended s;
	s.channel_id = m->channel_id;
	s.sequence_number = m->sequence_number;
	s.job_id = m->job_id;
	s.nonce = m->nonce;
	s.ntime = m->ntime;
	s.version = m->version;
	s.extranonce = to_sri(m->extranonce);
	return sv2_sri_submit_shares_extended_encode(&s, buf, cap);
}

int sv2_msg_submit_shares_extended_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SUBMIT_SHARES_EXTENDED *m) {
	Sv2SriSubmitSharesExtended s;
	int r = sv2_sri_submit_shares_extended_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->sequence_number = s.sequence_number;
	m->job_id = s.job_id;
	m->nonce = s.nonce;
	m->ntime = s.ntime;
	m->version = s.version;
	m->extranonce = from_sri(s.extranonce);
	return SV2_OK;
}

int sv2_msg_submit_shares_success_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SUBMIT_SHARES_SUCCESS *m) {
	Sv2SriSubmitSharesSuccess s;
	s.channel_id = m->channel_id;
	s.last_sequence_number = m->last_sequence_number;
	s.new_submits_accepted_count = m->new_submits_accepted_count;
	s.new_shares_sum = m->new_shares_sum;
	return sv2_sri_submit_shares_success_encode(&s, buf, cap);
}

int sv2_msg_submit_shares_success_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SUBMIT_SHARES_SUCCESS *m) {
	Sv2SriSubmitSharesSuccess s;
	int r = sv2_sri_submit_shares_success_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->last_sequence_number = s.last_sequence_number;
	m->new_submits_accepted_count = s.new_submits_accepted_count;
	m->new_shares_sum = s.new_shares_sum;
	return SV2_OK;
}

int sv2_msg_submit_shares_error_encode(unsigned char *buf, uint32_t cap, const T_SV2_MSG_SUBMIT_SHARES_ERROR *m) {
	Sv2SriSubmitSharesError s;
	s.channel_id = m->channel_id;
	s.sequence_number = m->sequence_number;
	s.error_code = to_sri(m->error_code);
	return sv2_sri_submit_shares_error_encode(&s, buf, cap);
}

int sv2_msg_submit_shares_error_decode(const unsigned char *payload, uint32_t len, T_SV2_MSG_SUBMIT_SHARES_ERROR *m) {
	Sv2SriSubmitSharesError s;
	int r = sv2_sri_submit_shares_error_decode(PAYLOAD(payload), len, &s);
	if (r != SV2_OK) return r;
	m->channel_id = s.channel_id;
	m->sequence_number = s.sequence_number;
	m->error_code = from_sri(s.error_code);
	return SV2_OK;
}
