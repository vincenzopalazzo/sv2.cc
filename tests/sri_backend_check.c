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

// sv2.cc's protocol layer and libsv2_sri (the SRI crates behind a C API)
// linked side by side, so either can be checked against the other:
//
//   - every message encodes to the same bytes in both;
//   - SRI decodes sv2.cc's bytes back to the same message, and rejects
//     garbage after a message and missing bytes as sv2.cc does;
//   - both frame decoders find the same message in a frame and agree on
//     what is not one (unknown types, extensions, a wrong channel_msg bit),
//     and the one place they differ (TLV fields) is pinned down;
//   - authority keys print the same base58 text;
//   - a certificate issued by either is accepted by the initiator of both,
//     whichever of the two presents it, for the same static key and over
//     the same times, and refused by both otherwise;
//   - handshakes complete across implementations in both directions, and
//     a responder signed by the wrong authority is refused by both;
//   - frames go through both transports, including a payload larger than
//     one Noise chunk and input that arrives a byte at a time.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <sv2_sri.h>

#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_noise.h"

static int failures = 0;

// the authority behind the test's keys, which the responder keys never hold
static unsigned char authority_sk[32];

#define CHECK(cond)                                                          \
	do {                                                                       \
		if (!(cond)) {                                                         \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
			failures++;                                                        \
		}                                                                      \
	} while (0)

#define BUF 140000

static unsigned char c_frame[BUF], s_frame[BUF], again[BUF];

static Sv2SriBytes sb(T_SV2_BYTES b) {
	Sv2SriBytes s;
	s.data = b.data;
	s.len = b.len;
	return s;
}

static void fill(unsigned char *p, size_t n, unsigned seed) {
	size_t i;
	for (i = 0; i < n; i++) p[i] = (unsigned char)((i * 37u + seed * 11u) ^ (i >> 7));
}

// Compare the two frames and check that SRI decodes the payload and encodes
// it back to the same bytes.  decode_reencode is given the payload and must
// return the length of the frame it re-encoded into `again`.
typedef int (*T_ROUNDTRIP)(unsigned char *payload, uint32_t len, unsigned char *out, uint32_t cap);

static void same_frames(const char *what, int c_len, int s_len, T_ROUNDTRIP roundtrip) {
	unsigned char payload[BUF];
	uint32_t plen;
	int r;

	if (c_len < 0 || s_len < 0 || c_len != s_len || memcmp(c_frame, s_frame, (size_t)c_len) != 0) {
		fprintf(stderr, "%s: sv2.cc %d bytes, SRI %d bytes, contents %s\n", what, c_len, s_len,
		        (c_len == s_len && c_len > 0) ? "differ" : "-");
		failures++;
		return;
	}
	plen = (uint32_t)c_len - SV2_FRAME_HEADER_SIZE;
	memcpy(payload, c_frame + SV2_FRAME_HEADER_SIZE, plen);
	r = roundtrip(payload, plen, again, sizeof(again));
	if (r != c_len || memcmp(again, c_frame, (size_t)c_len) != 0) {
		fprintf(stderr, "%s: SRI decode and re-encode gave %d bytes, want %d\n", what, r, c_len);
		failures++;
	}
	// one byte too many, one byte too few
	payload[plen] = 0;
	memcpy(payload, c_frame + SV2_FRAME_HEADER_SIZE, plen);
	r = roundtrip(payload, plen + 1, again, sizeof(again));
	if (r != SV2_SRI_ERR_TRAILING) {
		fprintf(stderr, "%s: trailing byte gave %d\n", what, r);
		failures++;
	}
	if (plen > 0) {
		r = roundtrip(payload, plen - 1, again, sizeof(again));
		if (r >= 0) {
			fprintf(stderr, "%s: short payload accepted\n", what);
			failures++;
		}
	}
}

/////////////////////////////////
// Round trips through the SRI decoders
/////////////////////////////////

// The SRI records travel in one tagged union, decoded and encoded by one
// function each; these give them the shape of sv2.cc's per-message
// functions, so the checks below read the same for both.
static int sri_encode(uint8_t msg_type, const void *rec, size_t rec_size, unsigned char *out, uint32_t cap) {
	Sv2SriMessage s;
	memset(&s, 0, sizeof(s));
	s.msg_type = msg_type;
	memcpy(&s.u, rec, rec_size);
	return sv2_sri_message_encode(&s, out, cap);
}

static int sri_decode(uint8_t msg_type, unsigned char *payload, uint32_t len, void *rec, size_t rec_size) {
	Sv2SriMessage s;
	int r = sv2_sri_message_decode(sv2_sri_msg_has_channel_bit(msg_type) ? SV2_CHANNEL_MSG_BIT : 0, msg_type, payload, len, &s);
	if (r != SV2_SRI_OK) return r;
	if (s.msg_type != msg_type) return SV2_SRI_ERR_INVALID;
	memcpy(rec, &s.u, rec_size);
	return SV2_SRI_OK;
}

#define SRI_MESSAGE(fn, type, MSG)                                                                 \
	static int sv2_sri_##fn##_encode(const type *m, unsigned char *out, uint32_t cap) {            \
		return sri_encode(MSG, m, sizeof(*m), out, cap);                                           \
	}                                                                                              \
	static int sv2_sri_##fn##_decode(unsigned char *payload, uint32_t len, type *m) {              \
		return sri_decode(MSG, payload, len, m, sizeof(*m));                                       \
	}

SRI_MESSAGE(setup_connection, Sv2SriSetupConnection, SV2_SRI_MSG_SETUP_CONNECTION)
SRI_MESSAGE(setup_connection_success, Sv2SriSetupConnectionSuccess, SV2_SRI_MSG_SETUP_CONNECTION_SUCCESS)
SRI_MESSAGE(setup_connection_error, Sv2SriSetupConnectionError, SV2_SRI_MSG_SETUP_CONNECTION_ERROR)
SRI_MESSAGE(channel_endpoint_changed, Sv2SriChannelEndpointChanged, SV2_SRI_MSG_CHANNEL_ENDPOINT_CHANGED)
SRI_MESSAGE(reconnect, Sv2SriReconnect, SV2_SRI_MSG_RECONNECT)
SRI_MESSAGE(open_standard_mining_channel, Sv2SriOpenStandardMiningChannel, SV2_SRI_MSG_OPEN_STANDARD_MINING_CHANNEL)
SRI_MESSAGE(open_standard_mining_channel_success, Sv2SriOpenStandardMiningChannelSuccess, SV2_SRI_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS)
SRI_MESSAGE(open_mining_channel_error, Sv2SriOpenMiningChannelError, SV2_SRI_MSG_OPEN_MINING_CHANNEL_ERROR)
SRI_MESSAGE(open_extended_mining_channel, Sv2SriOpenExtendedMiningChannel, SV2_SRI_MSG_OPEN_EXTENDED_MINING_CHANNEL)
SRI_MESSAGE(open_extended_mining_channel_success, Sv2SriOpenExtendedMiningChannelSuccess, SV2_SRI_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS)
SRI_MESSAGE(new_mining_job, Sv2SriNewMiningJob, SV2_SRI_MSG_NEW_MINING_JOB)
SRI_MESSAGE(new_extended_mining_job, Sv2SriNewExtendedMiningJob, SV2_SRI_MSG_NEW_EXTENDED_MINING_JOB)
SRI_MESSAGE(set_new_prev_hash, Sv2SriSetNewPrevHash, SV2_SRI_MSG_SET_NEW_PREV_HASH)
SRI_MESSAGE(set_target, Sv2SriSetTarget, SV2_SRI_MSG_SET_TARGET)
SRI_MESSAGE(update_channel, Sv2SriUpdateChannel, SV2_SRI_MSG_UPDATE_CHANNEL)
SRI_MESSAGE(update_channel_error, Sv2SriUpdateChannelError, SV2_SRI_MSG_UPDATE_CHANNEL_ERROR)
SRI_MESSAGE(close_channel, Sv2SriCloseChannel, SV2_SRI_MSG_CLOSE_CHANNEL)
SRI_MESSAGE(set_extranonce_prefix, Sv2SriSetExtranoncePrefix, SV2_SRI_MSG_SET_EXTRANONCE_PREFIX)
SRI_MESSAGE(submit_shares_standard, Sv2SriSubmitSharesStandard, SV2_SRI_MSG_SUBMIT_SHARES_STANDARD)
SRI_MESSAGE(submit_shares_extended, Sv2SriSubmitSharesExtended, SV2_SRI_MSG_SUBMIT_SHARES_EXTENDED)
SRI_MESSAGE(submit_shares_success, Sv2SriSubmitSharesSuccess, SV2_SRI_MSG_SUBMIT_SHARES_SUCCESS)
SRI_MESSAGE(submit_shares_error, Sv2SriSubmitSharesError, SV2_SRI_MSG_SUBMIT_SHARES_ERROR)
SRI_MESSAGE(set_group_channel, Sv2SriSetGroupChannel, SV2_SRI_MSG_SET_GROUP_CHANNEL)

#define ROUNDTRIP(fn, type)                                                                     \
	static int rt_##fn(unsigned char *payload, uint32_t len, unsigned char *out, uint32_t cap) { \
		type m;                                                                                 \
		int r = sv2_sri_##fn##_decode(payload, len, &m);                                        \
		if (r != SV2_SRI_OK) return r;                                                          \
		return sv2_sri_##fn##_encode(&m, out, cap);                                             \
	}

ROUNDTRIP(setup_connection, Sv2SriSetupConnection)
ROUNDTRIP(setup_connection_success, Sv2SriSetupConnectionSuccess)
ROUNDTRIP(setup_connection_error, Sv2SriSetupConnectionError)
ROUNDTRIP(channel_endpoint_changed, Sv2SriChannelEndpointChanged)
ROUNDTRIP(reconnect, Sv2SriReconnect)
ROUNDTRIP(open_standard_mining_channel, Sv2SriOpenStandardMiningChannel)
ROUNDTRIP(open_standard_mining_channel_success, Sv2SriOpenStandardMiningChannelSuccess)
ROUNDTRIP(open_mining_channel_error, Sv2SriOpenMiningChannelError)
ROUNDTRIP(open_extended_mining_channel, Sv2SriOpenExtendedMiningChannel)
ROUNDTRIP(open_extended_mining_channel_success, Sv2SriOpenExtendedMiningChannelSuccess)
ROUNDTRIP(new_mining_job, Sv2SriNewMiningJob)
ROUNDTRIP(new_extended_mining_job, Sv2SriNewExtendedMiningJob)
ROUNDTRIP(set_new_prev_hash, Sv2SriSetNewPrevHash)
ROUNDTRIP(set_target, Sv2SriSetTarget)
ROUNDTRIP(update_channel, Sv2SriUpdateChannel)
ROUNDTRIP(update_channel_error, Sv2SriUpdateChannelError)
ROUNDTRIP(close_channel, Sv2SriCloseChannel)
ROUNDTRIP(set_extranonce_prefix, Sv2SriSetExtranoncePrefix)
ROUNDTRIP(submit_shares_standard, Sv2SriSubmitSharesStandard)
ROUNDTRIP(submit_shares_extended, Sv2SriSubmitSharesExtended)
ROUNDTRIP(submit_shares_success, Sv2SriSubmitSharesSuccess)
ROUNDTRIP(submit_shares_error, Sv2SriSubmitSharesError)
ROUNDTRIP(set_group_channel, Sv2SriSetGroupChannel)

static void check_common_messages(void) {
	{
		T_SV2_MSG_SETUP_CONNECTION c;
		Sv2SriSetupConnection s;
		memset(&c, 0, sizeof(c));
		c.protocol = SV2_PROTOCOL_MINING;
		c.min_version = 2;
		c.max_version = 2;
		c.flags = SV2_SETUP_FLAG_REQUIRES_VERSION_ROLLING;
		c.endpoint_host = sv2_str("pool.example.org");
		c.endpoint_port = 3336;
		c.vendor = sv2_str("Bitaxe");
		c.hardware_version = sv2_str("BM1370");
		c.firmware = sv2_str("v2.9.0");
		c.device_id = sv2_str("");
		s.protocol = c.protocol;
		s.min_version = c.min_version;
		s.max_version = c.max_version;
		s.flags = c.flags;
		s.endpoint_host = sb(c.endpoint_host);
		s.endpoint_port = c.endpoint_port;
		s.vendor = sb(c.vendor);
		s.hardware_version = sb(c.hardware_version);
		s.firmware = sb(c.firmware);
		s.device_id = sb(c.device_id);
		same_frames("SetupConnection", sv2_msg_setup_connection_encode(c_frame, BUF, &c),
		            sv2_sri_setup_connection_encode(&s, s_frame, BUF), rt_setup_connection);
	}
	{
		T_SV2_MSG_SETUP_CONNECTION_SUCCESS c = {2, SV2_SETUP_SUCCESS_FLAG_REQUIRES_EXTENDED_CHANNELS};
		Sv2SriSetupConnectionSuccess s = {2, SV2_SETUP_SUCCESS_FLAG_REQUIRES_EXTENDED_CHANNELS};
		same_frames("SetupConnection.Success", sv2_msg_setup_connection_success_encode(c_frame, BUF, &c),
		            sv2_sri_setup_connection_success_encode(&s, s_frame, BUF), rt_setup_connection_success);
	}
	{
		T_SV2_MSG_SETUP_CONNECTION_ERROR c;
		Sv2SriSetupConnectionError s;
		c.flags = 6;
		c.error_code = sv2_str(SV2_ERROR_UNSUPPORTED_FEATURE_FLAGS);
		s.flags = c.flags;
		s.error_code = sb(c.error_code);
		same_frames("SetupConnection.Error", sv2_msg_setup_connection_error_encode(c_frame, BUF, &c),
		            sv2_sri_setup_connection_error_encode(&s, s_frame, BUF), rt_setup_connection_error);
	}
	{
		T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED c = {77};
		Sv2SriChannelEndpointChanged s = {77};
		same_frames("ChannelEndpointChanged", sv2_msg_channel_endpoint_changed_encode(c_frame, BUF, &c),
		            sv2_sri_channel_endpoint_changed_encode(&s, s_frame, BUF), rt_channel_endpoint_changed);
	}
	{
		T_SV2_MSG_RECONNECT c;
		Sv2SriReconnect s;
		c.new_host = sv2_str("10.0.0.2");
		c.new_port = 3337;
		s.new_host = sb(c.new_host);
		s.new_port = c.new_port;
		same_frames("Reconnect", sv2_msg_reconnect_encode(c_frame, BUF, &c),
		            sv2_sri_reconnect_encode(&s, s_frame, BUF), rt_reconnect);
	}
}

static void check_channel_messages(void) {
	unsigned char target[32], prefix[12], ids[12];
	fill(target, 32, 1);
	fill(prefix, sizeof(prefix), 2);
	sv2_put_u32(ids, 1);
	sv2_put_u32(ids + 4, 2);
	sv2_put_u32(ids + 8, 0xfffffffe);
	{
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL c;
		Sv2SriOpenStandardMiningChannel s;
		c.request_id = 9;
		c.user_identity = sv2_str("bc1qexampleworker.rig1");
		c.nominal_hash_rate = 1.2e12f;
		memcpy(c.max_target, target, 32);
		s.request_id = c.request_id;
		s.user_identity = sb(c.user_identity);
		s.nominal_hash_rate = c.nominal_hash_rate;
		memcpy(s.max_target, target, 32);
		same_frames("OpenStandardMiningChannel", sv2_msg_open_standard_mining_channel_encode(c_frame, BUF, &c),
		            sv2_sri_open_standard_mining_channel_encode(&s, s_frame, BUF), rt_open_standard_mining_channel);
	}
	{
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS c;
		Sv2SriOpenStandardMiningChannelSuccess s;
		c.request_id = 9;
		c.channel_id = 3;
		memcpy(c.target, target, 32);
		c.extranonce_prefix = sv2_bytes(prefix, 12);
		c.group_channel_id = 0;
		s.request_id = 9;
		s.channel_id = 3;
		memcpy(s.target, target, 32);
		s.extranonce_prefix = sb(c.extranonce_prefix);
		s.group_channel_id = 0;
		same_frames("OpenStandardMiningChannel.Success", sv2_msg_open_standard_mining_channel_success_encode(c_frame, BUF, &c),
		            sv2_sri_open_standard_mining_channel_success_encode(&s, s_frame, BUF), rt_open_standard_mining_channel_success);
	}
	{
		T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR c;
		Sv2SriOpenMiningChannelError s;
		c.request_id = 4;
		c.error_code = sv2_str(SV2_ERROR_MAX_TARGET_OUT_OF_RANGE);
		s.request_id = 4;
		s.error_code = sb(c.error_code);
		same_frames("OpenMiningChannel.Error", sv2_msg_open_mining_channel_error_encode(c_frame, BUF, &c),
		            sv2_sri_open_mining_channel_error_encode(&s, s_frame, BUF), rt_open_mining_channel_error);
	}
	{
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL c;
		Sv2SriOpenExtendedMiningChannel s;
		c.request_id = 10;
		c.user_identity = sv2_str("tb1qexample.bitaxe");
		c.nominal_hash_rate = 5.5e11f;
		memcpy(c.max_target, target, 32);
		c.min_extranonce_size = 8;
		s.request_id = 10;
		s.user_identity = sb(c.user_identity);
		s.nominal_hash_rate = c.nominal_hash_rate;
		memcpy(s.max_target, target, 32);
		s.min_extranonce_size = 8;
		same_frames("OpenExtendedMiningChannel", sv2_msg_open_extended_mining_channel_encode(c_frame, BUF, &c),
		            sv2_sri_open_extended_mining_channel_encode(&s, s_frame, BUF), rt_open_extended_mining_channel);
	}
	{
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS c;
		Sv2SriOpenExtendedMiningChannelSuccess s;
		c.request_id = 10;
		c.channel_id = 5;
		memcpy(c.target, target, 32);
		c.extranonce_size = 8;
		c.extranonce_prefix = sv2_bytes(prefix, 4);
		c.group_channel_id = 1;
		s.request_id = 10;
		s.channel_id = 5;
		memcpy(s.target, target, 32);
		s.extranonce_size = 8;
		s.extranonce_prefix = sb(c.extranonce_prefix);
		s.group_channel_id = 1;
		same_frames("OpenExtendedMiningChannel.Success", sv2_msg_open_extended_mining_channel_success_encode(c_frame, BUF, &c),
		            sv2_sri_open_extended_mining_channel_success_encode(&s, s_frame, BUF), rt_open_extended_mining_channel_success);
	}
	{
		T_SV2_MSG_UPDATE_CHANNEL c;
		Sv2SriUpdateChannel s;
		c.channel_id = 5;
		c.nominal_hash_rate = 1e12f;
		memcpy(c.maximum_target, target, 32);
		s.channel_id = 5;
		s.nominal_hash_rate = 1e12f;
		memcpy(s.max_target, target, 32);
		same_frames("UpdateChannel", sv2_msg_update_channel_encode(c_frame, BUF, &c),
		            sv2_sri_update_channel_encode(&s, s_frame, BUF), rt_update_channel);
	}
	{
		T_SV2_MSG_UPDATE_CHANNEL_ERROR c;
		Sv2SriUpdateChannelError s;
		c.channel_id = 5;
		c.error_code = sv2_str(SV2_ERROR_INVALID_CHANNEL_ID);
		s.channel_id = 5;
		s.error_code = sb(c.error_code);
		same_frames("UpdateChannel.Error", sv2_msg_update_channel_error_encode(c_frame, BUF, &c),
		            sv2_sri_update_channel_error_encode(&s, s_frame, BUF), rt_update_channel_error);
	}
	{
		T_SV2_MSG_CLOSE_CHANNEL c;
		Sv2SriCloseChannel s;
		c.channel_id = 5;
		c.reason_code = sv2_str("shutting-down");
		s.channel_id = 5;
		s.reason_code = sb(c.reason_code);
		same_frames("CloseChannel", sv2_msg_close_channel_encode(c_frame, BUF, &c),
		            sv2_sri_close_channel_encode(&s, s_frame, BUF), rt_close_channel);
	}
	{
		T_SV2_MSG_SET_EXTRANONCE_PREFIX c;
		Sv2SriSetExtranoncePrefix s;
		c.channel_id = 5;
		c.extranonce_prefix = sv2_bytes(prefix, 6);
		s.channel_id = 5;
		s.extranonce_prefix = sb(c.extranonce_prefix);
		same_frames("SetExtranoncePrefix", sv2_msg_set_extranonce_prefix_encode(c_frame, BUF, &c),
		            sv2_sri_set_extranonce_prefix_encode(&s, s_frame, BUF), rt_set_extranonce_prefix);
	}
	{
		T_SV2_MSG_SET_TARGET c;
		Sv2SriSetTarget s;
		c.channel_id = 5;
		memcpy(c.maximum_target, target, 32);
		s.channel_id = 5;
		memcpy(s.target, target, 32);
		same_frames("SetTarget", sv2_msg_set_target_encode(c_frame, BUF, &c),
		            sv2_sri_set_target_encode(&s, s_frame, BUF), rt_set_target);
	}
	{
		T_SV2_MSG_SET_GROUP_CHANNEL c;
		Sv2SriSetGroupChannel s;
		c.group_channel_id = 1;
		c.channel_ids_count = 3;
		c.channel_ids = sv2_bytes(ids, sizeof(ids));
		s.group_channel_id = 1;
		s.channel_ids_count = 3;
		s.channel_ids = sb(c.channel_ids);
		same_frames("SetGroupChannel", sv2_msg_set_group_channel_encode(c_frame, BUF, &c),
		            sv2_sri_set_group_channel_encode(&s, s_frame, BUF), rt_set_group_channel);
	}
}

static void check_job_and_share_messages(void) {
	static unsigned char prefix[65535], suffix[65535], path[255 * 32];
	unsigned char root[32], prev[32], extranonce[32];
	int i;
	fill(root, 32, 5);
	fill(prev, 32, 6);
	fill(extranonce, 32, 7);
	fill(prefix, sizeof(prefix), 8);
	fill(suffix, sizeof(suffix), 9);
	fill(path, sizeof(path), 10);
	for (i = 0; i < 2; i++) {
		T_SV2_MSG_NEW_MINING_JOB c;
		Sv2SriNewMiningJob s;
		c.channel_id = 5;
		c.job_id = 0x01020304;
		c.has_min_ntime = i;
		c.min_ntime = i ? 1760000000 : 0;
		c.version = 0x20000000;
		memcpy(c.merkle_root, root, 32);
		s.channel_id = c.channel_id;
		s.job_id = c.job_id;
		s.has_ntime_start = c.has_min_ntime;
		s.ntime_start = c.min_ntime;
		s.version = c.version;
		memcpy(s.merkle_root, root, 32);
		same_frames(i ? "NewMiningJob (active)" : "NewMiningJob (future)", sv2_msg_new_mining_job_encode(c_frame, BUF, &c),
		            sv2_sri_new_mining_job_encode(&s, s_frame, BUF), rt_new_mining_job);
	}
	{
		// small, realistic, and both coinbase parts at their 64 KB maximum
		// with a full merkle path (the payload spans three Noise chunks)
		static const uint32_t prefix_len[] = {0, 2048, 65535};
		static const uint32_t suffix_len[] = {0, 300, 65535};
		static const uint8_t branches[] = {0, 12, 255};
		for (i = 0; i < 3; i++) {
			T_SV2_MSG_NEW_EXTENDED_MINING_JOB c;
			Sv2SriNewExtendedMiningJob s;
			char what[64];
			c.channel_id = 5;
			c.job_id = 7 + (uint32_t)i;
			c.has_min_ntime = i != 1;
			c.min_ntime = 1760000000;
			c.version = 0x20000000;
			c.version_rolling_allowed = i != 0;
			c.merkle_path_count = branches[i];
			c.merkle_path = sv2_bytes(path, (uint32_t)branches[i] * 32);
			c.coinbase_tx_prefix = sv2_bytes(prefix, prefix_len[i]);
			c.coinbase_tx_suffix = sv2_bytes(suffix, suffix_len[i]);
			s.channel_id = c.channel_id;
			s.job_id = c.job_id;
			s.has_ntime_start = c.has_min_ntime;
			s.ntime_start = c.min_ntime;
			s.version = c.version;
			s.version_rolling_allowed = c.version_rolling_allowed;
			s.merkle_path_count = c.merkle_path_count;
			s.merkle_path = sb(c.merkle_path);
			s.coinbase_tx_prefix = sb(c.coinbase_tx_prefix);
			s.coinbase_tx_suffix = sb(c.coinbase_tx_suffix);
			snprintf(what, sizeof(what), "NewExtendedMiningJob (%u+%u bytes, %u branches)", prefix_len[i], suffix_len[i], branches[i]);
			same_frames(what, sv2_msg_new_extended_mining_job_encode(c_frame, BUF, &c),
			            sv2_sri_new_extended_mining_job_encode(&s, s_frame, BUF), rt_new_extended_mining_job);
		}
	}
	{
		T_SV2_MSG_SET_NEW_PREV_HASH c;
		Sv2SriSetNewPrevHash s;
		c.channel_id = 5;
		c.job_id = 8;
		memcpy(c.prev_hash, prev, 32);
		c.min_ntime = 1760000001;
		c.nbits = 0x1d00ffff;
		s.channel_id = 5;
		s.job_id = 8;
		memcpy(s.prev_hash, prev, 32);
		s.ntime_start = c.min_ntime;
		s.nbits = c.nbits;
		same_frames("SetNewPrevHash", sv2_msg_set_new_prev_hash_encode(c_frame, BUF, &c),
		            sv2_sri_set_new_prev_hash_encode(&s, s_frame, BUF), rt_set_new_prev_hash);
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_STANDARD c = {5, 1, 8, 0xdeadbeef, 1760000002, 0x20000000};
		Sv2SriSubmitSharesStandard s = {5, 1, 8, 0xdeadbeef, 1760000002, 0x20000000};
		same_frames("SubmitSharesStandard", sv2_msg_submit_shares_standard_encode(c_frame, BUF, &c),
		            sv2_sri_submit_shares_standard_encode(&s, s_frame, BUF), rt_submit_shares_standard);
	}
	for (i = 0; i < 2; i++) {
		T_SV2_MSG_SUBMIT_SHARES_EXTENDED c;
		Sv2SriSubmitSharesExtended s;
		c.channel_id = 5;
		c.sequence_number = 2;
		c.job_id = 8;
		c.nonce = 0x12345678;
		c.ntime = 1760000003;
		c.version = 0x20a00000;
		c.extranonce = sv2_bytes(extranonce, i ? 32 : 8);
		s.channel_id = c.channel_id;
		s.sequence_number = c.sequence_number;
		s.job_id = c.job_id;
		s.nonce = c.nonce;
		s.ntime = c.ntime;
		s.version = c.version;
		s.extranonce = sb(c.extranonce);
		same_frames("SubmitSharesExtended", sv2_msg_submit_shares_extended_encode(c_frame, BUF, &c),
		            sv2_sri_submit_shares_extended_encode(&s, s_frame, BUF), rt_submit_shares_extended);
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_SUCCESS c = {5, 2, 2, 0x0000000100000002ull};
		Sv2SriSubmitSharesSuccess s = {5, 2, 2, 0x0000000100000002ull};
		same_frames("SubmitShares.Success", sv2_msg_submit_shares_success_encode(c_frame, BUF, &c),
		            sv2_sri_submit_shares_success_encode(&s, s_frame, BUF), rt_submit_shares_success);
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_ERROR c;
		Sv2SriSubmitSharesError s;
		c.channel_id = 5;
		c.sequence_number = 3;
		c.error_code = sv2_str(SV2_ERROR_STALE_SHARE);
		s.channel_id = 5;
		s.sequence_number = 3;
		s.error_code = sb(c.error_code);
		same_frames("SubmitShares.Error", sv2_msg_submit_shares_error_encode(c_frame, BUF, &c),
		            sv2_sri_submit_shares_error_encode(&s, s_frame, BUF), rt_submit_shares_error);
	}
	for (i = 0; i < 256; i++) CHECK(sv2_msg_has_channel_bit((uint8_t)i) == sv2_sri_msg_has_channel_bit((uint8_t)i));
}

/////////////////////////////////
// Frame dispatch across implementations
/////////////////////////////////

static int sri_frame(unsigned char *frame, int len, Sv2SriMessage *s) {
	return sv2_sri_message_decode(sv2_get_u16(frame), frame[2], frame + SV2_FRAME_HEADER_SIZE, (uint32_t)len - SV2_FRAME_HEADER_SIZE, s);
}

// Both frame decoders find the same message, and agree on what is not
// one.  The one difference, TLV fields after a message, is what
// parsers_sv2 accepts (it ignores fields of extensions not negotiated) and
// sv2.cc's layer does not; doc/SRI_BACKEND.md lists it.
static void check_frame_decoders(void) {
	T_SV2_MSG_SETUP_CONNECTION c;
	T_SV2_MESSAGE m;
	Sv2SriMessage s;
	unsigned char frame[256];
	int len;

	memset(&c, 0, sizeof(c));
	c.protocol = SV2_PROTOCOL_MINING;
	c.min_version = 2;
	c.max_version = 2;
	c.endpoint_host = sv2_str("pool.example.org");
	c.endpoint_port = 3336;
	c.vendor = sv2_str("Bitaxe");
	c.hardware_version = sv2_str("");
	c.firmware = sv2_str("v2.9.0");
	c.device_id = sv2_str("");
	len = sv2_msg_setup_connection_encode(frame, sizeof(frame), &c);
	CHECK(len > 0);

	// the same message out of both
	CHECK(sv2_msg_decode_frame(frame, (uint32_t)len, &m) == SV2_OK && m.msg_type == SV2_MSG_SETUP_CONNECTION && m.u.setup_connection.endpoint_port == 3336);
	CHECK(sri_frame(frame, len, &s) == SV2_SRI_OK && s.msg_type == SV2_SRI_MSG_SETUP_CONNECTION && s.u.setup_connection.endpoint_port == 3336);

	// sv2.cc#13: a protocol byte neither knows still decodes, so the role
	// can answer SetupConnection.Error
	frame[SV2_FRAME_HEADER_SIZE] = 3;
	CHECK(sv2_msg_decode_frame(frame, (uint32_t)len, &m) == SV2_OK && m.u.setup_connection.protocol == 3 && m.u.setup_connection.min_version == 2);
	CHECK(sri_frame(frame, len, &s) == SV2_SRI_OK && s.u.setup_connection.protocol == 3 && s.u.setup_connection.min_version == 2);
	CHECK(frame[SV2_FRAME_HEADER_SIZE] == 3);
	frame[SV2_FRAME_HEADER_SIZE] = SV2_PROTOCOL_MINING;

	// an unknown message type, then a frame of an extension: well formed,
	// not ours, and the header fields are reported either way
	frame[2] = 0x7f;
	CHECK(sv2_msg_decode_frame(frame, (uint32_t)len, &m) == SV2_ERR_UNSUPPORTED && m.msg_type == 0x7f);
	CHECK(sri_frame(frame, len, &s) == SV2_SRI_ERR_UNSUPPORTED);
	frame[2] = SV2_MSG_SETUP_CONNECTION;
	frame[0] = 0x05;
	CHECK(sv2_msg_decode_frame(frame, (uint32_t)len, &m) == SV2_ERR_UNSUPPORTED && m.extension_type == 5);
	CHECK(sri_frame(frame, len, &s) == SV2_SRI_ERR_UNSUPPORTED);
	frame[0] = 0;

	// the channel_msg bit on a message that has none
	frame[1] = 0x80;
	CHECK(sv2_msg_decode_frame(frame, (uint32_t)len, &m) == SV2_ERR_INVALID);
	CHECK(sri_frame(frame, len, &s) == SV2_SRI_ERR_INVALID);
	frame[1] = 0;

	// bytes after the message
	{
		// worker identity, extension 0x0002 field 1, "rig1"
		static const unsigned char tlv[] = {0x02, 0x00, 0x01, 0x04, 0x00, 'r', 'i', 'g', '1'};
		int with = len + (int)sizeof(tlv);
		memcpy(frame + len, tlv, sizeof(tlv));
		sv2_put_u24(frame + 3, (uint32_t)(with - SV2_FRAME_HEADER_SIZE));
		CHECK(sv2_msg_decode_frame(frame, (uint32_t)with, &m) == SV2_ERR_TRAILING);
		CHECK(sri_frame(frame, with, &s) == SV2_SRI_OK && s.msg_type == SV2_SRI_MSG_SETUP_CONNECTION);
		// a field longer than the bytes left is garbage to both
		frame[len + 3] = 0x09;
		CHECK(sv2_msg_decode_frame(frame, (uint32_t)with, &m) == SV2_ERR_TRAILING);
		CHECK(sri_frame(frame, with, &s) == SV2_SRI_ERR_TRAILING);
	}
}

/////////////////////////////////
// Keys, handshake and transport across implementations
/////////////////////////////////

static void check_keys(secp256k1_context *secp, T_SV2_NOISE_RESPONDER_KEYS *keys) {
	char c_text[64], s_text[SV2_SRI_AUTHORITY_BASE58_MAX];
	unsigned char pk[32];
	CHECK(sv2_noise_authority_pk_to_base58(keys->authority_pk, c_text, sizeof(c_text)) > 0);
	CHECK(sv2_sri_authority_pubkey_to_base58(keys->authority_pk, s_text, sizeof(s_text)) > 0);
	CHECK(strcmp(c_text, s_text) == 0);
	CHECK(sv2_sri_authority_pubkey_from_base58(c_text, pk) == SV2_SRI_OK && memcmp(pk, keys->authority_pk, 32) == 0);
	CHECK(sv2_sri_authority_pubkey(authority_sk, pk) == SV2_SRI_OK && memcmp(pk, keys->authority_pk, 32) == 0);
	s_text[3] ^= 1;
	CHECK(sv2_sri_authority_pubkey_from_base58(s_text, pk) != SV2_SRI_OK);
	(void)secp;
}

// Send a frame of `payload_len` bytes from one side to the other.  The
// receiver gets the wire bytes one at a time when `trickle` is set.
static void transfer(T_SV2_NOISE *c_side, Sv2SriNoise *s_side, bool c_sends, uint32_t payload_len, bool trickle) {
	static unsigned char frame[BUF], wire[BUF], out[BUF];
	T_SV2_FRAME_HEADER h;
	uint32_t frame_len = SV2_FRAME_HEADER_SIZE + payload_len, pos = 0, out_len = 0, used = 0;
	int wire_len, r = SV2_NEED_MORE;

	h.extension_type = 0;
	h.msg_type = SV2_MSG_NEW_EXTENDED_MINING_JOB;
	h.msg_length = payload_len;
	CHECK(sv2_frame_header_write(frame, sizeof(frame), &h) == SV2_OK);
	fill(frame + SV2_FRAME_HEADER_SIZE, payload_len, payload_len);

	wire_len = c_sends ? sv2_noise_encrypt_frame(c_side, frame, frame_len, wire, sizeof(wire))
	                   : sv2_sri_noise_encrypt_frame(s_side, frame, frame_len, wire, sizeof(wire));
	CHECK(wire_len == (int)sv2_noise_encrypted_frame_size(frame_len));
	CHECK(wire_len == (int)sv2_sri_noise_encrypted_frame_size(frame_len));
	if (wire_len <= 0) return;

	// out is exactly as large as the frame, so the last chunk has no room
	// for its tag in place
	while (pos < (uint32_t)wire_len) {
		uint32_t avail = trickle ? 1 : (uint32_t)wire_len - pos;
		static unsigned char pending[BUF];
		static uint32_t pending_len;
		if (pos == 0) pending_len = 0;
		memcpy(pending + pending_len, wire + pos, avail);
		pending_len += avail;
		pos += avail;
		r = c_sends ? sv2_sri_noise_read_frame(s_side, pending, pending_len, out, frame_len, &out_len, &used)
		            : sv2_noise_read_frame(c_side, pending, pending_len, out, frame_len, &out_len, &used);
		if (r < 0) break;
		memmove(pending, pending + used, pending_len - used);
		pending_len -= used;
		if (r == SV2_OK) break;
	}
	CHECK(r == SV2_OK);
	CHECK(pos == (uint32_t)wire_len);
	CHECK(out_len == frame_len && memcmp(out, frame, frame_len) == 0);
}

// One handshake.  The responder holds a static key and a certificate:
// sv2.cc's takes them from `keys`, libsv2_sri's is made from the same two
// values.  The initiator pins `pinned` and reads `now` on its clock.
// Returns what the initiator made of act 2, in the codes both share.
static int cross_handshake(secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys, bool c_responds, bool c_initiates, const unsigned char *pinned, uint32_t now) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
	T_SV2_NOISE c_ini, c_res;
	Sv2SriNoise *s_ini = NULL, *s_res = NULL;
	int r;

	memset(&c_ini, 0, sizeof(c_ini));
	memset(&c_res, 0, sizeof(c_res));
	if (c_initiates) {
		CHECK(sv2_noise_init_initiator(&c_ini, secp, pinned) == SV2_OK);
		CHECK(sv2_noise_initiator_act1(&c_ini, act1) == SV2_OK);
	} else {
		s_ini = sv2_sri_noise_initiator_new(pinned);
		CHECK(s_ini != NULL);
		CHECK(sv2_sri_noise_initiator_step0(s_ini, act1) == SV2_SRI_OK);
	}
	if (c_responds) {
		// sv2.cc's responder refuses to present a certificate past its
		// end, so its own clock stays where the certificate is valid
		CHECK(sv2_noise_init_responder(&c_res, secp, keys) == SV2_OK);
		CHECK(sv2_noise_responder_act2(&c_res, act1, act2, keys->cert_valid_from) == SV2_OK);
	} else {
		s_res = sv2_sri_noise_responder_new(keys->static_sk, keys->cert);
		CHECK(s_res != NULL);
		CHECK(sv2_sri_noise_responder_step1(s_res, act1, act2) == SV2_SRI_OK);
	}
	if (c_initiates) {
		r = sv2_noise_initiator_act2(&c_ini, act2, now);
		CHECK(c_ini.cert.authenticated == (r == SV2_OK));
		if (r == SV2_OK) {
			CHECK(c_ini.cert.valid_from == keys->cert_valid_from && c_ini.cert.not_valid_after == keys->cert_not_valid_after);
			CHECK(memcmp(c_ini.cert.responder_static_xonly, keys->static_xonly, 32) == 0);
		}
	} else {
		r = sv2_sri_noise_initiator_step2(s_ini, act2, now);
		CHECK(sv2_sri_noise_is_authenticated(s_ini) == (r == SV2_SRI_OK));
	}
	sv2_noise_clear(&c_ini);
	sv2_noise_clear(&c_res);
	sv2_sri_noise_free(s_ini);
	sv2_sri_noise_free(s_res);
	return r;
}

// The certificate in `keys`, for the static key in `keys`, through every
// pairing of the two implementations and at the edges of its validity.
static void check_certificate(secp256k1_context *secp, const char *what, const T_SV2_NOISE_RESPONDER_KEYS *keys, const unsigned char *wrong_pk) {
	uint32_t from = keys->cert_valid_from, until = keys->cert_not_valid_after;
	int before = failures, pairing;

	// what libsv2_sri says of it on its own, as a server would ask at startup
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, keys->authority_pk, from) == SV2_SRI_OK);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, keys->authority_pk, from - SV2_NOISE_CERT_TIME_LEEWAY) == SV2_SRI_OK);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, keys->authority_pk, from - SV2_NOISE_CERT_TIME_LEEWAY - 1) == SV2_SRI_ERR_CERT);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, keys->authority_pk, until + SV2_NOISE_CERT_TIME_LEEWAY) == SV2_SRI_OK);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, keys->authority_pk, until + SV2_NOISE_CERT_TIME_LEEWAY + 1) == SV2_SRI_ERR_CERT);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->static_xonly, wrong_pk, from) == SV2_SRI_ERR_CERT);
	CHECK(sv2_sri_certificate_verify(keys->cert, keys->authority_pk, keys->authority_pk, from) == SV2_SRI_ERR_CERT);

	for (pairing = 0; pairing < 4; pairing++) {
		bool c_responds = pairing & 1, c_initiates = pairing & 2;
		// inside the period, and the ten seconds either side of it
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, from) == SV2_OK);
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, until) == SV2_OK);
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, from - SV2_NOISE_CERT_TIME_LEEWAY) == SV2_OK);
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, until + SV2_NOISE_CERT_TIME_LEEWAY) == SV2_OK);
		// not valid yet, and expired
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, from - SV2_NOISE_CERT_TIME_LEEWAY - 1) == SV2_ERR_CERT);
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, keys->authority_pk, until + SV2_NOISE_CERT_TIME_LEEWAY + 1) == SV2_ERR_CERT);
		// a miner that pins another authority
		CHECK(cross_handshake(secp, keys, c_responds, c_initiates, wrong_pk, from) == SV2_ERR_CERT);
	}
	if (failures != before) fprintf(stderr, "certificate %s: %d failure(s)\n", what, failures - before);
}

// Certificates are issued in one place and presented in another, so the
// two implementations have to agree on every byte of one: what sv2.cc signs
// libsv2_sri must take, what libsv2_sri signs sv2.cc must take, and a
// server on either must be able to present both.
static void check_certificates(secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys, const unsigned char *wrong_pk) {
	T_SV2_NOISE_RESPONDER_KEYS issued = *keys, other;
	uint32_t now = (uint32_t)time(NULL);
	int pairing;

	// sv2.cc's own: the static key and certificate of keys_init()
	check_certificate(secp, "signed by sv2.cc", keys, wrong_pk);

	// libsv2_sri's, for the same static key and with a period that began
	// five minutes ago, as an issuer on another machine would sign it
	issued.cert_valid_from = now - 300;
	issued.cert_not_valid_after = now + 1800;
	memset(issued.cert, 0, sizeof(issued.cert));
	CHECK(sv2_sri_certificate_sign(authority_sk, keys->static_xonly, issued.cert_valid_from, issued.cert_not_valid_after, issued.cert) == SV2_SRI_OK);
	// the ten bytes ahead of the signature are the ones sv2.cc writes
	CHECK(sv2_get_u16(issued.cert) == SV2_NOISE_CERTIFICATE_VERSION);
	CHECK(sv2_get_u32(issued.cert + 2) == issued.cert_valid_from && sv2_get_u32(issued.cert + 6) == issued.cert_not_valid_after);
	check_certificate(secp, "signed by libsv2_sri", &issued, wrong_pk);

	// a certificate issued for another server's static key is of no use
	// to this one, whoever signed it and whoever looks at it
	CHECK(sv2_noise_responder_keys_init(&other, secp, authority_sk, 3600, now) == SV2_OK);
	CHECK(memcmp(other.authority_pk, keys->authority_pk, 32) == 0 && memcmp(other.static_xonly, keys->static_xonly, 32) != 0);
	issued = *keys;
	memcpy(issued.cert, other.cert, sizeof(issued.cert));
	for (pairing = 0; pairing < 4; pairing++) CHECK(cross_handshake(secp, &issued, pairing & 1, pairing & 2, keys->authority_pk, now) == SV2_ERR_CERT);
	CHECK(sv2_sri_certificate_sign(authority_sk, other.static_xonly, now - 300, now + 1800, issued.cert) == SV2_SRI_OK);
	for (pairing = 0; pairing < 4; pairing++) CHECK(cross_handshake(secp, &issued, pairing & 1, pairing & 2, keys->authority_pk, now) == SV2_ERR_CERT);
	CHECK(sv2_sri_certificate_verify(issued.cert, keys->static_xonly, keys->authority_pk, now) == SV2_SRI_ERR_CERT);
	CHECK(sv2_sri_certificate_verify(issued.cert, other.static_xonly, keys->authority_pk, now) == SV2_SRI_OK);

	// neither library signs without the authority's secret key
	CHECK(sv2_sri_certificate_sign(NULL, keys->static_xonly, now, now + 60, issued.cert) == SV2_SRI_ERR_INVALID);
}

static void check_noise(secp256k1_context *secp, T_SV2_NOISE_RESPONDER_KEYS *keys) {
	static const uint32_t sizes[] = {0, 40, 65519 - 6, 65519, 65520, 131038, 131039, 140000 - 200};
	unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE], wrong_pk[32];
	unsigned char static_sk[32], static_pk[32], cert[SV2_SRI_CERTIFICATE_SIZE];
	uint32_t now = (uint32_t)time(NULL);
	T_SV2_NOISE c;
	Sv2SriNoise *s;
	size_t i;

	// a valid x-only key that is not the authority's
	{
		T_SV2_NOISE_RESPONDER_KEYS other;
		CHECK(sv2_noise_responder_keys_init(&other, secp, NULL, 3600, now) == SV2_OK);
		memcpy(wrong_pk, other.authority_pk, 32);
	}

	check_certificates(secp, keys, wrong_pk);

	// sv2.cc initiator, SRI responder on a static key and a certificate
	// libsv2_sri made on its own, as an SRI-backed server is given them
	CHECK(sv2_sri_authority_keypair_generate(static_sk, static_pk) == SV2_SRI_OK);
	CHECK(sv2_sri_certificate_sign(authority_sk, static_pk, now - 60, now + 3600, cert) == SV2_SRI_OK);
	memset(&c, 0, sizeof(c));
	CHECK(sv2_noise_init_initiator(&c, secp, keys->authority_pk) == SV2_OK);
	s = sv2_sri_noise_responder_new(static_sk, cert);
	CHECK(s != NULL);
	CHECK(sv2_noise_initiator_act1(&c, act1) == SV2_OK);
	CHECK(sv2_sri_noise_responder_step1(s, act1, act2) == SV2_SRI_OK);
	CHECK(sv2_noise_initiator_act2(&c, act2, now) == SV2_OK);
	CHECK(c.cert.authenticated);
	CHECK(c.cert.valid_from == now - 60 && c.cert.not_valid_after == now + 3600);
	CHECK(memcmp(c.cert.responder_static_xonly, static_pk, 32) == 0);
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		transfer(&c, s, true, sizes[i], false);
		transfer(&c, s, false, sizes[i], false);
	}
	transfer(&c, s, true, 70000, true);
	transfer(&c, s, false, 70000, true);
	sv2_noise_clear(&c);
	sv2_sri_noise_free(s);

	// SRI initiator, sv2.cc responder
	memset(&c, 0, sizeof(c));
	CHECK(sv2_noise_init_responder(&c, secp, keys) == SV2_OK);
	s = sv2_sri_noise_initiator_new(keys->authority_pk);
	CHECK(s != NULL);
	CHECK(sv2_sri_noise_initiator_step0(s, act1) == SV2_SRI_OK);
	CHECK(sv2_noise_responder_act2(&c, act1, act2, now) == SV2_OK);
	CHECK(sv2_sri_noise_initiator_step2(s, act2, now) == SV2_SRI_OK);
	CHECK(sv2_sri_noise_is_authenticated(s));
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		transfer(&c, s, true, sizes[i], false);
		transfer(&c, s, false, sizes[i], false);
	}
	sv2_noise_clear(&c);
	sv2_sri_noise_free(s);

	// the wrong authority key is refused both ways
	memset(&c, 0, sizeof(c));
	CHECK(sv2_noise_init_initiator(&c, secp, wrong_pk) == SV2_OK);
	s = sv2_sri_noise_responder_new(static_sk, cert);
	CHECK(sv2_noise_initiator_act1(&c, act1) == SV2_OK);
	CHECK(sv2_sri_noise_responder_step1(s, act1, act2) == SV2_SRI_OK);
	CHECK(sv2_noise_initiator_act2(&c, act2, now) == SV2_ERR_CERT);
	sv2_noise_clear(&c);
	sv2_sri_noise_free(s);

	memset(&c, 0, sizeof(c));
	CHECK(sv2_noise_init_responder(&c, secp, keys) == SV2_OK);
	s = sv2_sri_noise_initiator_new(wrong_pk);
	CHECK(sv2_sri_noise_initiator_step0(s, act1) == SV2_SRI_OK);
	CHECK(sv2_noise_responder_act2(&c, act1, act2, now) == SV2_OK);
	CHECK(sv2_sri_noise_initiator_step2(s, act2, now) == SV2_SRI_ERR_CERT);
	CHECK(!sv2_sri_noise_is_transport(s));
	sv2_noise_clear(&c);
	sv2_sri_noise_free(s);

	// an expired certificate is refused by SRI's initiator too
	memset(&c, 0, sizeof(c));
	CHECK(sv2_noise_init_responder(&c, secp, keys) == SV2_OK);
	s = sv2_sri_noise_initiator_new(keys->authority_pk);
	CHECK(sv2_sri_noise_initiator_step0(s, act1) == SV2_SRI_OK);
	CHECK(sv2_noise_responder_act2(&c, act1, act2, now) == SV2_OK);
	CHECK(sv2_sri_noise_initiator_step2(s, act2, now + 7200) == SV2_SRI_ERR_CERT);
	sv2_noise_clear(&c);
	sv2_sri_noise_free(s);

	// libsv2_sri has no initiator without an authority key to pin, and no
	// responder without both a secret key and a certificate
	CHECK(sv2_sri_noise_initiator_new(NULL) == NULL);
	CHECK(sv2_sri_noise_responder_new(NULL, cert) == NULL);
	CHECK(sv2_sri_noise_responder_new(static_sk, NULL) == NULL);
}

int main(void) {
	secp256k1_context *secp;
	T_SV2_NOISE_RESPONDER_KEYS keys;
	unsigned char authority_pk[32];

	if (sv2_crypto_init() != SV2_OK) return 1;
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	if (sv2_noise_keygen(secp, authority_sk, authority_pk) != SV2_OK) return 1;
	if (sv2_noise_responder_keys_init(&keys, secp, authority_sk, 3600, (uint32_t)time(NULL)) != SV2_OK) return 1;

	check_common_messages();
	check_channel_messages();
	check_job_and_share_messages();
	check_frame_decoders();
	check_keys(secp, &keys);
	check_noise(secp, &keys);

	secp256k1_context_destroy(secp);
	if (failures) {
		fprintf(stderr, "sri_backend_check: %d failure(s)\n", failures);
		return 1;
	}
	printf("sri_backend_check: sv2.cc and SRI agree\n");
	return 0;
}
