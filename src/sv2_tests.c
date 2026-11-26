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

// Unit tests, run by `sv2_tests` (ctest target "unit").  Same shape as DATUM
// Gateway's `--test`: a global failure flag, one function per area, plain
// stdout so the output reads well in CI logs.

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "sv2_base58.h"
#include "sv2_keyfile.h"
#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_noise.h"

static int sv2_test_failed = 0;
static int sv2_test_count = 0;

#define CHECK(cond) do { \
	sv2_test_count++; \
	if (!(cond)) { \
		sv2_test_failed++; \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
	} \
} while (0)

#define CHECK_EQ_INT(a, b) do { \
	long long _a = (long long)(a), _b = (long long)(b); \
	sv2_test_count++; \
	if (_a != _b) { \
		sv2_test_failed++; \
		printf("FAIL %s:%d: %s == %s (%lld != %lld)\n", __FILE__, __LINE__, #a, #b, _a, _b); \
	} \
} while (0)

static bool bytes_eq(T_SV2_BYTES b, const void *data, uint32_t len) {
	return b.len == len && (len == 0 || memcmp(b.data, data, len) == 0);
}

/////////////////////////////////
// Codec primitives
/////////////////////////////////

static void test_codec_primitives(void) {
	unsigned char buf[300];
	T_SV2_WRITER w;
	T_SV2_READER r;
	uint8_t u8; uint16_t u16; uint32_t u24, u32; uint64_t u64; float f; bool b;
	T_SV2_BYTES v;
	bool present;
	
	sv2_writer_init(&w, buf, sizeof(buf));
	CHECK(sv2_write_u8(&w, 0xAB));
	CHECK(sv2_write_u16(&w, 0x1234));
	CHECK(sv2_write_u24(&w, 0x123456));
	CHECK(sv2_write_u32(&w, 0x89ABCDEF));
	CHECK(sv2_write_u64(&w, 0x0102030405060708ULL));
	CHECK(sv2_write_f32(&w, 1234.5f));
	CHECK(sv2_write_bool(&w, true));
	CHECK(sv2_write_str0_255(&w, sv2_str("hello")));
	CHECK(sv2_write_option_u32(&w, false, 0));
	CHECK(sv2_write_option_u32(&w, true, 77));
	CHECK(!w.fail);
	
	// wire layout is little endian
	CHECK_EQ_INT(buf[0], 0xAB);
	CHECK_EQ_INT(buf[1], 0x34); CHECK_EQ_INT(buf[2], 0x12);
	CHECK_EQ_INT(buf[3], 0x56); CHECK_EQ_INT(buf[4], 0x34); CHECK_EQ_INT(buf[5], 0x12);
	CHECK_EQ_INT(buf[6], 0xEF); CHECK_EQ_INT(buf[9], 0x89);
	CHECK_EQ_INT(buf[10], 0x08); CHECK_EQ_INT(buf[17], 0x01);
	CHECK_EQ_INT(buf[23], 5); // STR0_255 length prefix after f32(4) + bool(1)
	
	sv2_reader_init(&r, buf, w.pos);
	CHECK(sv2_read_u8(&r, &u8)); CHECK_EQ_INT(u8, 0xAB);
	CHECK(sv2_read_u16(&r, &u16)); CHECK_EQ_INT(u16, 0x1234);
	CHECK(sv2_read_u24(&r, &u24)); CHECK_EQ_INT(u24, 0x123456);
	CHECK(sv2_read_u32(&r, &u32)); CHECK_EQ_INT(u32, 0x89ABCDEF);
	CHECK(sv2_read_u64(&r, &u64)); CHECK(u64 == 0x0102030405060708ULL);
	CHECK(sv2_read_f32(&r, &f)); CHECK(f == 1234.5f);
	CHECK(sv2_read_bool(&r, &b)); CHECK(b);
	CHECK(sv2_read_str0_255(&r, &v)); CHECK(bytes_eq(v, "hello", 5));
	CHECK(sv2_read_option_u32(&r, &present, &u32)); CHECK(!present);
	CHECK(sv2_read_option_u32(&r, &present, &u32)); CHECK(present); CHECK_EQ_INT(u32, 77);
	CHECK_EQ_INT(sv2_reader_finish(&r), SV2_OK);
	
	// truncation poisons the reader
	sv2_reader_init(&r, buf, 3);
	CHECK(sv2_read_u16(&r, &u16));
	CHECK(!sv2_read_u16(&r, &u16));
	CHECK(!sv2_read_u8(&r, &u8)); // even a read that would fit is refused now
	CHECK_EQ_INT(sv2_reader_finish(&r), SV2_ERR_TRUNCATED);
	
	// trailing bytes are an error
	sv2_reader_init(&r, buf, 3);
	CHECK(sv2_read_u16(&r, &u16));
	CHECK_EQ_INT(sv2_reader_finish(&r), SV2_ERR_TRAILING);
	
	// BOOL is bit 0 of the byte; the 7 high bits are padding the recipient
	// must ignore (spec §3.1), so no byte is malformed
	{
		static const unsigned char bool_bytes[] = { 0x00, 0x01, 0x02, 0x03, 0x80, 0x81, 0xfe, 0xff };
		for (size_t i = 0; i < sizeof(bool_bytes); i++) {
			buf[0] = bool_bytes[i];
			b = !(bool_bytes[i] & 1);
			sv2_reader_init(&r, buf, 1);
			CHECK(sv2_read_bool(&r, &b));
			CHECK_EQ_INT(b, bool_bytes[i] & 1);
			CHECK_EQ_INT(sv2_reader_finish(&r), SV2_OK);
		}
	}

	// OPTION count above 1 is malformed
	buf[0] = 2;
	sv2_reader_init(&r, buf, 5);
	CHECK(!sv2_read_option_u32(&r, &present, &u32));
	
	// length prefix larger than the remaining payload
	buf[0] = 10; buf[1] = 'a';
	sv2_reader_init(&r, buf, 2);
	CHECK(!sv2_read_str0_255(&r, &v));
	
	// B0_32 caps at 32 even when the bytes are there
	memset(buf, 0, sizeof(buf));
	buf[0] = 33;
	sv2_reader_init(&r, buf, 40);
	CHECK(!sv2_read_b0_32(&r, &v));
	buf[0] = 32;
	sv2_reader_init(&r, buf, 33);
	CHECK(sv2_read_b0_32(&r, &v)); CHECK_EQ_INT(v.len, 32);
	
	// writer overflow
	sv2_writer_init(&w, buf, 3);
	CHECK(sv2_write_u16(&w, 1));
	CHECK(!sv2_write_u16(&w, 2));
	CHECK(w.fail);
	CHECK(!sv2_write_u8(&w, 3));
	
	// oversize variable fields are refused by the writer, not truncated
	sv2_writer_init(&w, buf, sizeof(buf));
	{
		unsigned char big[33];
		memset(big, 0x11, sizeof(big));
		CHECK(!sv2_write_b0_32(&w, sv2_bytes(big, 33)));
	}
	sv2_writer_init(&w, buf, sizeof(buf));
	CHECK(!sv2_write_u24(&w, 0x1000000));
	
	// u24 boundary
	sv2_writer_init(&w, buf, sizeof(buf));
	CHECK(sv2_write_u24(&w, 0xFFFFFF));
	sv2_reader_init(&r, buf, 3);
	CHECK(sv2_read_u24(&r, &u24)); CHECK_EQ_INT(u24, 0xFFFFFF);
	
	// NUL inside a string is refused when copying to a C string
	{
		char s[16];
		unsigned char raw[3] = { 'a', 0, 'b' };
		CHECK(!sv2_str_copy(s, sizeof(s), sv2_bytes(raw, 3)));
		CHECK(sv2_str_copy(s, sizeof(s), sv2_str("ok")));
		CHECK(strcmp(s, "ok") == 0);
		CHECK(!sv2_str_copy(s, 3, sv2_str("abc")));
	}
}

static void test_frame_header(void) {
	unsigned char buf[16];
	T_SV2_FRAME_HEADER h, back;
	
	h.extension_type = 0x8000 | 0x0ABC;
	h.msg_type = 0x1f;
	h.msg_length = 0x123456;
	CHECK_EQ_INT(sv2_frame_header_write(buf, sizeof(buf), &h), SV2_OK);
	CHECK_EQ_INT(buf[0], 0xBC); CHECK_EQ_INT(buf[1], 0x8A);
	CHECK_EQ_INT(buf[2], 0x1f);
	CHECK_EQ_INT(buf[3], 0x56); CHECK_EQ_INT(buf[4], 0x34); CHECK_EQ_INT(buf[5], 0x12);
	CHECK_EQ_INT(sv2_frame_header_parse(buf, 6, &back), SV2_OK);
	CHECK(sv2_frame_is_channel_msg(&back));
	CHECK_EQ_INT(sv2_frame_extension(&back), 0x0ABC);
	CHECK_EQ_INT(back.msg_type, 0x1f);
	CHECK_EQ_INT(back.msg_length, 0x123456);
	CHECK_EQ_INT(sv2_frame_header_parse(buf, 5, &back), SV2_ERR_TRUNCATED);
	h.msg_length = 0x1000000;
	CHECK_EQ_INT(sv2_frame_header_write(buf, sizeof(buf), &h), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_frame_header_write(buf, 5, &h), SV2_ERR_OVERFLOW);
}

/////////////////////////////////
// Messages
/////////////////////////////////

// Every encoder must produce a frame whose header parses back to the
// expected type, channel bit and length, and whose payload decodes to the
// same fields.  Returns the payload pointer for field checks.
static const unsigned char *check_frame(const unsigned char *buf, int len, uint8_t msg_type, uint32_t *payload_len) {
	T_SV2_FRAME_HEADER h;
	CHECK(len > 0);
	if (len <= 0) return NULL;
	CHECK_EQ_INT(sv2_frame_header_parse(buf, (uint32_t)len, &h), SV2_OK);
	CHECK_EQ_INT(h.msg_type, msg_type);
	CHECK_EQ_INT(sv2_frame_extension(&h), 0);
	CHECK_EQ_INT(sv2_frame_is_channel_msg(&h), sv2_msg_has_channel_bit(msg_type));
	CHECK_EQ_INT(h.msg_length, (uint32_t)len - SV2_FRAME_HEADER_SIZE);
	*payload_len = h.msg_length;
	return buf + SV2_FRAME_HEADER_SIZE;
}

static void test_messages_common(void) {
	unsigned char buf[1024];
	uint32_t plen;
	const unsigned char *p;
	int len;
	
	{
		T_SV2_MSG_SETUP_CONNECTION m, d;
		memset(&m, 0, sizeof(m));
		m.protocol = SV2_PROTOCOL_MINING;
		m.min_version = 2; m.max_version = 2;
		m.flags = SV2_SETUP_FLAG_REQUIRES_VERSION_ROLLING;
		m.endpoint_host = sv2_str("pool.example");
		m.endpoint_port = 3333;
		m.vendor = sv2_str("Bitaxe");
		m.hardware_version = sv2_str("Gamma 601");
		m.firmware = sv2_str("esp-miner v2.9");
		m.device_id = sv2_str("bitaxe-1");
		len = sv2_msg_setup_connection_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SETUP_CONNECTION, &plen);
		CHECK_EQ_INT(sv2_msg_setup_connection_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.protocol, 0);
		CHECK_EQ_INT(d.min_version, 2);
		CHECK_EQ_INT(d.flags, 4);
		CHECK(bytes_eq(d.endpoint_host, "pool.example", 12));
		CHECK_EQ_INT(d.endpoint_port, 3333);
		CHECK(bytes_eq(d.device_id, "bitaxe-1", 8));
		// one byte short must fail, one byte long must fail
		CHECK_EQ_INT(sv2_msg_setup_connection_decode(p, plen - 1, &d), SV2_ERR_TRUNCATED);
		CHECK_EQ_INT(sv2_msg_setup_connection_decode(p, plen + 1, &d), SV2_ERR_TRAILING);
		// too small a buffer is an error, not a truncated frame
		CHECK(sv2_msg_setup_connection_encode(buf, 20, &m) < 0);
	}
	{
		T_SV2_MSG_SETUP_CONNECTION_SUCCESS m = { 2, SV2_SETUP_SUCCESS_FLAG_REQUIRES_EXTENDED_CHANNELS }, d;
		len = sv2_msg_setup_connection_success_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SETUP_CONNECTION_SUCCESS, &plen);
		CHECK_EQ_INT(plen, 6);
		CHECK_EQ_INT(sv2_msg_setup_connection_success_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.used_version, 2);
		CHECK_EQ_INT(d.flags, 2);
	}
	{
		T_SV2_MSG_SETUP_CONNECTION_ERROR m, d;
		m.flags = 0;
		m.error_code = sv2_str(SV2_ERROR_UNSUPPORTED_PROTOCOL);
		len = sv2_msg_setup_connection_error_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SETUP_CONNECTION_ERROR, &plen);
		CHECK_EQ_INT(sv2_msg_setup_connection_error_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.error_code, SV2_ERROR_UNSUPPORTED_PROTOCOL, (uint32_t)strlen(SV2_ERROR_UNSUPPORTED_PROTOCOL)));
	}
	{
		T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED m = { 42 }, d;
		len = sv2_msg_channel_endpoint_changed_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_CHANNEL_ENDPOINT_CHANGED, &plen);
		CHECK_EQ_INT(sv2_msg_channel_endpoint_changed_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.channel_id, 42);
	}
	{
		T_SV2_MSG_RECONNECT m, d;
		m.new_host = sv2_str("other.example");
		m.new_port = 4444;
		len = sv2_msg_reconnect_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_RECONNECT, &plen);
		CHECK_EQ_INT(sv2_msg_reconnect_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.new_host, "other.example", 13));
		CHECK_EQ_INT(d.new_port, 4444);
	}
}

static void test_messages_mining(void) {
	static unsigned char buf[70000];
	uint32_t plen;
	const unsigned char *p;
	int len;
	unsigned char target[32], prefix[4] = { 1, 2, 3, 4 };
	
	memset(target, 0xFF, sizeof(target));
	
	{
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL m, d;
		m.request_id = 7;
		m.user_identity = sv2_str("bc1qexample.worker");
		m.nominal_hash_rate = 1.2e12f;
		memcpy(m.max_target, target, 32);
		len = sv2_msg_open_standard_mining_channel_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, &plen);
		CHECK_EQ_INT(sv2_msg_open_standard_mining_channel_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.request_id, 7);
		CHECK(d.nominal_hash_rate == 1.2e12f);
		CHECK(memcmp(d.max_target, target, 32) == 0);
	}
	{
		T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS m, d;
		m.request_id = 7; m.channel_id = 1;
		memcpy(m.target, target, 32);
		m.extranonce_prefix = sv2_bytes(prefix, 4);
		m.group_channel_id = 0;
		len = sv2_msg_open_standard_mining_channel_success_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 32 + 1 + 4 + 4);
		CHECK_EQ_INT(sv2_msg_open_standard_mining_channel_success_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.extranonce_prefix, prefix, 4));
	}
	{
		T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR m, d;
		m.request_id = 7;
		m.error_code = sv2_str(SV2_ERROR_UNKNOWN_USER);
		len = sv2_msg_open_mining_channel_error_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_OPEN_MINING_CHANNEL_ERROR, &plen);
		CHECK_EQ_INT(sv2_msg_open_mining_channel_error_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.error_code, "unknown-user", 12));
	}
	{
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL m, d;
		m.request_id = 9;
		m.user_identity = sv2_str("user");
		m.nominal_hash_rate = 500e9f;
		memcpy(m.max_target, target, 32);
		m.min_extranonce_size = 8;
		len = sv2_msg_open_extended_mining_channel_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, &plen);
		CHECK_EQ_INT(sv2_msg_open_extended_mining_channel_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.min_extranonce_size, 8);
		CHECK(bytes_eq(d.user_identity, "user", 4));
	}
	{
		T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS m, d;
		m.request_id = 9; m.channel_id = 3;
		memcpy(m.target, target, 32);
		m.extranonce_size = 8;
		m.extranonce_prefix = sv2_bytes(prefix, 4);
		m.group_channel_id = 0;
		len = sv2_msg_open_extended_mining_channel_success_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, &plen);
		// this exact layout is what ESP-Miner's parser requires
		CHECK_EQ_INT(plen, 4 + 4 + 32 + 2 + 1 + 4 + 4);
		CHECK_EQ_INT(sv2_msg_open_extended_mining_channel_success_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.channel_id, 3);
		CHECK_EQ_INT(d.extranonce_size, 8);
		CHECK(bytes_eq(d.extranonce_prefix, prefix, 4));
	}
	{
		T_SV2_MSG_NEW_MINING_JOB m, d;
		m.channel_id = 3; m.job_id = 10;
		m.has_min_ntime = false; m.min_ntime = 0;
		m.version = 0x20000000;
		memset(m.merkle_root, 0xAA, 32);
		len = sv2_msg_new_mining_job_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_NEW_MINING_JOB, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 1 + 4 + 32);
		CHECK_EQ_INT(sv2_msg_new_mining_job_decode(p, plen, &d), SV2_OK);
		CHECK(!d.has_min_ntime);
		m.has_min_ntime = true; m.min_ntime = 1700000000;
		len = sv2_msg_new_mining_job_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_NEW_MINING_JOB, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 5 + 4 + 32);
		CHECK_EQ_INT(sv2_msg_new_mining_job_decode(p, plen, &d), SV2_OK);
		CHECK(d.has_min_ntime); CHECK_EQ_INT(d.min_ntime, 1700000000);
	}
	{
		// a realistic DATUM sized job: 16 KB coinbase, 12 merkle branches
		static unsigned char cb1[9000], cb2[7000], path[12 * 32];
		T_SV2_MSG_NEW_EXTENDED_MINING_JOB m, d;
		memset(cb1, 0xC1, sizeof(cb1));
		memset(cb2, 0xC2, sizeof(cb2));
		memset(path, 0xB0, sizeof(path));
		m.channel_id = 3; m.job_id = 11;
		m.has_min_ntime = false; m.min_ntime = 0;
		m.version = 0x20000000;
		m.version_rolling_allowed = true;
		m.merkle_path_count = 12;
		m.merkle_path = sv2_bytes(path, sizeof(path));
		m.coinbase_tx_prefix = sv2_bytes(cb1, sizeof(cb1));
		m.coinbase_tx_suffix = sv2_bytes(cb2, sizeof(cb2));
		len = sv2_msg_new_extended_mining_job_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_NEW_EXTENDED_MINING_JOB, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 1 + 4 + 1 + 1 + 12 * 32 + 2 + 9000 + 2 + 7000);
		CHECK_EQ_INT(sv2_msg_new_extended_mining_job_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.merkle_path_count, 12);
		CHECK(bytes_eq(d.merkle_path, path, sizeof(path)));
		CHECK(bytes_eq(d.coinbase_tx_prefix, cb1, sizeof(cb1)));
		CHECK(bytes_eq(d.coinbase_tx_suffix, cb2, sizeof(cb2)));
		CHECK(d.version_rolling_allowed);
		// count and view length must agree
		m.merkle_path_count = 11;
		CHECK_EQ_INT(sv2_msg_new_extended_mining_job_encode(buf, sizeof(buf), &m), SV2_ERR_INVALID);
	}
	{
		// a pool may set the padding bits of version_rolling_allowed (spec
		// §3.1); the job must still decode, and re-encode with 0 or 1
		static const unsigned char bool_bytes[] = { 0x00, 0x01, 0x02, 0x03, 0x80, 0x81, 0xfe, 0xff };
		unsigned char cb1[] = { 0x01, 0x02 }, cb2[] = { 0x03 }, path[2 * 32], again[256];
		const uint32_t bool_off = 4 + 4 + 1 + 4; // channel_id, job_id, OPTION (absent), version
		T_SV2_MSG_NEW_EXTENDED_MINING_JOB m, d;
		unsigned char *wire;
		memset(path, 0xB1, sizeof(path));
		m.channel_id = 3; m.job_id = 12;
		m.has_min_ntime = false; m.min_ntime = 0;
		m.version = 0x20000000;
		m.version_rolling_allowed = false;
		m.merkle_path_count = 2;
		m.merkle_path = sv2_bytes(path, sizeof(path));
		m.coinbase_tx_prefix = sv2_bytes(cb1, sizeof(cb1));
		m.coinbase_tx_suffix = sv2_bytes(cb2, sizeof(cb2));
		len = sv2_msg_new_extended_mining_job_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_NEW_EXTENDED_MINING_JOB, &plen);
		CHECK_EQ_INT(p[bool_off], 0);
		wire = buf + SV2_FRAME_HEADER_SIZE;
		for (size_t i = 0; i < sizeof(bool_bytes); i++) {
			const bool want = (bool_bytes[i] & 1) != 0;
			uint32_t plen2;
			const unsigned char *p2;
			int len2;
			wire[bool_off] = bool_bytes[i];
			memset(&d, 0, sizeof(d));
			d.version_rolling_allowed = !want;
			CHECK_EQ_INT(sv2_msg_new_extended_mining_job_decode(p, plen, &d), SV2_OK);
			CHECK_EQ_INT(d.version_rolling_allowed, want);
			CHECK_EQ_INT(d.job_id, 12);
			CHECK_EQ_INT(d.merkle_path_count, 2);
			CHECK(bytes_eq(d.coinbase_tx_suffix, cb2, sizeof(cb2)));
			len2 = sv2_msg_new_extended_mining_job_encode(again, sizeof(again), &d);
			p2 = check_frame(again, len2, SV2_MSG_NEW_EXTENDED_MINING_JOB, &plen2);
			CHECK_EQ_INT(plen2, plen);
			if (p2 && plen2 == plen) {
				CHECK_EQ_INT(p2[bool_off], want ? 1 : 0);
				CHECK(memcmp(p2, p, bool_off) == 0);
				CHECK(memcmp(p2 + bool_off + 1, p + bool_off + 1, plen - bool_off - 1) == 0);
			}
		}
	}
	{
		T_SV2_MSG_SET_NEW_PREV_HASH m, d;
		m.channel_id = 3; m.job_id = 11;
		memset(m.prev_hash, 0x77, 32);
		m.min_ntime = 1700000001; m.nbits = 0x1d00ffff;
		len = sv2_msg_set_new_prev_hash_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SET_NEW_PREV_HASH, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 32 + 4 + 4);
		CHECK_EQ_INT(sv2_msg_set_new_prev_hash_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.nbits, 0x1d00ffff);
	}
	{
		T_SV2_MSG_SET_TARGET m, d;
		m.channel_id = 3;
		memcpy(m.maximum_target, target, 32);
		len = sv2_msg_set_target_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SET_TARGET, &plen);
		CHECK_EQ_INT(plen, 36);
		CHECK_EQ_INT(sv2_msg_set_target_decode(p, plen, &d), SV2_OK);
	}
	{
		T_SV2_MSG_UPDATE_CHANNEL m, d;
		m.channel_id = 3; m.nominal_hash_rate = 1.0f;
		memcpy(m.maximum_target, target, 32);
		len = sv2_msg_update_channel_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_UPDATE_CHANNEL, &plen);
		CHECK_EQ_INT(sv2_msg_update_channel_decode(p, plen, &d), SV2_OK);
		CHECK(d.nominal_hash_rate == 1.0f);
	}
	{
		T_SV2_MSG_UPDATE_CHANNEL_ERROR m, d;
		m.channel_id = 3; m.error_code = sv2_str(SV2_ERROR_MAX_TARGET_OUT_OF_RANGE);
		len = sv2_msg_update_channel_error_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_UPDATE_CHANNEL_ERROR, &plen);
		CHECK_EQ_INT(sv2_msg_update_channel_error_decode(p, plen, &d), SV2_OK);
	}
	{
		T_SV2_MSG_CLOSE_CHANNEL m, d;
		m.channel_id = 3; m.reason_code = sv2_str("bye");
		len = sv2_msg_close_channel_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_CLOSE_CHANNEL, &plen);
		CHECK_EQ_INT(sv2_msg_close_channel_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.reason_code, "bye", 3));
	}
	{
		T_SV2_MSG_SET_EXTRANONCE_PREFIX m, d;
		m.channel_id = 3; m.extranonce_prefix = sv2_bytes(prefix, 4);
		len = sv2_msg_set_extranonce_prefix_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SET_EXTRANONCE_PREFIX, &plen);
		CHECK_EQ_INT(sv2_msg_set_extranonce_prefix_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.extranonce_prefix, prefix, 4));
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_STANDARD m = { 3, 1, 11, 0xDEADBEEF, 1700000002, 0x20000000 }, d;
		len = sv2_msg_submit_shares_standard_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SUBMIT_SHARES_STANDARD, &plen);
		CHECK_EQ_INT(plen, 24);
		CHECK_EQ_INT(sv2_msg_submit_shares_standard_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.nonce, 0xDEADBEEF);
	}
	{
		unsigned char en[8] = { 8, 7, 6, 5, 4, 3, 2, 1 };
		T_SV2_MSG_SUBMIT_SHARES_EXTENDED m, d;
		m.channel_id = 3; m.sequence_number = 2; m.job_id = 11;
		m.nonce = 1; m.ntime = 2; m.version = 3;
		m.extranonce = sv2_bytes(en, 8);
		len = sv2_msg_submit_shares_extended_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SUBMIT_SHARES_EXTENDED, &plen);
		CHECK_EQ_INT(plen, 24 + 1 + 8);
		CHECK_EQ_INT(sv2_msg_submit_shares_extended_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.extranonce, en, 8));
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_SUCCESS m = { 3, 2, 1, 65536 }, d;
		len = sv2_msg_submit_shares_success_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SUBMIT_SHARES_SUCCESS, &plen);
		CHECK_EQ_INT(plen, 4 + 4 + 4 + 8);
		CHECK_EQ_INT(sv2_msg_submit_shares_success_decode(p, plen, &d), SV2_OK);
		CHECK(d.new_shares_sum == 65536);
	}
	{
		T_SV2_MSG_SUBMIT_SHARES_ERROR m, d;
		m.channel_id = 3; m.sequence_number = 2; m.error_code = sv2_str(SV2_ERROR_STALE_SHARE);
		len = sv2_msg_submit_shares_error_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SUBMIT_SHARES_ERROR, &plen);
		CHECK_EQ_INT(sv2_msg_submit_shares_error_decode(p, plen, &d), SV2_OK);
		CHECK(bytes_eq(d.error_code, "stale-share", 11));
	}
	{
		uint32_t ids[3] = { 1, 2, 3 };
		unsigned char ids_le[12];
		T_SV2_MSG_SET_GROUP_CHANNEL m, d;
		sv2_put_u32(ids_le, ids[0]); sv2_put_u32(ids_le + 4, ids[1]); sv2_put_u32(ids_le + 8, ids[2]);
		m.group_channel_id = 100;
		m.channel_ids_count = 3;
		m.channel_ids = sv2_bytes(ids_le, 12);
		len = sv2_msg_set_group_channel_encode(buf, sizeof(buf), &m);
		p = check_frame(buf, len, SV2_MSG_SET_GROUP_CHANNEL, &plen);
		CHECK_EQ_INT(plen, 4 + 2 + 12);
		CHECK_EQ_INT(sv2_msg_set_group_channel_decode(p, plen, &d), SV2_OK);
		CHECK_EQ_INT(d.channel_ids_count, 3);
		CHECK_EQ_INT(sv2_seq_u32_get(d.channel_ids, 2), 3);
	}
}

/////////////////////////////////
// Noise
/////////////////////////////////

static void test_authority_key_base58(void) {
	unsigned char pk[32], back[32];
	char text[64];
	int i;
	
	for (i = 0; i < 32; i++) pk[i] = (unsigned char)(i * 7 + 1);
	CHECK(sv2_noise_authority_pk_to_base58(pk, text, sizeof(text)) > 0);
	CHECK_EQ_INT(sv2_noise_authority_pk_from_base58(text, back), SV2_OK);
	CHECK(memcmp(pk, back, 32) == 0);
	
	// a corrupted character fails the checksum
	text[10] = (text[10] == 'a') ? 'b' : 'a';
	CHECK(sv2_noise_authority_pk_from_base58(text, back) != SV2_OK);
	
	// the key format used in SRI's documentation and examples
	CHECK_EQ_INT(sv2_noise_authority_pk_from_base58("9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72", back), SV2_OK);
	CHECK(sv2_noise_authority_pk_to_base58(back, text, sizeof(text)) > 0);
	CHECK(strcmp(text, "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72") == 0);
	
	CHECK(sv2_noise_authority_pk_from_base58("0OIl", back) != SV2_OK);
	CHECK(sv2_noise_authority_pk_from_base58("", back) != SV2_OK);
	CHECK_EQ_INT(sv2_noise_authority_pk_to_base58(pk, text, 10), SV2_ERR_OVERFLOW);
}

static void test_base58check(void) {
	static const size_t lens[] = { 1, 32, 34, SV2_NOISE_CERT_SIZE, SV2_BASE58CHECK_MAX_DATA };
	unsigned char data[SV2_BASE58CHECK_MAX_DATA + 1], back[SV2_BASE58CHECK_MAX_DATA];
	char text[SV2_BASE58CHECK_MAX_TEXT];
	size_t i;

	for (i = 0; i < sizeof(data); i++) data[i] = (unsigned char)(i * 13 + 5);
	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		CHECK(sv2_base58check_encode(data, lens[i], text, sizeof(text)) > 0);
		CHECK_EQ_INT(sv2_base58check_decode(text, back, lens[i]), SV2_OK);
		CHECK(memcmp(data, back, lens[i]) == 0);
		// the length is part of what is checked
		CHECK_EQ_INT(sv2_base58check_decode(text, back, lens[i] - 1), SV2_ERR_INVALID);
	}

	// leading zero bytes are leading '1's, both ways
	memset(data, 0, 3);
	CHECK(sv2_base58check_encode(data, 32, text, sizeof(text)) > 0);
	CHECK(strncmp(text, "111", 3) == 0 && text[3] != '1');
	CHECK_EQ_INT(sv2_base58check_decode(text, back, 32), SV2_OK);
	CHECK(memcmp(data, back, 32) == 0);

	// a changed character fails the checksum
	text[5] = (text[5] == 'a') ? 'b' : 'a';
	CHECK_EQ_INT(sv2_base58check_decode(text, back, 32), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_base58check_decode("0OIl", back, 32), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_base58check_decode("", back, 32), SV2_ERR_INVALID);

	CHECK_EQ_INT(sv2_base58check_encode(data, SV2_BASE58CHECK_MAX_DATA + 1, text, sizeof(text)), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_base58check_encode(data, 32, text, 10), SV2_ERR_OVERFLOW);
}

// Run a full handshake between a fresh initiator and responder.  Returns
// the initiator's act 2 result so callers can check failure modes.
static int run_handshake(secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys, const unsigned char *authority_pk, uint32_t now_r, uint32_t now_i, T_SV2_NOISE *ni, T_SV2_NOISE *nr) {
	unsigned char act1[SV2_NOISE_ACT1_SIZE];
	unsigned char act2[SV2_NOISE_ACT2_SIZE];
	int r;
	
	CHECK_EQ_INT(sv2_noise_init_initiator(ni, secp, authority_pk), SV2_OK);
	CHECK_EQ_INT(sv2_noise_init_responder(nr, secp, keys), SV2_OK);
	CHECK_EQ_INT(sv2_noise_initiator_act1(ni, act1), SV2_OK);
	r = sv2_noise_responder_act2(nr, act1, act2, now_r);
	if (r != SV2_OK) return r;
	return sv2_noise_initiator_act2(ni, act2, now_i);
}

static void test_noise_handshake(void) {
	secp256k1_context *secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	T_SV2_NOISE_RESPONDER_KEYS keys;
	T_SV2_NOISE ni, nr;
	unsigned char wrong_pk[32];
	uint32_t now = 1800000000;

	CHECK_EQ_INT(sv2_noise_responder_keys_init(&keys, secp, NULL, 3600, now), SV2_OK);
	CHECK_EQ_INT(keys.cert_valid_from, now);
	CHECK_EQ_INT(keys.cert_not_valid_after, now + 3600);
	CHECK_EQ_INT(sv2_get_u16(keys.cert), SV2_NOISE_CERTIFICATE_VERSION);
	
	// authenticated handshake
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now + 5, &ni, &nr), SV2_OK);
	CHECK(sv2_noise_is_transport(&ni));
	CHECK(sv2_noise_is_transport(&nr));
	CHECK(ni.cert.authenticated);
	CHECK(memcmp(ni.cert.responder_static_xonly, keys.static_xonly, 32) == 0);
	CHECK_EQ_INT(ni.cert.valid_from, now);
	// both sides derived the same keys, crossed over
	CHECK(memcmp(ni.send.k, nr.recv.k, 32) == 0);
	CHECK(memcmp(ni.recv.k, nr.send.k, 32) == 0);
	CHECK(memcmp(ni.send.k, ni.recv.k, 32) != 0);
	// handshake secrets are gone
	{
		unsigned char zero[32] = { 0 };
		CHECK(memcmp(ni.e_sk, zero, 32) == 0);
		CHECK(memcmp(nr.e_sk, zero, 32) == 0);
		CHECK(memcmp(ni.ck, zero, 32) == 0);
	}
	
	// there is no handshake without a key to pin
	CHECK_EQ_INT(sv2_noise_init_initiator(&ni, secp, NULL), SV2_ERR_INVALID);
	CHECK(!sv2_noise_is_transport(&ni));

	// wrong authority key is rejected by the initiator only
	memset(wrong_pk, 0x11, 32);
	wrong_pk[0] = 0x02; // still a valid x coordinate with high probability
	CHECK_EQ_INT(run_handshake(secp, &keys, wrong_pk, now, now, &ni, &nr), SV2_ERR_CERT);
	CHECK(!sv2_noise_is_transport(&ni));
	CHECK(sv2_noise_is_transport(&nr));
	
	// certificate outside its window (beyond the 10 s leeway)
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now + 3600 + 11, &ni, &nr), SV2_ERR_CERT);
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now - 11, &ni, &nr), SV2_ERR_CERT);
	// inside the leeway is fine
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now + 3600 + 9, &ni, &nr), SV2_OK);
	
	// the responder refuses to use an expired certificate at all
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now + 3601, now, &ni, &nr), SV2_ERR_CERT);

	// a tampered act 2 fails the AEAD, not the signature
	{
		unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
		CHECK_EQ_INT(sv2_noise_init_initiator(&ni, secp, keys.authority_pk), SV2_OK);
		CHECK_EQ_INT(sv2_noise_init_responder(&nr, secp, &keys), SV2_OK);
		CHECK_EQ_INT(sv2_noise_initiator_act1(&ni, act1), SV2_OK);
		CHECK_EQ_INT(sv2_noise_responder_act2(&nr, act1, act2, now + 1801), SV2_OK);
		act2[100] ^= 1;
		CHECK_EQ_INT(sv2_noise_initiator_act2(&ni, act2, now + 1801), SV2_ERR_CRYPTO);
	}
	
	// state machine refuses out of order calls
	{
		unsigned char act1[SV2_NOISE_ACT1_SIZE], act2[SV2_NOISE_ACT2_SIZE];
		CHECK_EQ_INT(sv2_noise_init_initiator(&ni, secp, keys.authority_pk), SV2_OK);
		CHECK_EQ_INT(sv2_noise_initiator_act2(&ni, act2, now), SV2_ERR_STATE);
		CHECK_EQ_INT(sv2_noise_responder_act2(&ni, act1, act2, now), SV2_ERR_STATE);
		CHECK_EQ_INT(sv2_noise_init_responder(&nr, secp, &keys), SV2_OK);
		CHECK_EQ_INT(sv2_noise_initiator_act1(&nr, act1), SV2_ERR_STATE);
	}
	
	// a static key with a matching keypair means initiator sees the same
	// x-only key the responder signed; derive via a known secret to be sure
	{
		unsigned char sk[32], pk[32];
		T_SV2_NOISE_RESPONDER_KEYS k2;
		memset(sk, 0x42, 32);
		CHECK_EQ_INT(sv2_noise_responder_keys_init(&k2, secp, sk, 60, now), SV2_OK);
		CHECK_EQ_INT(sv2_noise_pubkey(secp, sk, pk), SV2_OK);
		CHECK(memcmp(k2.authority_pk, pk, 32) == 0);
		CHECK_EQ_INT(run_handshake(secp, &k2, k2.authority_pk, now, now, &ni, &nr), SV2_OK);
		CHECK(memcmp(ni.cert.responder_static_xonly, k2.static_xonly, 32) == 0);
		// an invalid secret key is refused
		memset(sk, 0xFF, 32);
		CHECK_EQ_INT(sv2_noise_responder_keys_init(&k2, secp, sk, 60, now), SV2_ERR_INVALID);
		CHECK_EQ_INT(sv2_noise_responder_keys_init(&k2, secp, NULL, 0, now), SV2_ERR_INVALID);
	}

	secp256k1_context_destroy(secp);
}

static void test_certificates(void) {
	secp256k1_context *secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	unsigned char auth_sk[32], auth_pk[32], other_sk[32], other_pk[32], static_sk[32], static_xonly[32], pk[32];
	unsigned char cert[SV2_NOISE_CERT_SIZE], bad[SV2_NOISE_CERT_SIZE], zero[32] = { 0 };
	T_SV2_NOISE_RESPONDER_KEYS keys;
	T_SV2_NOISE ni, nr;
	uint32_t now = 1800000000;

	CHECK_EQ_INT(sv2_noise_keygen(secp, auth_sk, auth_pk), SV2_OK);
	CHECK_EQ_INT(sv2_noise_keygen(secp, static_sk, static_xonly), SV2_OK);
	CHECK_EQ_INT(sv2_noise_keygen(secp, other_sk, other_pk), SV2_OK);
	CHECK_EQ_INT(sv2_noise_pubkey(secp, auth_sk, pk), SV2_OK);
	CHECK(memcmp(pk, auth_pk, 32) == 0);
	memset(pk, 0xFF, 32);
	CHECK_EQ_INT(sv2_noise_pubkey(secp, pk, pk), SV2_ERR_INVALID);

	// issued for a window that started ten minutes ago; verified at both
	// edges of the window and of the leeway
	CHECK_EQ_INT(sv2_noise_cert_issue(secp, auth_sk, static_xonly, now - 600, now + 3600, cert), SV2_OK);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, cert, now), SV2_OK);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, cert, now - 600 - SV2_NOISE_CERT_TIME_LEEWAY), SV2_OK);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, cert, now - 600 - SV2_NOISE_CERT_TIME_LEEWAY - 1), SV2_ERR_CERT);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, cert, now + 3600 + SV2_NOISE_CERT_TIME_LEEWAY), SV2_OK);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, cert, now + 3600 + SV2_NOISE_CERT_TIME_LEEWAY + 1), SV2_ERR_CERT);
	// another authority, another static key, a changed window, another version
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, other_pk, static_xonly, cert, now), SV2_ERR_CERT);
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, other_pk, cert, now), SV2_ERR_CERT);
	memcpy(bad, cert, sizeof(bad));
	bad[6] ^= 1;
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, bad, now), SV2_ERR_CERT);
	memcpy(bad, cert, sizeof(bad));
	bad[0] = 1;
	CHECK_EQ_INT(sv2_noise_cert_verify(secp, auth_pk, static_xonly, bad, now), SV2_ERR_CERT);
	CHECK_EQ_INT(sv2_noise_cert_issue(secp, auth_sk, static_xonly, now, now - 1, bad), SV2_ERR_INVALID);

	// loaded keys handshake as issued
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, auth_pk, static_sk, cert, now), SV2_OK);
	CHECK(memcmp(keys.authority_pk, auth_pk, 32) == 0);
	CHECK_EQ_INT(keys.cert_valid_from, now - 600);
	CHECK_EQ_INT(keys.cert_not_valid_after, now + 3600);
	CHECK_EQ_INT(run_handshake(secp, &keys, auth_pk, now, now, &ni, &nr), SV2_OK);
	CHECK(ni.cert.authenticated);
	CHECK(memcmp(ni.cert.responder_static_xonly, static_xonly, 32) == 0);
	CHECK_EQ_INT(run_handshake(secp, &keys, other_pk, now, now, &ni, &nr), SV2_ERR_CERT);

	// what load refuses, leaving nothing behind
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, other_pk, static_sk, cert, now), SV2_ERR_CERT);
	CHECK(memcmp(keys.static_sk, zero, 32) == 0);
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, auth_pk, other_sk, cert, now), SV2_ERR_CERT);
	// the last second of the window loads; one later, which a miner would
	// still take inside its leeway, the certificate has run out
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, auth_pk, static_sk, cert, now + 3600), SV2_OK);
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, auth_pk, static_sk, cert, now + 3601), SV2_ERR_CERT);
	memset(pk, 0xFF, 32);
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, auth_pk, pk, cert, now), SV2_ERR_INVALID);
	CHECK(memcmp(keys.static_sk, zero, 32) == 0);

	secp256k1_context_destroy(secp);
}

// The development credentials of SRI's example configs (sv2-apps): a
// certificate SRI issued, valid until 2106, from an authority whose secret
// key is public
#define SRI_DEV_STATIC_KEY "2Zdzjqd9c7EB4C9FBuqyDNzErruL4DNrJHoL5jhdE6QVArUTR8"
#define SRI_DEV_CERTIFICATE "11HpWbvGUzBwSTTVZMX6Dc1bVAupxFfvzkFqWfcQzXwVWWeCFQ6rQTDtrNbv4ncSx11gBb1trRbuhuCuXNptqbQBHnyx4VJKULV9e4AWew"
#define SRI_DEV_AUTHORITY "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"

static void test_keyfile(void) {
	secp256k1_context *secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	static const char sri_example[] =
		"# Development credentials: a throwaway static key and a certificate\n"
		"static_private_key = \"" SRI_DEV_STATIC_KEY "\"\n"
		"certificate = \"" SRI_DEV_CERTIFICATE "\"\n"
		"# Optional: the certificate is checked against it\n"
		"authority_public_key = \"" SRI_DEV_AUTHORITY "\"\n";
	T_SV2_KEYFILE kf, back;
	T_SV2_NOISE_RESPONDER_KEYS keys;
	unsigned char auth_pk[32];
	char text[1024], path[] = "/tmp/sv2_keyfile_XXXXXX";
	const char *why = "";
	int fd;

	// SRI's example file parses, and its certificate verifies here for its
	// static key and authority
	CHECK_EQ_INT(sv2_keyfile_parse(&kf, sri_example, &why), SV2_OK);
	CHECK(kf.has_authority_pk);
	CHECK_EQ_INT(sv2_noise_authority_pk_from_base58(SRI_DEV_AUTHORITY, auth_pk), SV2_OK);
	CHECK(memcmp(kf.authority_pk, auth_pk, 32) == 0);
	CHECK_EQ_INT(sv2_noise_responder_keys_load(&keys, secp, kf.authority_pk, kf.static_sk, kf.cert, 1800000000), SV2_OK);

	// written the way sv2-certificate writes it, and read back
	CHECK(sv2_keyfile_format(&kf, text, sizeof(text)) > 0);
	CHECK(strstr(text, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\n") != NULL);
	CHECK(strstr(text, "certificate = \"" SRI_DEV_CERTIFICATE "\"\n") != NULL);
	CHECK(strstr(text, "authority_public_key = \"" SRI_DEV_AUTHORITY "\"\n") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, text, &why), SV2_OK);
	CHECK(memcmp(back.static_sk, kf.static_sk, 32) == 0 && memcmp(back.cert, kf.cert, SV2_NOISE_CERT_SIZE) == 0);
	CHECK_EQ_INT(sv2_keyfile_format(&kf, text, 20), SV2_ERR_OVERFLOW);

	// the values as a config gives them; the authority key is optional
	CHECK_EQ_INT(sv2_keyfile_decode(&back, SRI_DEV_STATIC_KEY, SRI_DEV_CERTIFICATE, "", &why), SV2_OK);
	CHECK(!back.has_authority_pk);
	CHECK(memcmp(back.cert, kf.cert, SV2_NOISE_CERT_SIZE) == 0);

	// blank lines, CRLF, spaces and comments are fine
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "\r\n  # note\r\nstatic_private_key=\"" SRI_DEV_STATIC_KEY "\" # the key\r\n\tcertificate =  \"" SRI_DEV_CERTIFICATE "\"", &why), SV2_OK);

	// what parse refuses, and says why
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "certificate is missing") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "certificate = \"" SRI_DEV_CERTIFICATE "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "static_private_key is missing") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\ncertificate = \"" SRI_DEV_AUTHORITY "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "certificate is not") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_CERTIFICATE "\"\ncertificate = \"" SRI_DEV_CERTIFICATE "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "static_private_key is not") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\ncertificate = \"" SRI_DEV_CERTIFICATE "\"\nauthority_public_key = \"" SRI_DEV_STATIC_KEY "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "authority_public_key") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "certificate = \"" SRI_DEV_CERTIFICATE "\"\ncertificate = \"" SRI_DEV_CERTIFICATE "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "twice") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\ncertificate = \"" SRI_DEV_CERTIFICATE "\"\nauthority_pubkey = \"" SRI_DEV_AUTHORITY "\"\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "a field other than") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "static_private_key = \"" SRI_DEV_STATIC_KEY "\"\ncertificate = \"" SRI_DEV_CERTIFICATE "\"\nlisten_address = 1\n", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "a field other than") != NULL);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "certificate " SRI_DEV_CERTIFICATE "\n", &why), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "certificate = \"" SRI_DEV_CERTIFICATE "\n", &why), SV2_ERR_INVALID);
	CHECK_EQ_INT(sv2_keyfile_parse(&back, "certificate = \"" SRI_DEV_CERTIFICATE "\" trailing\n", &why), SV2_ERR_INVALID);

	// from a file
	fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd >= 0) {
		CHECK(write(fd, sri_example, strlen(sri_example)) == (ssize_t)strlen(sri_example));
		close(fd);
		CHECK_EQ_INT(sv2_keyfile_read(&back, path, &why), SV2_OK);
		CHECK(memcmp(back.cert, kf.cert, SV2_NOISE_CERT_SIZE) == 0);
		// only its owner may access it
		CHECK(chmod(path, 0644) == 0);
		CHECK_EQ_INT(sv2_keyfile_read(&back, path, &why), SV2_ERR_INVALID);
		CHECK(strstr(why, "other than its owner") != NULL);
		CHECK(chmod(path, 0640) == 0);
		CHECK_EQ_INT(sv2_keyfile_read(&back, path, &why), SV2_ERR_INVALID);
		CHECK(chmod(path, 0400) == 0);
		CHECK_EQ_INT(sv2_keyfile_read(&back, path, &why), SV2_OK);
		unlink(path);
		CHECK_EQ_INT(sv2_keyfile_read(&back, path, &why), SV2_ERR_INVALID);
		CHECK(strstr(why, "cannot be opened") != NULL);
	}
	CHECK_EQ_INT(sv2_keyfile_read(&back, "/", &why), SV2_ERR_INVALID);
	CHECK(strstr(why, "regular file") != NULL);

	secp256k1_context_destroy(secp);
}

static void test_noise_transport(void) {
	secp256k1_context *secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	T_SV2_NOISE_RESPONDER_KEYS keys;
	T_SV2_NOISE ni, nr;
	static unsigned char frame[200000], wire[200000 + 4096], plain[200000];
	uint32_t out_len, consumed, i;
	int wire_len;
	uint32_t now = 1800000000;
	T_SV2_MSG_SET_TARGET st;
	
	CHECK_EQ_INT(sv2_noise_responder_keys_init(&keys, secp, NULL, 3600, now), SV2_OK);
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now, &ni, &nr), SV2_OK);
	
	// geometry
	CHECK_EQ_INT(sv2_noise_encrypted_frame_size(6), 22);
	CHECK_EQ_INT(sv2_noise_encrypted_frame_size(6 + 1), 22 + 17);
	CHECK_EQ_INT(sv2_noise_encrypted_frame_size(6 + 65519), 22 + 65535);
	CHECK_EQ_INT(sv2_noise_encrypted_frame_size(6 + 65520), 22 + 65535 + 17);
	CHECK_EQ_INT(sv2_noise_encrypted_frame_size(5), 0);
	
	// a small message, initiator -> responder
	st.channel_id = 1;
	memset(st.maximum_target, 0xAB, 32);
	wire_len = sv2_msg_set_target_encode(frame, sizeof(frame), &st);
	CHECK_EQ_INT(wire_len, 42);
	wire_len = sv2_noise_encrypt_frame(&ni, frame, 42, wire, sizeof(wire));
	CHECK_EQ_INT(wire_len, 22 + 36 + 16);
	CHECK(memcmp(wire, frame, 6) != 0);
	CHECK_EQ_INT(ni.send.n, 2);
	CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, (uint32_t)wire_len, plain, sizeof(plain), &out_len, &consumed), SV2_OK);
	CHECK_EQ_INT(out_len, 42);
	CHECK_EQ_INT(consumed, (uint32_t)wire_len);
	CHECK(memcmp(plain, frame, 42) == 0);
	CHECK_EQ_INT(nr.recv.n, 2);
	
	// the same bytes cannot be replayed: the nonce moved on
	CHECK(sv2_noise_read_frame(&nr, wire, (uint32_t)wire_len, plain, sizeof(plain), &out_len, &consumed) < 0);
	CHECK(!sv2_noise_is_transport(&nr));
	
	// fresh pair for stream feeding one byte at a time, responder -> initiator
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now, &ni, &nr), SV2_OK);
	wire_len = sv2_noise_encrypt_frame(&nr, frame, 42, wire, sizeof(wire));
	CHECK_EQ_INT(wire_len, 74);
	{
		uint32_t fed = 0, got = 0, r;
		unsigned char stream[128];
		uint32_t stream_len = 0;
		while (fed < (uint32_t)wire_len) {
			stream[stream_len++] = wire[fed++];
			r = (uint32_t)sv2_noise_read_frame(&ni, stream, stream_len, plain, sizeof(plain), &out_len, &consumed);
			if (r == SV2_OK) {
				got++;
				CHECK_EQ_INT(out_len, 42);
				CHECK(memcmp(plain, frame, 42) == 0);
			} else {
				CHECK_EQ_INT(r, SV2_NEED_MORE);
			}
			// drop what the decoder is done with, exactly like a socket loop
			if (consumed) {
				memmove(stream, stream + consumed, stream_len - consumed);
				stream_len -= consumed;
			}
		}
		CHECK_EQ_INT(got, 1);
		CHECK_EQ_INT(stream_len, 0);
	}
	
	// a header-only frame (msg_length 0) round trips
	{
		T_SV2_FRAME_HEADER h = { 0, 0x77, 0 };
		CHECK_EQ_INT(sv2_frame_header_write(frame, 6, &h), SV2_OK);
		wire_len = sv2_noise_encrypt_frame(&ni, frame, 6, wire, sizeof(wire));
		CHECK_EQ_INT(wire_len, 22);
		CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, 22, plain, sizeof(plain), &out_len, &consumed), SV2_OK);
		CHECK_EQ_INT(out_len, 6);
		CHECK_EQ_INT(consumed, 22);
	}
	
	// a large frame crosses chunk boundaries: 150000 byte payload = 3 chunks
	{
		T_SV2_FRAME_HEADER h = { 0x8000, 0x1f, 150000 };
		CHECK_EQ_INT(sv2_frame_header_write(frame, 6, &h), SV2_OK);
		for (i = 0; i < 150000; i++) frame[6 + i] = (unsigned char)(i * 31 + 7);
		wire_len = sv2_noise_encrypt_frame(&ni, frame, 150006, wire, sizeof(wire));
		CHECK_EQ_INT(wire_len, 22 + 150000 + 3 * 16);
		CHECK_EQ_INT(ni.send.n, 1 + 4); // header-only frame, then header + 3 chunks
		CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, (uint32_t)wire_len, plain, sizeof(plain), &out_len, &consumed), SV2_OK);
		CHECK_EQ_INT(out_len, 150006);
		CHECK(memcmp(plain, frame, 150006) == 0);
		
		// too small an output buffer is rejected from the header alone,
		// before the payload is even needed
		wire_len = sv2_noise_encrypt_frame(&ni, frame, 150006, wire, sizeof(wire));
		CHECK(wire_len > 0);
		CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, 30, plain, 1000, &out_len, &consumed), SV2_ERR_OVERFLOW);
		CHECK(!sv2_noise_is_transport(&nr));
		
		// encrypt refuses an output buffer that cannot hold the frame
		CHECK_EQ_INT(sv2_noise_encrypt_frame(&ni, frame, 150006, wire, 1000), SV2_ERR_OVERFLOW);
		// and a frame whose header disagrees with its length
		CHECK_EQ_INT(sv2_noise_encrypt_frame(&ni, frame, 150005, wire, sizeof(wire)), SV2_ERR_INVALID);
	}
	
	// tampering with a payload byte is detected and kills the session
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now, &ni, &nr), SV2_OK);
	CHECK_EQ_INT(sv2_msg_set_target_encode(frame, sizeof(frame), &st), 42);
	wire_len = sv2_noise_encrypt_frame(&ni, frame, 42, wire, sizeof(wire));
	CHECK_EQ_INT(wire_len, 74);
	wire[30] ^= 0x80;
	CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, (uint32_t)wire_len, plain, sizeof(plain), &out_len, &consumed), SV2_ERR_CRYPTO);
	CHECK(!sv2_noise_is_transport(&nr));
	CHECK_EQ_INT(sv2_noise_read_frame(&nr, wire, (uint32_t)wire_len, plain, sizeof(plain), &out_len, &consumed), SV2_ERR_STATE);
	
	// nonce exhaustion is an error, not a wrap
	CHECK_EQ_INT(run_handshake(secp, &keys, keys.authority_pk, now, now, &ni, &nr), SV2_OK);
	ni.send.n = UINT64_MAX;
	CHECK_EQ_INT(sv2_noise_encrypt_frame(&ni, frame, 42, wire, sizeof(wire)), SV2_ERR_NONCE);
	
	// before the handshake there is no transport
	CHECK_EQ_INT(sv2_noise_init_initiator(&ni, secp, keys.authority_pk), SV2_OK);
	CHECK_EQ_INT(sv2_noise_encrypt_frame(&ni, frame, 42, wire, sizeof(wire)), SV2_ERR_STATE);
	CHECK_EQ_INT(sv2_noise_read_frame(&ni, wire, 42, plain, sizeof(plain), &out_len, &consumed), SV2_ERR_STATE);
	
	secp256k1_context_destroy(secp);
}

int main(void) {
	if (sv2_crypto_init() != SV2_OK) {
		printf("crypto init failed\n");
		return 1;
	}
	
	test_codec_primitives();
	test_frame_header();
	test_messages_common();
	test_messages_mining();
	test_authority_key_base58();
	test_base58check();
	test_noise_handshake();
	test_certificates();
	test_keyfile();
	test_noise_transport();
	
	printf("%d checks, %d failed\n", sv2_test_count, sv2_test_failed);
	return sv2_test_failed ? 1 : 0;
}
