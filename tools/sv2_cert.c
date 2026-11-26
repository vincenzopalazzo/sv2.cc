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

// sv2_cert: issue the static key and certificate a Stratum V2 server
// presents, where the authority key is kept, so the server never holds the
// authority secret (sv2-spec 4.8).  The commands, the environment and the
// TOML key file are those of SRI's sv2-certificate, so either tool's key
// file works with either gateway backend and with SRI's Pool and JDC.
// sv2-certificate's --env FILE --env-prefix PREFIX output is not here: a
// DATUM gateway reads the key file or its own config, not variables.
//
//   sv2_cert keygen
//       a new keypair: an authority key to keep offline, or a static key
//   SV2_AUTHORITY_SECRET_KEY=... sv2_cert issue-certificate --valid-for SECONDS
//           [--valid-from UNIX] [--toml FILE]
//       a certificate over SV2_STATIC_PRIVATE_KEY, or over a new static
//       key, signed by the authority; written to FILE (created 0600, never
//       overwritten) or printed.  SV2_AUTHORITY_SECRET_KEY is base58check,
//       or the 64 hex digits of a DATUM gateway's former authority_key_file
//   sv2_cert inspect-certificate CERTIFICATE
//       the version and validity window of a certificate

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <secp256k1.h>

#include "sv2_base58.h"
#include "sv2_codec.h"
#include "sv2_crypto.h"
#include "sv2_keyfile.h"
#include "sv2_noise.h"

static int usage(void) {
	fprintf(stderr,
		"usage: sv2_cert keygen\n"
		"       SV2_AUTHORITY_SECRET_KEY=... sv2_cert issue-certificate --valid-for SECONDS [--valid-from UNIX] [--toml FILE]\n"
		"       sv2_cert inspect-certificate CERTIFICATE\n"
		"--toml writes sv2-certificate's key file; its --env output is not supported\n");
	return 2;
}

static int fail(const char *what) {
	fprintf(stderr, "error: %s\n", what);
	return 1;
}

static void utc(uint32_t t, char *out, size_t out_sz) {
	time_t tt = (time_t)t;
	struct tm tm;
	gmtime_r(&tt, &tm);
	strftime(out, out_sz, "%Y-%m-%d %H:%M:%S UTC", &tm);
}

static int parse_u32(const char *s, uint32_t *out) {
	char *end;
	unsigned long long v;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || end == s || *end || s[0] == '-' || v > UINT32_MAX) return -1;
	*out = (uint32_t)v;
	return 0;
}

static int hexnib(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

// base58check (SRI's form), or the 64 hex digits a DATUM gateway kept in
// its authority_key_file before certificates were issued elsewhere
static int decode_secret(const char *text, unsigned char sk[32]) {
	int i, hi, lo;
	if (strlen(text) != 64) return sv2_base58check_decode(text, sk, 32);
	for (i = 0; i < 32; i++) {
		hi = hexnib(text[i * 2]);
		lo = hexnib(text[i * 2 + 1]);
		if (hi < 0 || lo < 0) return sv2_base58check_decode(text, sk, 32);
		sk[i] = (unsigned char)((hi << 4) | lo);
	}
	return SV2_OK;
}

// A new file readable by its owner only; never replaces one
static int write_private(const char *path, const char *text) {
	size_t len = strlen(text);
	ssize_t w;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		fprintf(stderr, "error: cannot create %s: %s\n", path, strerror(errno));
		return -1;
	}
	w = write(fd, text, len);
	if (close(fd) != 0 || w != (ssize_t)len) {
		fprintf(stderr, "error: cannot write %s\n", path);
		unlink(path);
		return -1;
	}
	return 0;
}

static int cmd_keygen(secp256k1_context *secp) {
	unsigned char sk[32], pk[32];
	char sk_text[SV2_BASE58CHECK_MAX_TEXT], pk_text[SV2_BASE58CHECK_MAX_TEXT];
	int r = 1;
	if (sv2_noise_keygen(secp, sk, pk) == SV2_OK && sv2_base58check_encode(sk, 32, sk_text, sizeof(sk_text)) > 0 && sv2_noise_authority_pk_to_base58(pk, pk_text, sizeof(pk_text)) > 0) {
		printf("secret_key = \"%s\"\npublic_key = \"%s\"\n", sk_text, pk_text);
		r = 0;
	} else {
		fail("could not generate a key");
	}
	sv2_crypto_memzero(sk, sizeof(sk));
	sv2_crypto_memzero(sk_text, sizeof(sk_text));
	return r;
}

static int cmd_issue(secp256k1_context *secp, int argc, char **argv) {
	const char *toml = NULL, *authority_text = getenv("SV2_AUTHORITY_SECRET_KEY"), *static_text = getenv("SV2_STATIC_PRIVATE_KEY");
	unsigned char authority_sk[32], static_xonly[32];
	char fields[SV2_KEYFILE_MAX_SIZE / 4], out[SV2_KEYFILE_MAX_SIZE], static_pk_text[SV2_BASE58CHECK_MAX_TEXT], authority_pk_text[SV2_BASE58CHECK_MAX_TEXT], from[32], until[32];
	uint32_t valid_from = (uint32_t)time(NULL), valid_for = 0;
	T_SV2_KEYFILE kf;
	int i, r = 1;

	for (i = 0; i < argc; i++) {
		if (i + 1 < argc && !strcmp(argv[i], "--valid-for")) {
			if (parse_u32(argv[++i], &valid_for) != 0 || !valid_for) return fail("--valid-for takes a number of seconds, at least 1");
		} else if (i + 1 < argc && !strcmp(argv[i], "--valid-from")) {
			if (parse_u32(argv[++i], &valid_from) != 0) return fail("--valid-from takes a Unix time");
		} else if (i + 1 < argc && !strcmp(argv[i], "--toml")) {
			toml = argv[++i];
		} else {
			return usage();
		}
	}
	if (!valid_for) return usage();
	if (valid_from > UINT32_MAX - valid_for) return fail("valid_from + valid_for does not fit a u32 Unix time");
	if (!authority_text || !authority_text[0]) return fail("set SV2_AUTHORITY_SECRET_KEY to the authority's secret key");

	memset(&kf, 0, sizeof(kf));
	if (decode_secret(authority_text, authority_sk) != SV2_OK || sv2_noise_pubkey(secp, authority_sk, kf.authority_pk) != SV2_OK) {
		fail("SV2_AUTHORITY_SECRET_KEY is not a secret key");
		goto done;
	}
	kf.has_authority_pk = true;
	if (static_text && static_text[0]) {
		if (sv2_base58check_decode(static_text, kf.static_sk, 32) != SV2_OK || sv2_noise_pubkey(secp, kf.static_sk, static_xonly) != SV2_OK) {
			fail("SV2_STATIC_PRIVATE_KEY is not a secret key");
			goto done;
		}
	} else if (sv2_noise_keygen(secp, kf.static_sk, static_xonly) != SV2_OK) {
		fail("could not generate a static key");
		goto done;
	}
	if (sv2_noise_cert_issue(secp, authority_sk, static_xonly, valid_from, valid_from + valid_for, kf.cert) != SV2_OK || sv2_keyfile_format(&kf, fields, sizeof(fields)) < 0) {
		fail("could not sign the certificate");
		goto done;
	}

	sv2_noise_authority_pk_to_base58(static_xonly, static_pk_text, sizeof(static_pk_text));
	sv2_noise_authority_pk_to_base58(kf.authority_pk, authority_pk_text, sizeof(authority_pk_text));
	utc(valid_from, from, sizeof(from));
	utc(valid_from + valid_for, until, sizeof(until));
	printf("# certificate for static public key %s\n# valid from %u (%s) until %u (%s)\n# signed by authority public key %s\n", static_pk_text, (unsigned)valid_from, from, (unsigned)(valid_from + valid_for), until, authority_pk_text);
	if (toml) {
		snprintf(out, sizeof(out), "# Static key and certificate for a Stratum V2 server, valid from %s until %s.\n# Point the server's active_static_key at this file; keep it readable by the server only.\n%s", from, until, fields);
		if (write_private(toml, out) != 0) goto done;
		printf("# wrote %s\n", toml);
	} else {
		fputs(fields, stdout);
	}
	r = 0;

done:
	sv2_crypto_memzero(authority_sk, sizeof(authority_sk));
	sv2_keyfile_clear(&kf);
	sv2_crypto_memzero(fields, sizeof(fields));
	sv2_crypto_memzero(out, sizeof(out));
	return r;
}

static int cmd_inspect(const char *text) {
	unsigned char cert[SV2_NOISE_CERT_SIZE];
	uint32_t now = (uint32_t)time(NULL), version, valid_from, not_valid_after;
	char from[32], until[32];

	if (sv2_base58check_decode(text, cert, sizeof(cert)) != SV2_OK) return fail("not the base58check of a 74 byte certificate");
	version = sv2_get_u16(cert);
	valid_from = sv2_get_u32(cert + 2);
	not_valid_after = sv2_get_u32(cert + 6);
	utc(valid_from, from, sizeof(from));
	utc(not_valid_after, until, sizeof(until));
	printf("version = %u\nvalid_from = %u  # %s\nnot_valid_after = %u  # %s\n", (unsigned)version, (unsigned)valid_from, from, (unsigned)not_valid_after, until);

	// what an initiator checks before the signature, which needs the keys
	if (version != SV2_NOISE_CERTIFICATE_VERSION) {
		printf("# rejected now: certificate version %u is not supported, expected %u\n", (unsigned)version, (unsigned)SV2_NOISE_CERTIFICATE_VERSION);
	} else if (valid_from > not_valid_after || (uint64_t)now + SV2_NOISE_CERT_TIME_LEEWAY < valid_from || (uint64_t)now > (uint64_t)not_valid_after + SV2_NOISE_CERT_TIME_LEEWAY) {
		printf("# rejected now: certificate is valid from %u until %u (unix time), but the clock reads %u\n", (unsigned)valid_from, (unsigned)not_valid_after, (unsigned)now);
	} else {
		printf("# within its validity window, expires in %u seconds; signature not verified\n", (unsigned)(not_valid_after > now ? not_valid_after - now : 0));
	}
	return 0;
}

int main(int argc, char **argv) {
	secp256k1_context *secp;
	unsigned char seed[32];
	int r;

	if (argc < 2) return usage();
	if (!strcmp(argv[1], "inspect-certificate")) return argc == 3 ? cmd_inspect(argv[2]) : usage();
	if (strcmp(argv[1], "keygen") && strcmp(argv[1], "issue-certificate")) return usage();

	if (sv2_crypto_init() != SV2_OK) return fail("could not initialize the crypto library");
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	sv2_crypto_random(seed, sizeof(seed));
	if (!secp || !secp256k1_context_randomize(secp, seed)) return fail("could not create a secp256k1 context");
	sv2_crypto_memzero(seed, sizeof(seed));

	r = !strcmp(argv[1], "keygen") ? (argc == 2 ? cmd_keygen(secp) : usage()) : cmd_issue(secp, argc - 2, argv + 2);
	secp256k1_context_destroy(secp);
	return r;
}
