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

// sv2_cert: issue a server certificate where the authority key is kept,
// so the server never holds the authority secret (sv2-spec#234, section
// 4.8).  Run it on the machine that keeps the authority key, then copy the
// bundle it writes to the server.
//
//   sv2_cert keygen AUTHORITY_KEY_FILE
//       a new authority secret, in the format of the gateway's
//       stratum_v2.authority_key_file (64 hex digits); prints the public
//       key miners configure
//   sv2_cert issue -a AUTHORITY_KEY_FILE -o BUNDLE [-d DAYS] [-b SECONDS]
//       a new static key for the server and a certificate over it, valid
//       from SECONDS ago (600 by default, so a client whose clock is a
//       little behind still accepts it) for DAYS days (30 by default)
//   sv2_cert show BUNDLE
//       check a bundle and print its keys and validity
//
// A bundle is text, one "name value" per line:
//
//   authority_pubkey  the authority public key, base58 as miners enter it
//   static_secret     the server's static secret key, 64 hex digits
//   certificate       the SIGNATURE_NOISE_MESSAGE over the static key,
//                     148 hex digits: version, valid_from, not_valid_after
//                     (little endian) and the BIP-340 signature
//
// Renewal issues a new bundle, with a new static key: the spec certifies a
// new key rather than extending the old one.  Files are created 0600 and
// never overwritten.

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <secp256k1.h>

#include "sv2_noise.h"

#define SV2_CERT_DEFAULT_DAYS 30
#define SV2_CERT_DEFAULT_BACKDATE 600

static void usage(void) {
	fprintf(stderr,
		"usage: sv2_cert keygen AUTHORITY_KEY_FILE\n"
		"       sv2_cert issue -a AUTHORITY_KEY_FILE -o BUNDLE [-d DAYS] [-b SECONDS]\n"
		"       sv2_cert show BUNDLE\n");
}

static int hexnib(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

// Exactly len bytes of hex, then nothing but whitespace
static int from_hex(const char *in, unsigned char *out, size_t len) {
	size_t i;
	int hi, lo;
	for (i = 0; i < len; i++) {
		hi = hexnib(in[i * 2]);
		lo = (hi < 0) ? -1 : hexnib(in[i * 2 + 1]);
		if (lo < 0) return -1;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	in += len * 2;
	while (*in == ' ' || *in == '\t' || *in == '\r' || *in == '\n') in++;
	return *in ? -1 : 0;
}

static void to_hex(const unsigned char *in, size_t len, char *out) {
	static const char hexd[] = "0123456789abcdef";
	size_t i;
	for (i = 0; i < len; i++) {
		out[i * 2] = hexd[in[i] >> 4];
		out[i * 2 + 1] = hexd[in[i] & 15];
	}
	out[len * 2] = 0;
}

static void utc(uint32_t t, char *out, size_t out_sz) {
	time_t tt = (time_t)t;
	struct tm tm;
	gmtime_r(&tt, &tm);
	strftime(out, out_sz, "%Y-%m-%d %H:%M:%S UTC", &tm);
}

// Write text to a new file, readable by its owner only
static int write_private(const char *path, const char *text) {
	size_t len = strlen(text);
	ssize_t w;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}
	w = write(fd, text, len);
	if (close(fd) != 0 || w != (ssize_t)len) {
		fprintf(stderr, "%s: short write\n", path);
		return -1;
	}
	return 0;
}

static int read_authority_secret(const char *path, unsigned char sk[32]) {
	char line[160];
	int r;
	FILE *f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}
	r = fgets(line, sizeof(line), f) ? from_hex(line, sk, 32) : -1;
	fclose(f);
	sv2_crypto_memzero(line, sizeof(line));
	if (r != 0) fprintf(stderr, "%s: not a 32 byte secret key in hex\n", path);
	return r;
}

typedef struct {
	unsigned char authority_pk[32];
	unsigned char static_sk[32];
	unsigned char cert[SV2_NOISE_CERT_SIZE];
} T_SV2_CERT_BUNDLE;

static int read_bundle(const char *path, T_SV2_CERT_BUNDLE *b) {
	char line[512], *v;
	int have = 0, bad = 0;
	FILE *f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		if (line[0] == '#' || line[0] == '\n') continue;
		v = strchr(line, ' ');
		if (!v) {
			bad = 1;
			continue;
		}
		*v++ = 0;
		while (*v == ' ') v++;
		if (!strcmp(line, "authority_pubkey")) {
			v[strcspn(v, " \t\r\n")] = 0;
			if (sv2_noise_authority_pk_from_base58(v, b->authority_pk) == SV2_OK) have |= 1;
			else bad = 1;
		} else if (!strcmp(line, "static_secret")) {
			if (from_hex(v, b->static_sk, 32) == 0) have |= 2;
			else bad = 1;
		} else if (!strcmp(line, "certificate")) {
			if (from_hex(v, b->cert, SV2_NOISE_CERT_SIZE) == 0) have |= 4;
			else bad = 1;
		}
	}
	fclose(f);
	sv2_crypto_memzero(line, sizeof(line));
	if (bad || have != 7) {
		fprintf(stderr, "%s: not a bundle (authority_pubkey, static_secret and certificate)\n", path);
		return -1;
	}
	return 0;
}

static int cmd_keygen(secp256k1_context *secp, const char *path) {
	unsigned char sk[32], pk[32];
	char hex[66], text[80];
	
	if (sv2_noise_keygen(secp, sk, pk) != SV2_OK) return 1;
	to_hex(sk, 32, hex);
	sv2_crypto_memzero(sk, sizeof(sk));
	hex[64] = '\n';
	hex[65] = 0;
	if (write_private(path, hex) != 0) {
		sv2_crypto_memzero(hex, sizeof(hex));
		return 1;
	}
	sv2_crypto_memzero(hex, sizeof(hex));
	if (sv2_noise_authority_pk_to_base58(pk, text, sizeof(text)) <= 0) return 1;
	printf("authority key written to %s; keep it off the server\n", path);
	printf("authority public key (configure it on the miners): %s\n", text);
	return 0;
}

static int cmd_issue(secp256k1_context *secp, const char *authority_path, const char *out_path, long days, long backdate) {
	unsigned char authority_sk[32], authority_pk[32], static_sk[32], static_xonly[32];
	unsigned char cert[SV2_NOISE_CERT_SIZE];
	char pk_text[80], sk_hex[65], cert_hex[SV2_NOISE_CERT_SIZE * 2 + 1], text[512], from_s[32], until_s[32];
	uint32_t now = (uint32_t)time(NULL), from, until;
	T_SV2_NOISE_RESPONDER_KEYS check;
	int r = 1;
	
	if (days < 1 || days > 366 || backdate < 0 || backdate > 86400) {
		fprintf(stderr, "issue: DAYS must be 1 to 366 and SECONDS 0 to 86400\n");
		return 1;
	}
	memset(&check, 0, sizeof(check));
	memset(static_sk, 0, sizeof(static_sk));
	memset(sk_hex, 0, sizeof(sk_hex));
	memset(text, 0, sizeof(text));
	if (read_authority_secret(authority_path, authority_sk) != 0) return 1;
	from = now - (uint32_t)backdate;
	until = now + (uint32_t)days * 86400u;
	
	if (sv2_noise_pubkey(secp, authority_sk, authority_pk) != SV2_OK) {
		fprintf(stderr, "%s: not a valid secret key\n", authority_path);
		goto out;
	}
	if (sv2_noise_keygen(secp, static_sk, static_xonly) != SV2_OK) goto out;
	if (sv2_noise_cert_issue(secp, authority_sk, static_xonly, from, until, cert) != SV2_OK) goto out;
	// load it as the server will, so a bundle that is written is one that works
	if (sv2_noise_responder_keys_load(&check, secp, authority_pk, static_sk, cert, now) != SV2_OK) {
		fprintf(stderr, "issue: the new certificate does not load\n");
		goto out;
	}
	
	if (sv2_noise_authority_pk_to_base58(authority_pk, pk_text, sizeof(pk_text)) <= 0) goto out;
	to_hex(static_sk, 32, sk_hex);
	to_hex(cert, SV2_NOISE_CERT_SIZE, cert_hex);
	snprintf(text, sizeof(text),
		"# sv2.cc server key and certificate (sv2-spec#234, section 4.8); keep it private\n"
		"authority_pubkey %s\n"
		"static_secret %s\n"
		"certificate %s\n", pk_text, sk_hex, cert_hex);
	if (write_private(out_path, text) != 0) goto out;
	
	utc(from, from_s, sizeof(from_s));
	utc(until, until_s, sizeof(until_s));
	to_hex(static_xonly, 32, sk_hex);
	printf("bundle written to %s\n", out_path);
	printf("authority public key: %s\n", pk_text);
	printf("server static key:    %s\n", sk_hex);
	printf("valid from %s until %s\n", from_s, until_s);
	r = 0;
	
out:
	sv2_crypto_memzero(authority_sk, sizeof(authority_sk));
	sv2_crypto_memzero(static_sk, sizeof(static_sk));
	sv2_crypto_memzero(&check, sizeof(check));
	sv2_crypto_memzero(sk_hex, sizeof(sk_hex));
	sv2_crypto_memzero(text, sizeof(text));
	return r;
}

static int cmd_show(secp256k1_context *secp, const char *path) {
	T_SV2_CERT_BUNDLE b;
	T_SV2_NOISE_RESPONDER_KEYS k;
	char pk_text[80], xonly_hex[65], from_s[32], until_s[32];
	uint32_t now = (uint32_t)time(NULL), from, until;
	int r;
	
	if (read_bundle(path, &b) != 0) return 1;
	from = sv2_get_u32(b.cert + 2);
	until = sv2_get_u32(b.cert + 6);
	r = sv2_noise_responder_keys_load(&k, secp, b.authority_pk, b.static_sk, b.cert, now);
	
	sv2_noise_authority_pk_to_base58(b.authority_pk, pk_text, sizeof(pk_text));
	utc(from, from_s, sizeof(from_s));
	utc(until, until_s, sizeof(until_s));
	printf("authority public key: %s\n", pk_text);
	if (r == SV2_OK) {
		to_hex(k.static_xonly, 32, xonly_hex);
		printf("server static key:    %s\n", xonly_hex);
	}
	printf("valid from %s until %s\n", from_s, until_s);
	if (r == SV2_OK) {
		printf("valid now, %u days and %u hours left\n", (until - now) / 86400, ((until - now) % 86400) / 3600);
	} else if (r == SV2_ERR_CERT && now > until) {
		printf("EXPIRED\n");
	} else if (r == SV2_ERR_CERT && now + SV2_NOISE_CERT_TIME_LEEWAY < from) {
		printf("NOT VALID YET\n");
	} else {
		printf("INVALID: the certificate is not the authority's signature over this static key\n");
	}
	sv2_crypto_memzero(&b, sizeof(b));
	sv2_crypto_memzero(&k, sizeof(k));
	return r == SV2_OK ? 0 : 1;
}

int main(int argc, char **argv) {
	const char *authority = NULL, *out = NULL;
	long days = SV2_CERT_DEFAULT_DAYS, backdate = SV2_CERT_DEFAULT_BACKDATE;
	secp256k1_context *secp;
	int ch, r;
	
	if (argc < 2) {
		usage();
		return 2;
	}
	if (sv2_crypto_init() != SV2_OK) {
		fprintf(stderr, "crypto init failed\n");
		return 1;
	}
	secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
	
	if (!strcmp(argv[1], "keygen") && argc == 3) {
		r = cmd_keygen(secp, argv[2]);
	} else if (!strcmp(argv[1], "show") && argc == 3) {
		r = cmd_show(secp, argv[2]);
	} else if (!strcmp(argv[1], "issue")) {
		optind = 2;
		while ((ch = getopt(argc, argv, "a:o:d:b:")) != -1) {
			switch (ch) {
				case 'a': authority = optarg; break;
				case 'o': out = optarg; break;
				case 'd': days = strtol(optarg, NULL, 10); break;
				case 'b': backdate = strtol(optarg, NULL, 10); break;
				default: usage(); secp256k1_context_destroy(secp); return 2;
			}
		}
		if (!authority || !out || optind != argc) {
			usage();
			secp256k1_context_destroy(secp);
			return 2;
		}
		r = cmd_issue(secp, authority, out, days, backdate);
	} else {
		usage();
		r = 2;
	}
	
	secp256k1_context_destroy(secp);
	return r;
}
