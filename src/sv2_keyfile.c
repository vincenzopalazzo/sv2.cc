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

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sv2_base58.h"
#include "sv2_crypto.h"
#include "sv2_keyfile.h"

#define FIELD_COUNT 3
#define UNKNOWN_FIELD (-2)

static const char *const field_names[FIELD_COUNT] = { "static_private_key", "certificate", "authority_public_key" };

void sv2_keyfile_clear(T_SV2_KEYFILE *kf) {
	sv2_crypto_memzero(kf, sizeof(*kf));
}

int sv2_keyfile_decode(T_SV2_KEYFILE *kf, const char *static_private_key, const char *certificate, const char *authority_public_key, const char **why) {
	memset(kf, 0, sizeof(*kf));
	if (!static_private_key || !static_private_key[0]) {
		*why = "static_private_key is missing";
	} else if (!certificate || !certificate[0]) {
		*why = "certificate is missing";
	} else if (sv2_base58check_decode(static_private_key, kf->static_sk, sizeof(kf->static_sk)) != SV2_OK) {
		*why = "static_private_key is not the base58check of a 32 byte key";
	} else if (sv2_base58check_decode(certificate, kf->cert, sizeof(kf->cert)) != SV2_OK) {
		*why = "certificate is not the base58check of a 74 byte certificate";
	} else if (authority_public_key && authority_public_key[0] && sv2_noise_authority_pk_from_base58(authority_public_key, kf->authority_pk) != SV2_OK) {
		*why = "authority_public_key is not a Stratum V2 authority public key";
	} else {
		kf->has_authority_pk = authority_public_key && authority_public_key[0];
		return SV2_OK;
	}
	sv2_keyfile_clear(kf);
	return SV2_ERR_INVALID;
}

static const char *skip_blank(const char *p, const char *end) {
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) p++;
	return p;
}

// One line, [p, end): blank, a comment, or name = value.  Returns the field
// index with its quoted value, FIELD_COUNT for a blank line or a comment,
// UNKNOWN_FIELD for a name that is not a field, or -1 when the line is none
// of these or a field's value is not a "string".
static int parse_line(const char *p, const char *end, const char **value, size_t *value_len) {
	const char *name, *quote;
	size_t name_len;
	int i, field = FIELD_COUNT;

	p = skip_blank(p, end);
	if (p == end || *p == '#') return FIELD_COUNT;
	name = p;
	while (p < end && (*p == '_' || *p == '-' || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9'))) p++;
	name_len = (size_t)(p - name);
	p = skip_blank(p, end);
	if (!name_len || p == end || *p != '=') return -1;
	for (i = 0; i < FIELD_COUNT; i++) {
		if (strlen(field_names[i]) == name_len && !memcmp(field_names[i], name, name_len)) field = i;
	}
	if (field == FIELD_COUNT) return UNKNOWN_FIELD;

	p = skip_blank(p + 1, end);
	if (p == end || *p != '"') return -1;
	quote = memchr(p + 1, '"', (size_t)(end - p - 1));
	if (!quote) return -1;
	*value = p + 1;
	*value_len = (size_t)(quote - p - 1);
	p = skip_blank(quote + 1, end);
	return (p == end || *p == '#') ? field : -1;
}

int sv2_keyfile_parse(T_SV2_KEYFILE *kf, const char *text, const char **why) {
	char values[FIELD_COUNT][SV2_BASE58CHECK_MAX_TEXT];
	bool seen[FIELD_COUNT] = { false, false, false };
	const char *p = text, *end, *value = NULL;
	size_t value_len = 0;
	int field, r = SV2_ERR_INVALID;

	memset(kf, 0, sizeof(*kf));
	memset(values, 0, sizeof(values));
	while (*p) {
		end = strchr(p, '\n');
		if (!end) end = p + strlen(p);
		field = parse_line(p, end, &value, &value_len);
		// sv2-apps refuses unknown fields too: a misspelled name never
		// drops a check
		if (field == UNKNOWN_FIELD) {
			*why = "a line names a field other than static_private_key, certificate and authority_public_key";
			goto done;
		}
		if (field < 0) {
			*why = "a line is not of the form name = \"value\"";
			goto done;
		}
		if (field < FIELD_COUNT) {
			if (seen[field]) {
				*why = "a field appears twice";
				goto done;
			}
			if (value_len >= sizeof(values[field])) {
				*why = "a value is too long";
				goto done;
			}
			memcpy(values[field], value, value_len);
			seen[field] = true;
		}
		p = *end ? end + 1 : end;
	}
	r = sv2_keyfile_decode(kf, values[0], values[1], values[2], why);

done:
	sv2_crypto_memzero(values, sizeof(values));
	return r;
}

int sv2_keyfile_read(T_SV2_KEYFILE *kf, const char *path, const char **why) {
	char text[SV2_KEYFILE_MAX_SIZE + 1];
	struct stat st;
	size_t len = 0;
	ssize_t n;
	int fd, r = SV2_ERR_INVALID;

	memset(kf, 0, sizeof(*kf));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		*why = "the file cannot be opened";
		return SV2_ERR_INVALID;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		*why = "it is not a regular file";
		goto done;
	}
	// a static key anyone but its owner can read or replace is no secret
	if (st.st_mode & (S_IRWXG | S_IRWXO)) {
		*why = "users other than its owner can access the file (chmod 600 it)";
		goto done;
	}
	for (;;) {
		n = read(fd, text + len, sizeof(text) - len);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) {
			*why = "the file cannot be read";
			goto done;
		}
		if (n == 0) break;
		len += (size_t)n;
		if (len == sizeof(text)) {
			*why = "the file is larger than a key file can be";
			goto done;
		}
	}
	text[len] = 0;
	r = sv2_keyfile_parse(kf, text, why);

done:
	close(fd);
	sv2_crypto_memzero(text, sizeof(text));
	return r;
}

int sv2_keyfile_format(const T_SV2_KEYFILE *kf, char *out, size_t out_sz) {
	char sk[SV2_BASE58CHECK_MAX_TEXT], cert[SV2_BASE58CHECK_MAX_TEXT], auth[SV2_BASE58CHECK_MAX_TEXT] = "";
	int n = -1;

	if (sv2_base58check_encode(kf->static_sk, sizeof(kf->static_sk), sk, sizeof(sk)) > 0 && sv2_base58check_encode(kf->cert, sizeof(kf->cert), cert, sizeof(cert)) > 0 && (!kf->has_authority_pk || sv2_noise_authority_pk_to_base58(kf->authority_pk, auth, sizeof(auth)) > 0)) {
		n = snprintf(out, out_sz, "static_private_key = \"%s\"\ncertificate = \"%s\"\n%s%s%s", sk, cert, auth[0] ? "authority_public_key = \"" : "", auth, auth[0] ? "\"\n" : "");
	}
	sv2_crypto_memzero(sk, sizeof(sk));
	if (n < 0 || (size_t)n >= out_sz) {
		if (out_sz) sv2_crypto_memzero(out, out_sz);
		return SV2_ERR_OVERFLOW;
	}
	return n;
}
