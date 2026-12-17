/*
 * Copyright (c) 2025 Todd T. Fries <todd@fries.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "secretwrap.h"

#include <openssl/blowfish.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __OpenBSD__
#include <util.h>
#endif

#define SW_ROUNDS 16

static void
put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static uint32_t
get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int
secret_wrap(const uint8_t master[32], const char *sk, size_t sklen,
    uint8_t **out, size_t *outlen)
{
	uint8_t salt[16], iv[8], key[16];
	size_t padded, i;
	uint8_t *ct, *buf;
	BF_KEY sched;
	unsigned char ivc[8];

	if (master == NULL || sk == NULL || out == NULL || outlen == NULL)
		return -1;
	if (sklen > 256)
		return -1;
	arc4random_buf(salt, sizeof salt);
	arc4random_buf(iv, sizeof iv);
	if (bcrypt_pbkdf((const char *)master, 32, salt, sizeof salt,
	    key, sizeof key, SW_ROUNDS) != 0)
		return -1;
	padded = (sklen + 8) & ~(size_t)7;
	ct = calloc(1, padded);
	if (ct == NULL) {
		explicit_bzero(key, sizeof key);
		return -1;
	}
	memcpy(ct, sk, sklen);
	{
		uint8_t pad = (uint8_t)(padded - sklen);
		for (i = sklen; i < padded; i++)
			ct[i] = pad;
	}
	BF_set_key(&sched, (int)sizeof key, key);
	explicit_bzero(key, sizeof key);
	memcpy(ivc, iv, 8);
	BF_cbc_encrypt(ct, ct, (long)padded, &sched, ivc, BF_ENCRYPT);
	explicit_bzero(&sched, sizeof sched);
	buf = malloc(4 + 16 + 8 + 4 + padded);
	if (buf == NULL) {
		explicit_bzero(ct, padded);
		free(ct);
		return -1;
	}
	memcpy(buf, "MWK1", 4);
	memcpy(buf + 4, salt, 16);
	memcpy(buf + 20, iv, 8);
	put32(buf + 28, SW_ROUNDS);
	memcpy(buf + 32, ct, padded);
	explicit_bzero(ct, padded);
	free(ct);
	*out = buf;
	*outlen = 32 + padded;
	return 0;
}

int
secret_unwrap(const uint8_t master[32], const uint8_t *blob, size_t bloblen,
    char *buf, size_t buflen)
{
	uint8_t key[16], ivc[8];
	const uint8_t *salt, *iv, *ct;
	uint32_t rounds;
	size_t clen, i;
	uint8_t pad;
	BF_KEY sched;
	uint8_t *plain;

	if (master == NULL || blob == NULL || buf == NULL || buflen == 0)
		return -1;
	if (bloblen < 32 || memcmp(blob, "MWK1", 4) != 0)
		return -1;
	salt = blob + 4;
	iv = blob + 20;
	rounds = get32(blob + 28);
	ct = blob + 32;
	clen = bloblen - 32;
	if (clen == 0 || (clen & 7) != 0 || clen > 264)
		return -1;
	if (bcrypt_pbkdf((const char *)master, 32, salt, 16, key, sizeof key,
	    rounds) != 0)
		return -1;
	plain = malloc(clen);
	if (plain == NULL) {
		explicit_bzero(key, sizeof key);
		return -1;
	}
	BF_set_key(&sched, (int)sizeof key, key);
	explicit_bzero(key, sizeof key);
	memcpy(ivc, iv, 8);
	BF_cbc_encrypt(ct, plain, (long)clen, &sched, ivc, BF_DECRYPT);
	explicit_bzero(&sched, sizeof sched);
	pad = plain[clen - 1];
	if (pad == 0 || pad > 8 || pad > clen) {
		explicit_bzero(plain, clen);
		free(plain);
		return -1;
	}
	for (i = 0; i < pad; i++) {
		if (plain[clen - 1 - i] != pad) {
			explicit_bzero(plain, clen);
			free(plain);
			return -1;
		}
	}
	if (clen - pad + 1 > buflen) {
		explicit_bzero(plain, clen);
		free(plain);
		return -1;
	}
	memcpy(buf, plain, clen - pad);
	buf[clen - pad] = '\0';
	explicit_bzero(plain, clen);
	free(plain);
	return 0;
}
