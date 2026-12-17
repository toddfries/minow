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

#ifndef SECRETWRAP_H
#define SECRETWRAP_H

#include <stddef.h>
#include <stdint.h>

/* Wrap sk with the 32-byte host master key. *out is malloc'd.
 * MWK1 || salt[16] || iv[8] || rounds u32le || ct.
 * rounds is 16. bcrypt_pbkdf derives a Blowfish key. */
int secret_wrap(const uint8_t master[32], const char *sk, size_t sklen,
    uint8_t **out, size_t *outlen);

/* Unwrap into buf, NUL terminated. 0 on success. */
int secret_unwrap(const uint8_t master[32], const uint8_t *blob, size_t bloblen,
    char *buf, size_t buflen);

#endif
