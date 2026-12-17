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

#ifndef GLOBALDB_H
#define GLOBALDB_H

#include <stddef.h>
#include <stdint.h>

int global_open(const char *path, const uint8_t master[32]);
void global_close(void);

/* Insert the conf credential if the access key is new. Grants
 * readwrite on the default store. */
int global_import(const char *ak, const char *sk);

/* Copy the unwrapped secret into buf. 0 found, 1 missing, -1 error. */
int global_secret(const char *ak, char *buf, size_t buflen);

/* 0 allow, 1 deny, -1 error. */
int global_permit(const char *ak, const char *bucket, const char *method);

/* 0 and rel is empty (default store, or no row) or "tid/sub/store".
 * 1 when the bucket name is in more than one store. -1 on error.
 * The uuid columns are not part of this string. */
int global_place(const char *bucket, char *rel, size_t relsz);

/* One control command, NUL-separated fields. Reply is written to out
 * and is never a secret. */
int global_ctl(const char *cmd, size_t cmdlen, char *out, size_t outlen);

#endif
