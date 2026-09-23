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

/*
 * libstash checksum implementations
 * ISC License
 */

#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"

/* One buffer. Final XOR is included, so the result is not a running state. */
uint64_t stash_crc64_nvme(const void *data, size_t len, uint64_t crc) {
    return crc64_nvme_update(crc, data, len) ^ CRC64_NVME_XOR;
}

/* XXH3 128-bit */
void stash_xxh3_128(const void *data, size_t len, uint64_t *out_lo, uint64_t *out_hi) {
    XXH3_128bits(data, len, out_lo, out_hi);
}