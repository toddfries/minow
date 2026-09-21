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
 * CRC64-NVME (ECMA-182) implementation
 * Polynomial: 0xAD93D23594C935A9 (reversed: 0xA5A59356D2E16D3A)
 * Public domain / ISC compatible
 */

#ifndef CRC64_NVME_H
#define CRC64_NVME_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Initial CRC value */
#define CRC64_NVME_INIT 0xFFFFFFFFFFFFFFFFULL

/* Final XOR value */
#define CRC64_NVME_XOR  0xFFFFFFFFFFFFFFFFULL

/* Compute CRC64-NVME incrementally */
uint64_t crc64_nvme_update(uint64_t crc, const void *data, size_t len);

/* Compute CRC64-NVME from scratch */
static inline uint64_t crc64_nvme(const void *data, size_t len) {
    return crc64_nvme_update(CRC64_NVME_INIT, data, len) ^ CRC64_NVME_XOR;
}

#ifdef __cplusplus
}
#endif

#endif /* CRC64_NVME_H */