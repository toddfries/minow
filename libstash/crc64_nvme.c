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

#include "crc64_nvme.h"

/* CRC64-NVME tables (slicing-by-8) - 8 separate arrays */
#include "crc64_nvme_table.inc"

static const uint64_t * const crc64_nvme_table[8] = {
    crc64_nvme_table_0,
    crc64_nvme_table_1,
    crc64_nvme_table_2,
    crc64_nvme_table_3,
    crc64_nvme_table_4,
    crc64_nvme_table_5,
    crc64_nvme_table_6,
    crc64_nvme_table_7,
};

uint64_t crc64_nvme_update(uint64_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;

    /* Align to 8 bytes if possible */
    while (len >= 8 && ((uintptr_t)p & 7) != 0) {
        crc = crc64_nvme_table[0][(crc ^ *p++) & 0xFF] ^ (crc >> 8);
        len--;
    }

    /* Process 8 bytes at a time */
    while (len >= 8) {
        uint64_t v = *(const uint64_t *)p;
        crc ^= v;
        crc = crc64_nvme_table[7][crc & 0xFF] ^
              crc64_nvme_table[6][(crc >> 8) & 0xFF] ^
              crc64_nvme_table[5][(crc >> 16) & 0xFF] ^
              crc64_nvme_table[4][(crc >> 24) & 0xFF] ^
              crc64_nvme_table[3][(crc >> 32) & 0xFF] ^
              crc64_nvme_table[2][(crc >> 40) & 0xFF] ^
              crc64_nvme_table[1][(crc >> 48) & 0xFF] ^
              crc64_nvme_table[0][crc >> 56];
        p += 8;
        len -= 8;
    }

    /* Remaining bytes */
    while (len--) {
        crc = crc64_nvme_table[0][(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    }

    return crc;
}