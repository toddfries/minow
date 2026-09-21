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
 * libstash - Packed metadata serialization
 * ISC License
 */

#include "stash.h"
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

/* Packed metadata format (on disk):
 * 
 * [Magic: 4 bytes] = "STSH"
 * [Version: 1 byte] = 1
 * [Flags: 1 byte]
 * [Reserved: 2 bytes]
 * [Size: 8 bytes, LE]
 * [Mtime: 8 bytes, LE]
 * [CRC64: 8 bytes, LE]
 * [XXH3 lo: 8 bytes, LE]
 * [XXH3 hi: 8 bytes, LE]
 * [ETag len: 2 bytes, LE]
 * [ETag: variable]
 * [Key len: 2 bytes, LE]
 * [Key: variable]
 */

#define STASH_MAGIC 0x48535453  /* "STSH" in little-endian */
#define STASH_VERSION 1

static uint32_t le32(uint32_t v) { return v; }
static uint64_t le64(uint64_t v) { return v; }
static uint16_t le16(uint16_t v) { return v; }

/* Write metadata to file descriptor */
int stash_meta_write(int fd, const char *key, const struct stash_meta *meta) {
    uint8_t hdr[64];
    uint8_t *p = hdr;
    
    /* Magic + version + flags + reserved */
    *(uint32_t *)p = le32(STASH_MAGIC); p += 4;
    *p++ = STASH_VERSION;
    *p++ = meta->flags;
    p += 2;  /* reserved */
    
    /* Fixed fields */
    *(uint64_t *)p = le64(meta->size); p += 8;
    *(uint64_t *)p = le64(meta->mtime); p += 8;
    *(uint64_t *)p = le64(meta->crc64); p += 8;
    *(uint64_t *)p = le64(meta->xxh3_lo); p += 8;
    *(uint64_t *)p = le64(meta->xxh3_hi); p += 8;
    
    /* ETag */
    *(uint16_t *)p = le16(meta->etag_len); p += 2;
    if (meta->etag_len > 0 && meta->etag_len <= 32) {
        memcpy(p, meta->etag, meta->etag_len);
        p += meta->etag_len;
    }
    
    /* Key */
    uint16_t key_len = key ? strlen(key) : 0;
    *(uint16_t *)p = le16(key_len); p += 2;
    if (key_len > 0) {
        memcpy(p, key, key_len);
        p += key_len;
    }
    
    return stash_pwrite_full(fd, hdr, p - hdr, 0);
}

/* Read metadata from file descriptor */
int stash_meta_read(int fd, char **key_out, struct stash_meta *meta) {
    uint8_t hdr[128];
    ssize_t n = pread(fd, hdr, sizeof(hdr), 0);
    if (n < 40) return -1;  /* Minimum header size */
    
    uint8_t *p = hdr;
    
    /* Check magic */
    uint32_t magic = *(uint32_t *)p; p += 4;
    if (magic != STASH_MAGIC) return -1;
    
    /* Version */
    uint8_t version = *p++;
    if (version != STASH_VERSION) return -1;
    
    meta->flags = *p++;
    p += 2;  /* reserved */
    
    /* Fixed fields */
    meta->size = *(uint64_t *)p; p += 8;
    meta->mtime = *(uint64_t *)p; p += 8;
    meta->crc64 = *(uint64_t *)p; p += 8;
    meta->xxh3_lo = *(uint64_t *)p; p += 8;
    meta->xxh3_hi = *(uint64_t *)p; p += 8;
    
    /* ETag */
    meta->etag_len = *(uint16_t *)p; p += 2;
    if (meta->etag_len > 0 && meta->etag_len <= 32) {
        memcpy(meta->etag, p, meta->etag_len);
        p += meta->etag_len;
    } else {
        meta->etag_len = 0;
    }
    
    /* Key */
    uint16_t key_len = *(uint16_t *)p; p += 2;
    if (key_len > 0 && (size_t)(p - hdr + key_len) <= (size_t)n) {
        *key_out = malloc(key_len + 1);
        if (!*key_out) return -1;
        memcpy(*key_out, p, key_len);
        (*key_out)[key_len] = '\0';
    } else {
        *key_out = NULL;
    }
    
    return 0;
}

/* Serialize metadata to buffer (for imsg) */
size_t stash_meta_serialize(const struct stash_meta *meta, const char *key, uint8_t *buf, size_t buf_len) {
    uint8_t *p = buf;
    uint8_t *end = buf + buf_len;
    
    if (p + 40 > end) return 0;  /* Minimum size */
    
    *(uint32_t *)p = le32(STASH_MAGIC); p += 4;
    *p++ = STASH_VERSION;
    *p++ = meta->flags;
    p += 2;
    *(uint64_t *)p = le64(meta->size); p += 8;
    *(uint64_t *)p = le64(meta->mtime); p += 8;
    *(uint64_t *)p = le64(meta->crc64); p += 8;
    *(uint64_t *)p = le64(meta->xxh3_lo); p += 8;
    *(uint64_t *)p = le64(meta->xxh3_hi); p += 8;
    *(uint16_t *)p = le16(meta->etag_len); p += 2;
    if (meta->etag_len > 0 && p + meta->etag_len <= end) {
        memcpy(p, meta->etag, meta->etag_len);
        p += meta->etag_len;
    }
    
    uint16_t key_len = key ? strlen(key) : 0;
    if (p + 2 + key_len > end) return 0;
    *(uint16_t *)p = le16(key_len); p += 2;
    if (key_len > 0) {
        memcpy(p, key, key_len);
        p += key_len;
    }
    
    return p - buf;
}

/* Deserialize metadata from buffer */
int stash_meta_deserialize(const uint8_t *buf, size_t len, char **key_out, struct stash_meta *meta) {
    const uint8_t *p = buf;
    const uint8_t *end = buf + len;
    
    if (p + 40 > end) return -1;
    
    uint32_t magic = *(uint32_t *)p; p += 4;
    if (magic != STASH_MAGIC) return -1;
    
    uint8_t version = *p++;
    if (version != STASH_VERSION) return -1;
    
    meta->flags = *p++;
    p += 2;
    meta->size = *(uint64_t *)p; p += 8;
    meta->mtime = *(uint64_t *)p; p += 8;
    meta->crc64 = *(uint64_t *)p; p += 8;
    meta->xxh3_lo = *(uint64_t *)p; p += 8;
    meta->xxh3_hi = *(uint64_t *)p; p += 8;
    meta->etag_len = *(uint16_t *)p; p += 2;
    if (meta->etag_len > 0) {
        if (p + meta->etag_len > end) return -1;
        memcpy(meta->etag, p, meta->etag_len);
        p += meta->etag_len;
    }
    
    uint16_t key_len = *(uint16_t *)p; p += 2;
    if (key_len > 0) {
        if (p + key_len > end) return -1;
        *key_out = malloc(key_len + 1);
        if (!*key_out) return -1;
        memcpy(*key_out, p, key_len);
        (*key_out)[key_len] = '\0';
    } else {
        *key_out = NULL;
    }
    
    return 0;
}