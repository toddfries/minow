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

#define STASH_MAGIC 0x48535453  /* "STSH" little-endian */
#define STASH_VERSION 1
/* magic..etag_len, before the etag bytes */
#define STASH_META_FIXED 50

static void put_u16(uint8_t **p, uint16_t v) {
    (*p)[0] = (uint8_t)v;
    (*p)[1] = (uint8_t)(v >> 8);
    *p += 2;
}

static void put_u32(uint8_t **p, uint32_t v) {
    for (int i = 0; i < 4; i++) {
        (*p)[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
    *p += 4;
}

static void put_u64(uint8_t **p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        (*p)[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
    *p += 8;
}

static int get_u16(const uint8_t **p, const uint8_t *end, uint16_t *out) {
    if (*p + 2 > end) return -1;
    *out = (uint16_t)(*p)[0] | ((uint16_t)(*p)[1] << 8);
    *p += 2;
    return 0;
}

static int get_u32(const uint8_t **p, const uint8_t *end, uint32_t *out) {
    if (*p + 4 > end) return -1;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v |= (uint32_t)(*p)[i] << (8 * i);
    *out = v;
    *p += 4;
    return 0;
}

static int get_u64(const uint8_t **p, const uint8_t *end, uint64_t *out) {
    if (*p + 8 > end) return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)(*p)[i] << (8 * i);
    *out = v;
    *p += 8;
    return 0;
}

static size_t meta_need(const struct stash_meta *meta, const char *key) {
    size_t key_len = key ? strlen(key) : 0;
    if (!meta || meta->etag_len > sizeof(meta->etag) || key_len > 65535)
        return 0;
    return STASH_META_FIXED + meta->etag_len + 2 + key_len;
}

/* Write metadata to file descriptor */
int stash_meta_write(int fd, const char *key, const struct stash_meta *meta) {
    size_t need = meta_need(meta, key);
    if (need == 0) return -1;
    uint8_t *buf = malloc(need);
    if (!buf) return -1;
    size_t n = stash_meta_serialize(meta, key, buf, need);
    if (n != need) {
        free(buf);
        return -1;
    }
    int rc = stash_pwrite_full(fd, buf, n, 0);
    free(buf);
    return rc;
}

static int parse_meta(const uint8_t *buf, size_t len, char **key_out,
                      struct stash_meta *meta) {
    const uint8_t *p = buf;
    const uint8_t *end = buf + len;
    uint32_t magic = 0;
    uint16_t etag_len = 0, key_len = 0;

    memset(meta, 0, sizeof(*meta));
    if (key_out) *key_out = NULL;
    if (get_u32(&p, end, &magic) != 0 || magic != STASH_MAGIC) return -1;
    if (p >= end || *p++ != STASH_VERSION) return -1;
    if (p >= end) return -1;
    meta->flags = *p++;
    if (p + 2 > end) return -1;
    p += 2;
    if (get_u64(&p, end, &meta->size) != 0) return -1;
    if (get_u64(&p, end, &meta->mtime) != 0) return -1;
    if (get_u64(&p, end, &meta->crc64) != 0) return -1;
    if (get_u64(&p, end, &meta->xxh3_lo) != 0) return -1;
    if (get_u64(&p, end, &meta->xxh3_hi) != 0) return -1;
    if (get_u16(&p, end, &etag_len) != 0) return -1;
    if (etag_len > sizeof(meta->etag)) return -1;
    if (p + etag_len > end) return -1;
    if (etag_len > 0) memcpy(meta->etag, p, etag_len);
    meta->etag_len = etag_len;
    p += etag_len;
    if (get_u16(&p, end, &key_len) != 0) return -1;
    if (p + key_len > end) return -1;
    if (key_out && key_len > 0) {
        *key_out = malloc((size_t)key_len + 1);
        if (!*key_out) return -1;
        memcpy(*key_out, p, key_len);
        (*key_out)[key_len] = '\0';
    }
    return 0;
}

/* Read metadata from file descriptor */
int stash_meta_read(int fd, char **key_out, struct stash_meta *meta) {
    uint8_t fixed[STASH_META_FIXED];
    uint16_t etag_len, key_len;
    const uint8_t *p;
    ssize_t n;

    if (key_out) *key_out = NULL;
    n = pread(fd, fixed, sizeof(fixed), 0);
    if (n != (ssize_t)sizeof(fixed)) return -1;
    p = fixed + 48; /* etag_len sits at the end of the fixed prefix */
    if (get_u16(&p, fixed + sizeof(fixed), &etag_len) != 0) return -1;
    if (etag_len > 32) return -1;

    /* fixed + etag + key_len, then the key itself */
    size_t head = STASH_META_FIXED + etag_len + 2;
    uint8_t *buf = malloc(head);
    if (!buf) return -1;
    n = pread(fd, buf, head, 0);
    if (n != (ssize_t)head) {
        free(buf);
        return -1;
    }
    p = buf + STASH_META_FIXED + etag_len;
    if (get_u16(&p, buf + head, &key_len) != 0) {
        free(buf);
        return -1;
    }
    free(buf);

    size_t total = head + key_len;
    buf = malloc(total);
    if (!buf) return -1;
    n = pread(fd, buf, total, 0);
    if (n != (ssize_t)total) {
        free(buf);
        return -1;
    }
    int rc = parse_meta(buf, total, key_out, meta);
    free(buf);
    return rc;
}

/* Serialize metadata to buffer (for imsg) */
size_t stash_meta_serialize(const struct stash_meta *meta, const char *key,
                            uint8_t *buf, size_t buf_len) {
    size_t need = meta_need(meta, key);
    uint8_t *p;
    size_t key_len;

    if (need == 0 || !buf || buf_len < need) return 0;
    p = buf;
    key_len = key ? strlen(key) : 0;
    put_u32(&p, STASH_MAGIC);
    *p++ = STASH_VERSION;
    *p++ = meta->flags;
    *p++ = 0;
    *p++ = 0;
    put_u64(&p, meta->size);
    put_u64(&p, meta->mtime);
    put_u64(&p, meta->crc64);
    put_u64(&p, meta->xxh3_lo);
    put_u64(&p, meta->xxh3_hi);
    put_u16(&p, meta->etag_len);
    if (meta->etag_len > 0) {
        memcpy(p, meta->etag, meta->etag_len);
        p += meta->etag_len;
    }
    put_u16(&p, (uint16_t)key_len);
    if (key_len > 0) {
        memcpy(p, key, key_len);
        p += key_len;
    }
    return (size_t)(p - buf);
}

/* Deserialize metadata from buffer */
int stash_meta_deserialize(const uint8_t *buf, size_t len, char **key_out,
                           struct stash_meta *meta) {
    if (!buf || !meta) return -1;
    return parse_meta(buf, len, key_out, meta);
}