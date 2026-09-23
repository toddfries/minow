#!/bin/sh
# Copyright (c) 2025 Todd T. Fries <todd@fries.net>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

# regress/01-unit-libstash.sh - Unit tests for libstash
# ISC License

set -e

echo "=== Testing libstash unit functions ==="

# Build test binary in the repo directory so it finds libstash.a
cd /home/todd/git/sw/minow

cat > test_libstash.c << 'TESTEOF'
#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

void test_crc64() {
    const char *empty = "";
    assert(stash_crc64_nvme(empty, 0, CRC64_NVME_INIT) == 0);
    const char *test = "123456789";
    uint64_t crc = stash_crc64_nvme(test, 9, CRC64_NVME_INIT);
    assert(crc == 0xEF35199CC85959A0ULL);
    printf("CRC64 test passed\n");
    uint64_t run = CRC64_NVME_INIT;
    run = crc64_nvme_update(run, test, 4);
    run = crc64_nvme_update(run, test + 4, 5);
    run ^= CRC64_NVME_XOR;
    assert(run == crc);
    printf("CRC64 chunk test passed\n");
}

void test_xxh3() {
    const char *test = "xxhash test data";
    uint64_t lo, hi;
    stash_xxh3_128(test, strlen(test), &lo, &hi);
    assert(lo != 0 || hi != 0);
    XXH3_state_t st;
    uint64_t clo, chi;
    XXH3_128bits_reset(&st);
    XXH3_128bits_update(&st, test, 5);
    XXH3_128bits_update(&st, test + 5, strlen(test) - 5);
    XXH3_128bits_digest(&st, &clo, &chi);
    assert(clo == lo && chi == hi);
    printf("XXH3 test passed\n");
}

void test_meta_serialize() {
    struct stash_meta meta = {0};
    meta.size = 12345;
    meta.mtime = 1234567890;
    meta.crc64 = 0x12345678;
    meta.xxh3_lo = 0xabcdef01;
    meta.xxh3_hi = 0x23456789;
    meta.etag_len = 4;
    memcpy(meta.etag, "abcd", 4);
    meta.flags = 0;
    uint8_t buf[256];
    size_t len = stash_meta_serialize(&meta, "test-key", buf, sizeof(buf));
    assert(len > 0);
    assert(len < sizeof(buf));
    char *key = NULL;
    struct stash_meta out = {0};
    int rc = stash_meta_deserialize(buf, len, &key, &out);
    assert(rc == 0);
    assert(key != NULL);
    assert(strcmp(key, "test-key") == 0);
    assert(out.size == 12345);
    assert(out.mtime == 1234567890);
    assert(out.crc64 == 0x12345678);
    assert(out.xxh3_lo == 0xabcdef01);
    assert(out.xxh3_hi == 0x23456789);
    assert(out.etag_len == 4);
    assert(memcmp(out.etag, "abcd", 4) == 0);
    free(key);
    printf("Meta serialize test passed\n");
}

int main() {
    test_crc64();
    test_xxh3();
    test_meta_serialize();
    printf("All unit tests passed\n");
    return 0;
}
TESTEOF

cc -I./libstash -o test_libstash test_libstash.c libstash/obj/libstash.a -lcrypto
./test_libstash
rm -f test_libstash test_libstash.c

echo "libstash unit tests passed"