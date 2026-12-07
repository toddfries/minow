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

# Build test binary in this tree so a worktree does not test another checkout.
cd "$(dirname "$0")/.."
trap 'rm -f test_libstash test_libstash.c' EXIT

cat > test_libstash.c << 'TESTEOF'
#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>
#include <openssl/sha.h>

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

/* AWS docs GET Object example, 20130524T000000Z, us-east-1, s3.
 * Signature f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41
 * is HMAC-SHA256 over the ASCII string-to-sign, keyed by the YYYYMMDD date.
 */
void test_sigv4(void) {
    static const char aws_canon[] =
        "GET\n"
        "/test.txt\n"
        "\n"
        "host:examplebucket.s3.amazonaws.com\n"
        "range:bytes=0-9\n"
        "x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        "x-amz-date:20130524T000000Z\n"
        "\n"
        "host;range;x-amz-content-sha256;x-amz-date\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    static const char aws_blob[] =
        "Host" "\0" "examplebucket.s3.amazonaws.com" "\0"
        "Range" "\0" "bytes=0-9 " "\0"
        "x-amz-content-sha256" "\0"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" "\0"
        "x-amz-date" "\0" "20130524T000000Z" "\0";
    static const char good_sig[] =
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
    /* HMAC over SHA256(string-to-sign) instead of the string itself. */
    static const char hashed_sts_sig[] =
        "b1865443c46b490ec28586c89621a3b351351cd12fd69ea6f60497cf2fdff0ce";
    const char *secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    char built[2048];
    size_t n = 0;
    int rc;

    rc = stash_sigv4_verify("AKIAIOSFODNN7EXAMPLE", secret, "us-east-1", "s3",
        "20130524T000000Z",
        "host;range;x-amz-content-sha256;x-amz-date",
        good_sig, aws_canon, strlen(aws_canon));
    assert(rc == STASH_OK);

    rc = stash_sigv4_verify("AKIAIOSFODNN7EXAMPLE", secret, "us-east-1", "s3",
        "20130524T000000Z",
        "host;range;x-amz-content-sha256;x-amz-date",
        hashed_sts_sig, aws_canon, strlen(aws_canon));
    assert(rc == STASH_ERR_SIGV4);

    rc = stash_sigv4_canonical("GET", "/test.txt", "",
        aws_blob, sizeof(aws_blob) - 1,
        "host;range;x-amz-content-sha256;x-amz-date",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        built, sizeof(built), &n);
    if (rc != 0 || n != strlen(aws_canon) || memcmp(built, aws_canon, n) != 0) {
        fprintf(stderr, "canonical rc=%d n=%zu\n[%s]\n", rc, n, built);
        assert(0);
    }
    rc = stash_sigv4_verify("AKIAIOSFODNN7EXAMPLE", secret, "us-east-1", "s3",
        "20130524T000000Z",
        "host;range;x-amz-content-sha256;x-amz-date",
        good_sig, built, n);
    assert(rc == STASH_OK);

    rc = stash_sigv4_canonical("GET", "/test.txt", "",
        aws_blob, sizeof(aws_blob) - 1,
        "x-amz-date;host", NULL, built, sizeof(built), &n);
    assert(rc != STASH_OK);

    {
        static const char qblob[] = "host" "\0" "example.com" "\0";
        static const char expect[] =
            "GET\n"
            "/a%2Bb\n"
            "q=b%2Bc\n"
            "host:example.com\n"
            "\n"
            "host\n"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        rc = stash_sigv4_canonical("GET", "/a+b", "q=b+c",
            qblob, sizeof(qblob) - 1, "host", NULL,
            built, sizeof(built), &n);
        if (rc != 0 || n != strlen(expect) || memcmp(built, expect, n) != 0) {
            fprintf(stderr, "query canonical rc=%d n=%zu\n[%s]\n", rc, n, built);
            assert(0);
        }
    }

    assert(stash_sigv4_check_payload_hash("UNSIGNED-PAYLOAD", 0) == STASH_OK);
    assert(stash_sigv4_check_payload_hash(NULL, 0) == STASH_OK);
    assert(stash_sigv4_check_payload_hash("", 0) == STASH_OK);
    assert(stash_sigv4_check_payload_hash(NULL, 11) == STASH_ERR_SIGV4);
    assert(stash_sigv4_check_payload_hash("", 11) == STASH_ERR_SIGV4);
    assert(stash_sigv4_check_payload_hash(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        0) == STASH_OK);
    assert(stash_sigv4_check_payload_hash(
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        0) == STASH_ERR_SIGV4);
    assert(stash_sigv4_check_payload_hash(
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        11) == STASH_OK);

    {
        uint8_t dig[32];
        SHA256((const unsigned char *)"hello world", 11, dig);
        assert(stash_sigv4_payload_digest_match(
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
            dig, 32) == STASH_OK);
        dig[0] ^= 1;
        assert(stash_sigv4_payload_digest_match(
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
            dig, 32) == STASH_ERR_SIGV4);
    }

    printf("SigV4 vector test passed\n");
}

int main() {
    test_crc64();
    test_xxh3();
    test_meta_serialize();
    test_sigv4();
    printf("All unit tests passed\n");
    return 0;
}
TESTEOF

cc -I./libstash -o test_libstash test_libstash.c libstash/obj/libstash.a -lcrypto
./test_libstash
rm -f test_libstash test_libstash.c

echo "libstash unit tests passed"