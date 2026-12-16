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
#include "objv2.h"
#include "crc64_nvme.h"
#include "xxhash.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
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


static int
empty_pipe(void)
{
    int p[2];
    if (pipe(p) != 0)
        return -1;
    close(p[1]);
    return p[0];
}

void test_reserved_keys(void) {
    char dir[] = "/tmp/minow-reserved-XXXXXX";
    char path[640], metap[640];
    struct stash_meta m;
    struct stat st;
    int fd, out;
    char *id = NULL;
    char got[8];
    ssize_t n;

    assert(mkdtemp(dir) != NULL);
    assert(stash_init_args(dir, 65536, 16, 0) == STASH_OK);
    assert(stash_mkbucket("b") == STASH_OK);

    memset(&m, 0, sizeof m);
    m.size = 0;
    fd = empty_pipe();
    assert(stash_put_fd("b", "foo.meta", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    fd = empty_pipe();
    assert(stash_put_fd("b", "dir/foo.meta", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    fd = empty_pipe();
    assert(stash_put_fd("b", "foo.tmp.1", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    fd = empty_pipe();
    assert(stash_put_fd("b", "dir/a.tmp.b", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    assert(stash_multipart_init("b", "x.meta", &id) == STASH_ERR_INVAL);
    assert(id == NULL);
    assert(stash_multipart_init("b", "x.tmp.y", &id) == STASH_ERR_INVAL);
    fd = empty_pipe();
    assert(stash_put_fd("b", "x.META", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    fd = empty_pipe();
    assert(stash_put_fd("b", "dir/x.Tmp.1", fd, &m, NULL) == STASH_ERR_INVAL);
    close(fd);
    assert(stash_multipart_init("b", "y.Meta", &id) == STASH_ERR_INVAL);

    /* A normal key still writes. */
    {
        int pfd[2];
        assert(pipe(pfd) == 0);
        assert(write(pfd[1], "v", 1) == 1);
        close(pfd[1]);
        memset(&m, 0, sizeof m);
        m.size = 1;
        assert(stash_put_fd("b", "ok", pfd[0], &m, NULL) == STASH_OK);
        close(pfd[0]);
    }

    /* GET and DELETE of a reserved name that already exists still work. */
    n = snprintf(path, sizeof path, "%s/buckets/b/legacy.meta", dir);
    assert(n > 0 && (size_t)n < sizeof path);
    n = snprintf(metap, sizeof metap, "%s.meta", path);
    assert(n > 0 && (size_t)n < sizeof metap);
    fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
    assert(fd >= 0);
    assert(write(fd, "z", 1) == 1);
    close(fd);
    out = open(metap, O_RDWR | O_CREAT | O_EXCL, 0644);
    assert(out >= 0);
    memset(&m, 0, sizeof m);
    m.size = 1;
    m.etag_len = 16;
    assert(stash_meta_write(out, "legacy.meta", &m) == 0);
    close(out);
    memset(&m, 0, sizeof m);
    assert(stash_head("b", "legacy.meta", &m) == STASH_OK);
    assert(m.size == 1);
    {
        char gout[640];
        int gfd;
        n = snprintf(gout, sizeof gout, "%s/got", dir);
        assert(n > 0);
        gfd = open(gout, O_RDWR | O_CREAT | O_EXCL, 0644);
        assert(gfd >= 0);
        assert(stash_get_sendfile(gfd, "b", "legacy.meta", 0, 1) == STASH_OK);
        assert(lseek(gfd, 0, SEEK_SET) == 0);
        assert(read(gfd, got, 1) == 1 && got[0] == 'z');
        close(gfd);
    }
    assert(stash_delete("b", "legacy.meta") == STASH_OK);
    assert(stat(path, &st) != 0);

    stash_fini();
    /* Best-effort cleanup of the temp tree. */
    {
        char cmd[700];
        snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
        (void)system(cmd);
    }
    printf("Reserved key test passed\n");
}

/* DeleteBucket (stash_rmbucket). Class of bug: a bucket that still holds
 * objects or in-progress multipart uploads gets removed, or a bucket that
 * is empty except for leftover empty directories cannot be removed. */
static void
mkpath(const char *p, int is_dir)
{
    char cmd[1400];

    if (is_dir)
        snprintf(cmd, sizeof cmd, "mkdir -p '%s'", p);
    else
        snprintf(cmd, sizeof cmd, "mkdir -p \"$(dirname '%s')\" && : > '%s'",
            p, p);
    assert(system(cmd) == 0);
}

static int
path_exists(const char *p)
{
    struct stat st;
    return lstat(p, &st) == 0;
}

void test_rmbucket(void) {
    char base[] = "/tmp/minow-rmbucket-XXXXXX";
    char disks[1200], p[1300];

    assert(mkdtemp(base) != NULL);
    snprintf(disks, sizeof disks, "%s/d0:%s/d1", base, base);
    snprintf(p, sizeof p, "mkdir -p '%s/d0' '%s/d1'", base, base);
    assert(system(p) == 0);
    assert(stash_init_args(disks, 65536, 16, 0) == STASH_OK);

    /* empty bucket on both disks */
    assert(stash_mkbucket("empty") == STASH_OK);
    assert(stash_rmbucket("empty") == STASH_OK);
    snprintf(p, sizeof p, "%s/d0/buckets/empty", base);
    assert(!path_exists(p));
    snprintf(p, sizeof p, "%s/d1/buckets/empty", base);
    assert(!path_exists(p));

    /* missing bucket */
    assert(stash_rmbucket("empty") == STASH_ERR_NOTFOUND);
    assert(stash_rmbucket("nosuch") == STASH_ERR_NOTFOUND);

    /* bad names */
    assert(stash_rmbucket("") == STASH_ERR_INVAL);
    assert(stash_rmbucket(".") == STASH_ERR_INVAL);
    assert(stash_rmbucket("..") == STASH_ERR_INVAL);
    assert(stash_rmbucket("a/b") == STASH_ERR_INVAL);

    /* leftover empty directories from a deleted nested key: still empty */
    snprintf(p, sizeof p, "%s/d0/buckets/nested/a/b", base);
    mkpath(p, 1);
    snprintf(p, sizeof p, "%s/d1/buckets/nested/a", base);
    mkpath(p, 1);
    assert(stash_rmbucket("nested") == STASH_OK);
    snprintf(p, sizeof p, "%s/d0/buckets/nested", base);
    assert(!path_exists(p));

    /* empty .multipart directory: still empty */
    snprintf(p, sizeof p, "%s/d0/buckets/mpempty/.multipart", base);
    mkpath(p, 1);
    assert(stash_rmbucket("mpempty") == STASH_OK);

    /* object on the primary */
    snprintf(p, sizeof p, "%s/d0/buckets/obj/k", base);
    mkpath(p, 0);
    assert(stash_rmbucket("obj") == STASH_ERR_EXISTS);
    snprintf(p, sizeof p, "%s/d0/buckets/obj/k", base);
    assert(path_exists(p));

    /* object only on the mirror */
    snprintf(p, sizeof p, "%s/d0/buckets/mirror", base);
    mkpath(p, 1);
    snprintf(p, sizeof p, "%s/d1/buckets/mirror/k.meta", base);
    mkpath(p, 0);
    assert(stash_rmbucket("mirror") == STASH_ERR_EXISTS);
    snprintf(p, sizeof p, "%s/d1/buckets/mirror/k.meta", base);
    assert(path_exists(p));

    /* nested object a/b/c */
    snprintf(p, sizeof p, "%s/d0/buckets/deep/a/b/c", base);
    mkpath(p, 0);
    assert(stash_rmbucket("deep") == STASH_ERR_EXISTS);

    /* in-progress multipart upload with no parts yet */
    snprintf(p, sizeof p, "%s/d0/buckets/mpu/.multipart/upload-1", base);
    mkpath(p, 1);
    assert(stash_rmbucket("mpu") == STASH_ERR_EXISTS);
    snprintf(p, sizeof p, "%s/d0/buckets/mpu/.multipart/upload-1", base);
    assert(path_exists(p));

    /* symlink inside a bucket counts as content; its target is untouched */
    snprintf(p, sizeof p, "%s/d0/buckets/lnk", base);
    mkpath(p, 1);
    snprintf(p, sizeof p, "%s/d0/buckets/lnk/dangling", base);
    assert(symlink("/nonexistent-minow-target", p) == 0);
    assert(stash_rmbucket("lnk") == STASH_ERR_EXISTS);

    /* bucket path that is a symlink, not a directory: refused */
    snprintf(p, sizeof p, "%s/d0/buckets/sl", base);
    assert(symlink(base, p) == 0);
    assert(stash_rmbucket("sl") == STASH_ERR_INVAL);
    assert(path_exists(p));

    /* bucket that exists only on the mirror is still a bucket */
    snprintf(p, sizeof p, "%s/d1/buckets/monly", base);
    mkpath(p, 1);
    assert(stash_rmbucket("monly") == STASH_OK);
    snprintf(p, sizeof p, "%s/d1/buckets/monly", base);
    assert(!path_exists(p));

    stash_fini();
    {
        char cmd[700];
        snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
        (void)system(cmd);
    }
    printf("rmbucket test passed\n");
}

static void feed(struct stash_leafhash *st, const unsigned char *p, size_t n, size_t step) {
    size_t i = 0;
    while (i < n) {
        size_t t = n - i;
        if (t > step) t = step;
        assert(stash_leafhash_update(st, p + i, t) == 0);
        i += t;
    }
}

void test_leafhash() {
    char root_a[41], root_b[41], file_a[41], file_b[41];
    struct stash_leafhash st;
    unsigned char *buf;
    size_t i;
    int fd;
    char path[64];

    stash_leafhash_init(&st, 1);
    assert(stash_leafhash_final(&st, root_a, file_a) == 0);
    snprintf(path, sizeof path, "/tmp/minow-leaf-XXXXXX");
    fd = mkstemp(path);
    assert(fd >= 0);
    assert(stash_leafhash_fd(fd, 0, 0, root_b, file_b, NULL) == 0);
    assert(strcmp(root_a, root_b) == 0);
    assert(strcmp(file_a, file_b) == 0);
    close(fd);
    unlink(path);

    buf = malloc(STASH_LEAF_BYTES + 1);
    assert(buf != NULL);
    for (i = 0; i < STASH_LEAF_BYTES + 1; i++)
        buf[i] = (unsigned char)(i * 17 + 3);

    {
        size_t lens[3];
        int k;
        lens[0] = 1;
        lens[1] = STASH_LEAF_BYTES;
        lens[2] = STASH_LEAF_BYTES + 1;
        for (k = 0; k < 3; k++) {
            size_t n = lens[k];
            stash_leafhash_init(&st, 1);
            feed(&st, buf, n, 1000);
            assert(stash_leafhash_final(&st, root_a, file_a) == 0);
            snprintf(path, sizeof path, "/tmp/minow-leaf-XXXXXX");
            fd = mkstemp(path);
            assert(fd >= 0);
            assert(write(fd, buf, n) == (ssize_t)n);
            assert(stash_leafhash_fd(fd, 0, n, root_b, file_b, NULL) == 0);
            assert(strcmp(root_a, root_b) == 0);
            assert(strcmp(file_a, file_b) == 0);
            assert(strcmp(root_a, file_a) != 0);
            close(fd);
            unlink(path);
        }
    }
    free(buf);
    printf("leafhash test passed\n");
}

int main() {
    test_crc64();    test_rmbucket();

    test_xxh3();
    test_leafhash();
    test_meta_serialize();
    test_sigv4();
    test_reserved_keys();
    printf("All unit tests passed\n");
    return 0;
}
TESTEOF

cc -I./libstash -I/usr/local/include -o test_libstash test_libstash.c \
    libstash/obj/libstash.a -L/usr/local/lib -lsqlite3 -lcrypto -lpthread
./test_libstash
rm -f test_libstash test_libstash.c

echo "libstash unit tests passed"