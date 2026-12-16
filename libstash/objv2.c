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

#include "objv2.h"

#include <openssl/sha.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

static void
put_u16(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
}

static void
put_u64(unsigned char *p, uint64_t v)
{
	int i;

	for (i = 0; i < 8; i++) {
		p[i] = (unsigned char)(v & 0xff);
		v >>= 8;
	}
}

static uint64_t
get_u64(const unsigned char *p)
{
	uint64_t v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

static void
hex40(const unsigned char d[20], char out[41])
{
	static const char h[] = "0123456789abcdef";
	int i;

	for (i = 0; i < 20; i++) {
		out[i * 2] = h[d[i] >> 4];
		out[i * 2 + 1] = h[d[i] & 0xf];
	}
	out[40] = '\0';
}

static int
parse40(const char *s, unsigned char d[20])
{
	int i;

	for (i = 0; i < 20; i++) {
		int hi, lo;
		char a = s[i * 2], b = s[i * 2 + 1];

		if (a >= '0' && a <= '9') hi = a - '0';
		else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
		else return -1;
		if (b >= '0' && b <= '9') lo = b - '0';
		else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
		else return -1;
		d[i] = (unsigned char)((hi << 4) | lo);
	}
	return 0;
}

static int
sha_fd(int fd, off_t off, off_t end, unsigned char out[20])
{
	SHA_CTX ctx;
	unsigned char buf[65536];

	SHA1_Init(&ctx);
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	while (off < end) {
		size_t want = sizeof buf;
		ssize_t n;

		if ((off_t)want > end - off)
			want = (size_t)(end - off);
		n = read(fd, buf, want);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		SHA1_Update(&ctx, buf, (size_t)n);
		off += n;
	}
	SHA1_Final(out, &ctx);
	return 0;
}

static int
read_full(int fd, void *buf, size_t n, off_t off)
{
	unsigned char *p = buf;

	while (n > 0) {
		ssize_t r = pread(fd, p, n, off);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		p += r;
		n -= (size_t)r;
		off += r;
	}
	return 0;
}

static int
write_full(int fd, const void *buf, size_t n, off_t off)
{
	const unsigned char *p = buf;

	while (n > 0) {
		ssize_t r = pwrite(fd, p, n, off);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		p += r;
		n -= (size_t)r;
		off += r;
	}
	return 0;
}

static int
header_hash_ok(unsigned char hdr[OBJV2_HDR])
{
	unsigned char blank[OBJV2_HDR];
	unsigned char got[20], expect[20];

	memcpy(blank, hdr, OBJV2_HDR);
	memset(blank + 52, ' ', 40);
	SHA1(blank, OBJV2_HDR, got);
	if (parse40((char *)hdr + 52, expect) != 0)
		return -1;
	if (memcmp(got, expect, 20) != 0)
		return -1;
	return 0;
}

static int
header_read(int fd, unsigned char hdr[OBJV2_HDR])
{
	struct stat st;

	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR)
		return -1;
	if (read_full(fd, hdr, OBJV2_HDR, 0) != 0)
		return -1;
	return header_hash_ok(hdr);
}

static int
header_ok(int fd, unsigned char hdr[OBJV2_HDR])
{
	if (header_read(fd, hdr) != 0)
		return -1;
	if (hdr[0] != 'M' || hdr[1] != '2')
		return -1;
	if (hdr[2] != 2 || hdr[3] != 0)
		return -1;
	return 0;
}

void
stash_leafhash_init(struct stash_leafhash *st, int want_file)
{
	memset(st, 0, sizeof *st);
	SHA1_Init(&st->leaf);
	SHA1_Init(&st->root);
	if (want_file)
		SHA1_Init(&st->file);
	st->want_file = want_file ? 1 : 0;
}

static void
leaf_emit(struct stash_leafhash *st)
{
	unsigned char dig[20];

	SHA1_Final(dig, &st->leaf);
	SHA1_Update(&st->root, dig, 20);
	SHA1_Init(&st->leaf);
	st->fill = 0;
}

int
stash_leafhash_update(struct stash_leafhash *st, const void *p, size_t n)
{
	const unsigned char *u = p;

	if (st == NULL || st->finalized || st->bad)
		return -1;
	while (n > 0) {
		size_t room = (size_t)STASH_LEAF_BYTES - (size_t)st->fill;
		size_t take = n < room ? n : room;

		SHA1_Update(&st->leaf, u, take);
		if (st->want_file)
			SHA1_Update(&st->file, u, take);
		st->fill += take;
		st->total += take;
		u += take;
		n -= take;
		if (st->fill == STASH_LEAF_BYTES)
			leaf_emit(st);
	}
	return 0;
}

int
stash_leafhash_final(struct stash_leafhash *st, char root_hex[41],
    char file_hex[41])
{
	unsigned char dig[20];

	if (st == NULL || st->finalized || st->bad || root_hex == NULL)
		return -1;
	if (file_hex != NULL && !st->want_file)
		return -1;
	if (st->total > 0 && st->fill > 0)
		leaf_emit(st);
	SHA1_Final(dig, &st->root);
	hex40(dig, root_hex);
	if (file_hex != NULL) {
		SHA1_Final(dig, &st->file);
		hex40(dig, file_hex);
	}
	st->finalized = 1;
	return 0;
}

int
stash_leafhash_fd(int fd, off_t off, uint64_t len, char root_hex[41],
    char file_hex[41], void (*pace)(size_t))
{
	struct stash_leafhash st;
	unsigned char buf[65536];

	stash_leafhash_init(&st, file_hex != NULL);
	while (len > 0) {
		size_t want = sizeof buf;
		ssize_t n;

		if ((uint64_t)want > len)
			want = (size_t)len;
		n = pread(fd, buf, want, off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		if (pace != NULL)
			pace((size_t)n);
		if (stash_leafhash_update(&st, buf, (size_t)n) != 0)
			return -1;
		off += n;
		len -= (uint64_t)n;
	}
	return stash_leafhash_final(&st, root_hex, file_hex);
}

struct leaf_disk {
	char magic[4];
	uint32_t ctx_bytes;
	uint32_t bad;
	uint64_t fill;
	uint64_t total;
	unsigned char leaf[128];
	unsigned char root[128];
};

int
stash_leafhash_save(const struct stash_leafhash *st, int fd)
{
	struct leaf_disk d;
	unsigned char *p;
	size_t left;

	if (st == NULL || sizeof st->leaf > sizeof d.leaf)
		return -1;
	memset(&d, 0, sizeof d);
	memcpy(d.magic, "LH01", 4);
	d.ctx_bytes = (uint32_t)sizeof st->leaf;
	d.bad = st->bad ? 1 : 0;
	d.fill = st->fill;
	d.total = st->total;
	memcpy(d.leaf, &st->leaf, sizeof st->leaf);
	memcpy(d.root, &st->root, sizeof st->root);
	if (lseek(fd, 0, SEEK_SET) < 0)
		return -1;
	p = (unsigned char *)&d;
	left = sizeof d;
	while (left > 0) {
		ssize_t n = write(fd, p, left);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += n;
		left -= (size_t)n;
	}
	return 0;
}

int
stash_leafhash_load(struct stash_leafhash *st, int fd)
{
	struct leaf_disk d;
	unsigned char *p;
	size_t left, got;

	if (st == NULL)
		return -1;
	memset(&d, 0, sizeof d);
	if (lseek(fd, 0, SEEK_SET) < 0)
		return -1;
	p = (unsigned char *)&d;
	left = sizeof d;
	got = 0;
	while (left > 0) {
		ssize_t n = read(fd, p, left);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			break;
		p += n;
		left -= (size_t)n;
		got += (size_t)n;
	}
	if (got != sizeof d || memcmp(d.magic, "LH01", 4) != 0 ||
	    d.ctx_bytes != sizeof st->leaf)
		return -1;
	memset(st, 0, sizeof *st);
	SHA1_Init(&st->leaf);
	SHA1_Init(&st->root);
	memcpy(&st->leaf, d.leaf, sizeof st->leaf);
	memcpy(&st->root, d.root, sizeof st->root);
	st->fill = d.fill;
	st->total = d.total;
	st->bad = d.bad ? 1 : 0;
	return 0;
}

static uint64_t
env_u64(const char *name, uint64_t def)
{
	const char *e = getenv(name);
	char *end = NULL;
	unsigned long long v;

	if (e == NULL || e[0] == '\0')
		return def;
	v = strtoull(e, &end, 10);
	if (end == e)
		return def;
	return (uint64_t)v;
}

static uint64_t
mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void
stash_patrol_pace(size_t n)
{
	static __thread uint64_t next_ns;
	uint64_t bps, now, need, op;
	int iops;

	if (n == 0)
		return;
	bps = env_u64("OBJD_PATROL_BPS", 4194304);
	iops = (int)env_u64("OBJD_PATROL_IOPS", 64);
	need = 0;
	if (bps > 0)
		need = (uint64_t)n * 1000000000ull / bps;
	if (iops > 0) {
		op = 1000000000ull / (uint64_t)iops;
		if (op > need)
			need = op;
	}
	now = mono_ns();
	if (next_ns > now) {
		struct timespec ts;
		uint64_t d = next_ns - now;

		ts.tv_sec = (time_t)(d / 1000000000ull);
		ts.tv_nsec = (long)(d % 1000000000ull);
		nanosleep(&ts, NULL);
		now = mono_ns();
	}
	next_ns = now + need;
}

int
objv2_verify(int fd, uint64_t *rowid, char objhex[41], char hdrhex[41])
{
	unsigned char hdr[OBJV2_HDR];
	unsigned char got[20];
	struct stat st;
	char hex[41];

	if (header_read(fd, hdr) != 0)
		return -1;
	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR)
		return -1;
	if (hdr[0] == 'M' && hdr[1] == '3' && hdr[2] == 3 && hdr[3] == 0) {
		char root[41];

		if (stash_leafhash_fd(fd, OBJV2_HDR,
		    (uint64_t)st.st_size - OBJV2_HDR, root, NULL, NULL) != 0)
			return -1;
		if (memcmp(hdr + 12, root, 40) != 0)
			return -1;
	} else if (hdr[0] == 'M' && hdr[1] == '2' && hdr[2] == 2 &&
	    hdr[3] == 0) {
		if (sha_fd(fd, OBJV2_HDR, st.st_size, got) != 0)
			return -1;
		hex40(got, hex);
		if (memcmp(hdr + 12, hex, 40) != 0)
			return -1;
	} else
		return -1;
	if (rowid)
		*rowid = get_u64(hdr + 4);
	if (objhex) {
		memcpy(objhex, hdr + 12, 40);
		objhex[40] = '\0';
	}
	if (hdrhex) {
		memcpy(hdrhex, hdr + 52, 40);
		hdrhex[40] = '\0';
	}
	return 0;
}

int
objv2_seal(int fd, uint64_t rowid, const char *obj_hex)
{
	unsigned char hdr[OBJV2_HDR];
	unsigned char dig[20];
	char hex[41];
	struct stat st;

	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR)
		return -1;
	memset(hdr, ' ', OBJV2_HDR);
	hdr[0] = 'M';
	hdr[1] = '2';
	put_u16(hdr + 2, 2);
	put_u64(hdr + 4, rowid);
	if (obj_hex != NULL) {
		if (strlen(obj_hex) != 40)
			return -1;
		memcpy(hdr + 12, obj_hex, 40);
	} else {
		if (sha_fd(fd, OBJV2_HDR, st.st_size, dig) != 0)
			return -1;
		hex40(dig, hex);
		memcpy(hdr + 12, hex, 40);
	}
	SHA1(hdr, OBJV2_HDR, dig);
	hex40(dig, hex);
	memcpy(hdr + 52, hex, 40);
	if (write_full(fd, hdr, OBJV2_HDR, 0) != 0)
		return -1;
	if (fsync(fd) != 0 && errno != EINVAL)
		return -1;
	return 0;
}

int
objv3_seal(int fd, uint64_t rowid, const char *root_hex)
{
	unsigned char hdr[OBJV2_HDR];
	unsigned char dig[20];
	char hex[41];

	if (root_hex == NULL || strlen(root_hex) != 40)
		return -1;
	memset(hdr, ' ', OBJV2_HDR);
	hdr[0] = 'M';
	hdr[1] = '3';
	put_u16(hdr + 2, 3);
	put_u64(hdr + 4, rowid);
	memcpy(hdr + 12, root_hex, 40);
	SHA1(hdr, OBJV2_HDR, dig);
	hex40(dig, hex);
	memcpy(hdr + 52, hex, 40);
	if (write_full(fd, hdr, OBJV2_HDR, 0) != 0)
		return -1;
	if (fsync(fd) != 0 && errno != EINVAL)
		return -1;
	return 0;
}
