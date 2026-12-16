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
#include <string.h>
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
header_ok(int fd, unsigned char hdr[OBJV2_HDR])
{
	unsigned char blank[OBJV2_HDR];
	unsigned char got[20], expect[20];
	struct stat st;

	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR)
		return -1;
	if (read_full(fd, hdr, OBJV2_HDR, 0) != 0)
		return -1;
	if (hdr[0] != 'M' || hdr[1] != '2')
		return -1;
	if (hdr[2] != 2 || hdr[3] != 0)
		return -1;
	memcpy(blank, hdr, OBJV2_HDR);
	memset(blank + 52, ' ', 40);
	SHA1(blank, OBJV2_HDR, got);
	if (parse40((char *)hdr + 52, expect) != 0)
		return -1;
	if (memcmp(got, expect, 20) != 0)
		return -1;
	return 0;
}

int
objv2_verify(int fd, uint64_t *rowid, char objhex[41], char hdrhex[41])
{
	unsigned char hdr[OBJV2_HDR];
	unsigned char got[20];
	struct stat st;
	char hex[41];

	if (header_ok(fd, hdr) != 0)
		return -1;
	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR)
		return -1;
	if (sha_fd(fd, OBJV2_HDR, st.st_size, got) != 0)
		return -1;
	hex40(got, hex);
	if (memcmp(hdr + 12, hex, 40) != 0)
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
