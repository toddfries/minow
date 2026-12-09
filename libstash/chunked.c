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
 * libstash - HTTP/1.1 chunked transfer decoding and aws-chunked trailers.
 *
 * aws-cli 2.23+ (botocore) sends PutObject/UploadPart as:
 *   Transfer-Encoding: chunked
 *   Content-Encoding: aws-chunked
 *   x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER
 *   x-amz-trailer: x-amz-checksum-crc64nvme
 *   x-amz-decoded-content-length: <object bytes>
 * Body: hexsize CRLF data CRLF ... 0 CRLF trailer-header CRLF CRLF
 * The aws-chunked framing is the HTTP/1.1 chunked framing, so one decoder
 * handles both. Signed streaming puts ";chunk-signature=..." after the
 * size; that is reported as STASH_ERR_NOTIMPL.
 */

#include "stash.h"
#include "crc64_nvme.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <ctype.h>

#define BR_BUFSZ	65536
#define BR_LINE_MAX	1024	/* chunk-size line incl. extensions */
#define BR_TRAILER_MAX	8192	/* whole trailer section */

/* Trailer checksum algorithms. 0 means "not an x-amz-checksum-* header". */
enum {
	STASH_CK_CRC64NVME = 1,
	STASH_CK_CRC32,
	STASH_CK_CRC32C,
	STASH_CK_SHA1,
	STASH_CK_SHA256,
	STASH_CK_SHA512,
	STASH_CK_MD5,
	STASH_CK_UNSUPPORTED
};

struct stash_digest {
	SHA_CTX sha1;
	SHA256_CTX sha256;
	SHA512_CTX sha512;
	MD5_CTX md5;
	uint32_t crc32, crc32c;
	int finalized;
	unsigned char sha1_d[SHA_DIGEST_LENGTH];
	unsigned char sha256_d[SHA256_DIGEST_LENGTH];
	unsigned char sha512_d[SHA512_DIGEST_LENGTH];
	unsigned char md5_d[MD5_DIGEST_LENGTH];
};

void
stash_body_init(struct stash_body *b, int fd, int chunked)
{
	memset(b, 0, sizeof *b);
	b->fd = fd;
	b->chunked = chunked;
	b->state = chunked ? 0 : 5;
}

static int
br_fill(struct stash_body *b)
{
	ssize_t n;

	if (b->off < b->len)
		return 1;
	if (b->eof)
		return 0;
	for (;;) {
		n = read(b->fd, b->buf, sizeof b->buf);
		if (n < 0 && errno == EINTR)
			continue;
		break;
	}
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return -2;
		stash_conn_broken_set();
		return -1;
	}
	b->off = 0;
	b->len = (size_t)n;
	if (n == 0) {
		b->eof = 1;
		return 0;
	}
	return 1;
}

/* Next byte into *c. 1 ok, 0 EOF, -1 I/O error. */
static int
br_getc(struct stash_body *b, unsigned char *c)
{
	int r = br_fill(b);

	if (r <= 0)
		return r;		/* 0 EOF, -1 error, -2 EAGAIN */
	*c = b->buf[b->off++];
	return 1;
}

/* Read a CRLF-terminated line into b->line (without CRLF). A bare LF, a
 * line longer than BR_LINE_MAX, or EOF inside the line is malformed. */
static int
br_line(struct stash_body *b)
{
	unsigned char c;
	int r, cr = 0;

	if (!b->line_partial)
		b->line_len = 0;
	b->line_partial = 0;
	for (;;) {
		r = br_getc(b, &c);
		if (r == -2) {
			b->line_partial = 1;
			return STASH_ERR_AGAIN;
		}
		if (r <= 0)
			return STASH_ERR_BADCHUNK;	/* truncated */
		if (cr) {
			if (c != '\n')
				return STASH_ERR_BADCHUNK;
			b->line[b->line_len] = '\0';
			return STASH_OK;
		}
		if (c == '\r') {
			cr = 1;
			continue;
		}
		if (c == '\n')
			return STASH_ERR_BADCHUNK;
		if (b->line_len + 1 >= BR_LINE_MAX)
			return STASH_ERR_BADCHUNK;
		b->line[b->line_len++] = (char)c;
	}
}

static int
hexval(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* "<hex>[;ext...]" : parse size, detect chunk-signature. */
static int
parse_chunk_size(struct stash_body *b, uint64_t *size)
{
	const char *p = b->line;
	uint64_t v = 0;
	int digits = 0, d;

	while ((d = hexval((unsigned char)*p)) >= 0) {
		if (digits >= 16)
			return STASH_ERR_BADCHUNK;	/* overflow */
		v = (v << 4) | (uint64_t)d;
		digits++;
		p++;
	}
	if (digits == 0)
		return STASH_ERR_BADCHUNK;
	if (*p != '\0') {
		const char *e = p;

		while (*e == ' ' || *e == '\t')
			e++;
		if (*e != ';')
			return STASH_ERR_BADCHUNK;
		for (; *e != '\0'; e++) {
			if (strncasecmp(e, "chunk-signature", 15) == 0) {
				b->signed_chunks = 1;
				break;
			}
		}
	}
	*size = v;
	return STASH_OK;
}

/* states: 0 size line, 1 data, 2 CRLF after data, 3 trailers,
 * 4 chunked done, 5 identity, 6 identity done */
ssize_t
stash_body_read(struct stash_body *b, void *dst, size_t want)
{
	unsigned char *out = dst;
	size_t n = 0;
	int rc;

	if (b->err == STASH_ERR_AGAIN)
		b->err = STASH_OK;
	while (n < want) {
		switch (b->state) {
		case 0: {
			uint64_t sz;

			rc = br_line(b);
			if (rc == STASH_ERR_AGAIN) {
				if (n > 0)
					return (ssize_t)n;
				b->err = STASH_ERR_AGAIN;
				return -1;
			}
			if (rc != STASH_OK) {
				b->err = rc;
				return -1;
			}
			rc = parse_chunk_size(b, &sz);
			if (rc != STASH_OK) {
				b->err = rc;
				return -1;
			}
			if (b->signed_chunks) {
				snprintf(b->ck_detail, sizeof b->ck_detail,
				    "chunk-signature");
				b->err = STASH_ERR_NOTIMPL;
				return -1;
			}
			if (sz == 0) {
				b->state = 3;
			} else {
				if (b->have_expect &&
				    (b->total > b->expect_len ||
				    sz > b->expect_len - b->total)) {
					/* chunk bigger than the declared
					 * decoded length */
					b->err = STASH_ERR_BADCHUNK;
					return -1;
				}
				b->chunk_left = sz;
				b->state = 1;
			}
			break;
		}
		case 1: {
			size_t avail, take;
			int filled = br_fill(b);

			if (filled == -2) {
				if (n > 0)
					return (ssize_t)n;
				b->err = STASH_ERR_AGAIN;
				return -1;
			}
			if (filled <= 0) {
				b->err = STASH_ERR_BADCHUNK;	/* truncated */
				return -1;
			}
			avail = b->len - b->off;
			take = want - n;
			if ((uint64_t)take > b->chunk_left)
				take = (size_t)b->chunk_left;
			if (take > avail)
				take = avail;
			memcpy(out + n, b->buf + b->off, take);
			b->off += take;
			n += take;
			b->chunk_left -= take;
			b->total += take;
			if (b->chunk_left == 0)
				b->state = 2;
			break;
		}
		case 2: {
			unsigned char c;
			int g;

			if (!b->saw_cr) {
				g = br_getc(b, &c);
				if (g == -2) {
					if (n > 0)
						return (ssize_t)n;
					b->err = STASH_ERR_AGAIN;
					return -1;
				}
				if (g <= 0 || c != '\r') {
					b->err = STASH_ERR_BADCHUNK;
					return -1;
				}
				b->saw_cr = 1;
			}
			g = br_getc(b, &c);
			if (g == -2) {
				if (n > 0)
					return (ssize_t)n;
				b->err = STASH_ERR_AGAIN;
				return -1;
			}
			if (g <= 0 || c != '\n') {
				b->err = STASH_ERR_BADCHUNK;
				return -1;
			}
			b->saw_cr = 0;
			b->state = 0;
			break;
		}
		case 3: {
			/* trailer lines until an empty line */
			rc = br_line(b);
			if (rc == STASH_ERR_AGAIN) {
				if (n > 0)
					return (ssize_t)n;
				b->err = STASH_ERR_AGAIN;
				return -1;
			}
			if (rc != STASH_OK) {
				b->err = rc;
				return -1;
			}
			if (b->line_len == 0) {
				b->state = 4;
				break;
			}
			if (b->trailer_len + b->line_len + 2 > BR_TRAILER_MAX) {
				b->err = STASH_ERR_BADCHUNK;
				return -1;
			}
			memcpy(b->trailers + b->trailer_len, b->line, b->line_len);
			b->trailer_len += b->line_len;
			b->trailers[b->trailer_len++] = '\n';
			b->trailers[b->trailer_len] = '\0';
			break;
		}
		case 4:
			return (ssize_t)n;
		case 5: {
			size_t avail, take;

			if (b->have_expect && b->total >= b->expect_len) {
				b->state = 6;
				break;
			}
			{
				int filled = br_fill(b);

				if (filled == -2) {
					if (n > 0)
						return (ssize_t)n;
					b->err = STASH_ERR_AGAIN;
					return -1;
				}
				if (filled < 0) {
					b->err = STASH_ERR_IO;
					return -1;
				}
			}
			if (b->eof) {
				b->state = 6;
				break;
			}
			avail = b->len - b->off;
			take = want - n;
			if (b->have_expect &&
			    (uint64_t)take > b->expect_len - b->total)
				take = (size_t)(b->expect_len - b->total);
			if (take > avail)
				take = avail;
			memcpy(out + n, b->buf + b->off, take);
			b->off += take;
			n += take;
			b->total += take;
			break;
		}
		case 6:
			return (ssize_t)n;
		default:
			b->err = STASH_ERR_INVAL;
			return -1;
		}
	}
	return (ssize_t)n;
}

/* After the caller has consumed all decoded bytes (read returned 0):
 * finish framing checks. */
int
stash_body_finish(struct stash_body *b)
{
	if (b->err != STASH_OK)
		return b->err;
	if (b->chunked && b->state != 4)
		return STASH_ERR_BADCHUNK;
	if (b->have_expect && b->total != b->expect_len)
		return STASH_ERR_BADCHUNK;
	return STASH_OK;
}

/* ---- base64 ---- */

static const char b64tab[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void
b64_encode(const unsigned char *in, size_t n, char *out)
{
	size_t i, o = 0;

	for (i = 0; i < n; i += 3) {
		unsigned int v = (unsigned int)in[i] << 16;

		if (i + 1 < n)
			v |= (unsigned int)in[i + 1] << 8;
		if (i + 2 < n)
			v |= in[i + 2];
		out[o++] = b64tab[(v >> 18) & 63];
		out[o++] = b64tab[(v >> 12) & 63];
		out[o++] = (i + 1 < n) ? b64tab[(v >> 6) & 63] : '=';
		out[o++] = (i + 2 < n) ? b64tab[v & 63] : '=';
	}
	out[o] = '\0';
}

void
stash_crc64_b64(uint64_t crc, char out[13])
{
	unsigned char be[8];
	int i;

	for (i = 0; i < 8; i++)
		be[i] = (unsigned char)(crc >> (56 - 8 * i));
	b64_encode(be, 8, out);
}

/* ---- CRC32 (IEEE) and CRC32C (Castagnoli), bitwise ---- */

static uint32_t
crc32_generic(uint32_t crc, const unsigned char *p, size_t n, uint32_t poly)
{
	size_t i;
	int k;

	crc = ~crc;
	for (i = 0; i < n; i++) {
		crc ^= p[i];
		for (k = 0; k < 8; k++)
			crc = (crc >> 1) ^ (poly & (uint32_t)-(int32_t)(crc & 1));
	}
	return ~crc;
}

/* ---- upload digests for every decodable body ---- */

void
stash_digest_init(struct stash_digest *d)
{
	memset(d, 0, sizeof *d);
	SHA1_Init(&d->sha1);
	SHA256_Init(&d->sha256);
	SHA512_Init(&d->sha512);
	MD5_Init(&d->md5);
}

void
stash_digest_update(struct stash_digest *d, const void *p, size_t n)
{
	const unsigned char *u = p;

	SHA1_Update(&d->sha1, u, n);
	SHA256_Update(&d->sha256, u, n);
	SHA512_Update(&d->sha512, u, n);
	MD5_Update(&d->md5, u, n);
	d->crc32 = crc32_generic(d->crc32, u, n, 0xEDB88320U);
	d->crc32c = crc32_generic(d->crc32c, u, n, 0x82F63B78U);
}

void
stash_digest_final(struct stash_digest *d)
{
	if (d->finalized)
		return;
	SHA1_Final(d->sha1_d, &d->sha1);
	SHA256_Final(d->sha256_d, &d->sha256);
	SHA512_Final(d->sha512_d, &d->sha512);
	MD5_Final(d->md5_d, &d->md5);
	d->finalized = 1;
}

/* ---- trailer verification ---- */


struct stash_digest *
stash_digest_new(void)
{
	struct stash_digest *d = calloc(1, sizeof *d);

	if (d != NULL)
		stash_digest_init(d);
	return d;
}

void
stash_digest_free(struct stash_digest *d)
{
	free(d);
}

struct ck_alg {
	const char *name;	/* suffix of x-amz-checksum- */
	int alg;
	size_t raw_len;
};

static const struct ck_alg ck_algs[] = {
	{ "crc64nvme", STASH_CK_CRC64NVME, 8 },
	{ "crc32", STASH_CK_CRC32, 4 },
	{ "crc32c", STASH_CK_CRC32C, 4 },
	{ "sha1", STASH_CK_SHA1, 20 },
	{ "sha256", STASH_CK_SHA256, 32 },
	{ "sha512", STASH_CK_SHA512, 64 },
	{ "md5", STASH_CK_MD5, 16 },
	/* S3 also defines xxhash64, xxhash3, xxhash128. minow's stored
	 * XXH3-128 is not known to match S3's XXHASH128 encoding, so they
	 * are refused by name rather than compared. */
	{ NULL, 0, 0 }
};

static void
set_detail(char *detail, size_t cap, const char *s)
{
	if (detail != NULL && cap > 0)
		snprintf(detail, cap, "%s", s);
}

/* Classify "x-amz-checksum-<alg>". Returns alg, UNSUPPORTED for other
 * x-amz-checksum-* names, 0 if not a checksum header. suffix_out gets the
 * algorithm text as sent (for the error message). */
static int
classify(const char *name, size_t nlen, char *suffix_out, size_t cap)
{
	static const char pfx[] = "x-amz-checksum-";
	size_t plen = sizeof pfx - 1;
	int i;

	if (nlen <= plen || strncasecmp(name, pfx, plen) != 0)
		return 0;
	set_detail(suffix_out, cap, "");
	if (nlen - plen < cap) {
		memcpy(suffix_out, name + plen, nlen - plen);
		suffix_out[nlen - plen] = '\0';
	}
	for (i = 0; ck_algs[i].name != NULL; i++) {
		if (strlen(ck_algs[i].name) == nlen - plen &&
		    strncasecmp(name + plen, ck_algs[i].name, nlen - plen) == 0)
			return ck_algs[i].alg;
	}
	return STASH_CK_UNSUPPORTED;
}

static size_t
raw_len_of(int alg)
{
	int i;

	for (i = 0; ck_algs[i].name != NULL; i++)
		if (ck_algs[i].alg == alg)
			return ck_algs[i].raw_len;
	return 0;
}

static int
b64_decoded_len(const char *v)
{
	size_t n = strlen(v), pad = 0;

	if (n == 0 || n % 4 != 0)
		return -1;
	if (v[n - 1] == '=')
		pad++;
	if (n >= 2 && v[n - 2] == '=')
		pad++;
	return (int)(n / 4 * 3 - pad);
}

static int
b64_chars_ok(const char *v)
{
	size_t n = strlen(v), i;

	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)v[i];

		if (isalnum(c) || c == '+' || c == '/' || c == '=')
			continue;
		return 0;
	}
	return 1;
}

int
stash_trailer_verify(const struct stash_body *b, const char *trailer_decl,
    uint64_t crc64, const struct stash_digest *dg, char *detail,
    size_t detail_cap)
{
	const char *p = b->trailers;
	int found_alg = 0;
	char found_val[128];
	char name[64];

	set_detail(detail, detail_cap, "");
	found_val[0] = '\0';
	while (*p != '\0') {
		const char *nl = strchr(p, '\n');
		const char *colon;
		size_t llen = nl ? (size_t)(nl - p) : strlen(p);
		int alg;

		colon = memchr(p, ':', llen);
		if (colon == NULL)
			return STASH_ERR_BADCHUNK;
		alg = classify(p, (size_t)(colon - p), name, sizeof name);
		if (alg == STASH_CK_UNSUPPORTED) {
			set_detail(detail, detail_cap, name);
			return STASH_ERR_NOTIMPL;
		}
		if (alg != 0) {
			const char *v = colon + 1;
			size_t vlen;

			while (*v == ' ' || *v == '\t')
				v++;
			vlen = llen - (size_t)(v - p);
			while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
				vlen--;
			if (found_alg != 0)
				return STASH_ERR_BADCHUNK;	/* two checksums */
			if (vlen == 0 || vlen >= sizeof found_val)
				return STASH_ERR_BADCHUNK;
			memcpy(found_val, v, vlen);
			found_val[vlen] = '\0';
			found_alg = alg;
			set_detail(detail, detail_cap, name);
		} else if (strncasecmp(p, "x-amz-trailer-signature", 23) == 0 &&
		    (p[23] == ':')) {
			set_detail(detail, detail_cap, "x-amz-trailer-signature");
			return STASH_ERR_NOTIMPL;
		}
		/* other trailer headers are ignored */
		p = nl ? nl + 1 : p + llen;
	}

	/* x-amz-trailer request header names the trailer(s) to expect. */
	if (trailer_decl != NULL && trailer_decl[0] != '\0') {
		const char *q = trailer_decl;

		while (*q != '\0') {
			const char *comma = strchr(q, ',');
			size_t n = comma ? (size_t)(comma - q) : strlen(q);
			int alg;

			while (n > 0 && (*q == ' ' || *q == '\t')) {
				q++;
				n--;
			}
			while (n > 0 && (q[n - 1] == ' ' || q[n - 1] == '\t'))
				n--;
			alg = classify(q, n, name, sizeof name);
			if (alg == STASH_CK_UNSUPPORTED) {
				set_detail(detail, detail_cap, name);
				return STASH_ERR_NOTIMPL;
			}
			if (alg != 0 && found_alg == 0) {
				/* declared but not sent */
				set_detail(detail, detail_cap, name);
				return STASH_ERR_BADCHUNK;
			}
			if (alg != 0 && found_alg != alg) {
				set_detail(detail, detail_cap, name);
				return STASH_ERR_BADCHUNK;
			}
			q = comma ? comma + 1 : q + n;
		}
	}

	if (found_alg == 0)
		return STASH_OK;

	if (!b64_chars_ok(found_val) ||
	    b64_decoded_len(found_val) != (int)raw_len_of(found_alg)) {
		return STASH_ERR_BADCHUNK;
	}

	{
		char want[128];
		unsigned char be[8];
		uint32_t v32;
		int i;

		switch (found_alg) {
		case STASH_CK_CRC64NVME:
			stash_crc64_b64(crc64, want);
			break;
		case STASH_CK_CRC32:
		case STASH_CK_CRC32C:
			v32 = found_alg == STASH_CK_CRC32 ? dg->crc32 : dg->crc32c;
			for (i = 0; i < 4; i++)
				be[i] = (unsigned char)(v32 >> (24 - 8 * i));
			b64_encode(be, 4, want);
			break;
		case STASH_CK_SHA1:
			b64_encode(dg->sha1_d, SHA_DIGEST_LENGTH, want);
			break;
		case STASH_CK_SHA256:
			b64_encode(dg->sha256_d, SHA256_DIGEST_LENGTH, want);
			break;
		case STASH_CK_SHA512:
			b64_encode(dg->sha512_d, SHA512_DIGEST_LENGTH, want);
			break;
		case STASH_CK_MD5:
			b64_encode(dg->md5_d, MD5_DIGEST_LENGTH, want);
			break;
		default:
			return STASH_ERR_NOTIMPL;
		}
		if (strcmp(want, found_val) != 0)
			return STASH_ERR_BADDIGEST;
	}
	return STASH_OK;
}
