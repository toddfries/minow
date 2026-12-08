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
 * libstash - AWS SigV4 verification using LibreSSL
 * ISC License
 *
 * String to sign is AWS4-HMAC-SHA256, X-Amz-Date, credential scope,
 * hex(SHA256(canonical request)). HMAC-SHA256 covers that ASCII string.
 * Keying uses the YYYYMMDD credential date only.
 */

#include "stash.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static const char empty_payload_hash[65] =
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static int hex_nibble(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_len) {
	size_t hex_len = strlen(hex);
	size_t i;
	if (hex_len != out_len * 2) return -1;
	for (i = 0; i < out_len; i++) {
		int hi = hex_nibble(hex[i * 2]);
		int lo = hex_nibble(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0) return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
			const uint8_t *data, size_t data_len,
			uint8_t out[SHA256_DIGEST_LENGTH]) {
	HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out, NULL);
}

static void sha256_bytes(const uint8_t *data, size_t len,
			 uint8_t out[SHA256_DIGEST_LENGTH]) {
	SHA256(data, len, out);
}

static int scope_token(const char *s) {
	size_t n, i;
	if (s == NULL) return 0;
	n = strlen(s);
	if (n == 0 || n > 64) return 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c <= 0x20 || c == '/' || c == '\\' || c == 0x7f) return 0;
	}
	return 1;
}

/* datetime is YYYYMMDDTHHMMSSZ. Date for the key is the first 8 chars. */
static int credential_date(const char *datetime, char out[9]) {
	int i;
	if (datetime == NULL) return -1;
	for (i = 0; i < 8; i++) {
		if (datetime[i] < '0' || datetime[i] > '9') return -1;
	}
	if (datetime[8] != 'T') return -1;
	for (i = 9; i < 15; i++) {
		if (datetime[i] < '0' || datetime[i] > '9') return -1;
	}
	if (datetime[15] != 'Z' || datetime[16] != '\0') return -1;
	memcpy(out, datetime, 8);
	out[8] = '\0';
	return 0;
}

static int sigv4_derive_key(const char *secret_key, const char *date,
			    const char *region, const char *service,
			    uint8_t out_key[SHA256_DIGEST_LENGTH]) {
	char ksecret[256];
	uint8_t kdate[SHA256_DIGEST_LENGTH];
	uint8_t kregion[SHA256_DIGEST_LENGTH];
	uint8_t kservice[SHA256_DIGEST_LENGTH];
	int n;

	if (secret_key == NULL || date == NULL) return -1;
	n = snprintf(ksecret, sizeof ksecret, "AWS4%s", secret_key);
	if (n < 0 || (size_t)n >= sizeof ksecret) return -1;

	hmac_sha256((const uint8_t *)ksecret, (size_t)n,
		    (const uint8_t *)date, strlen(date), kdate);
	hmac_sha256(kdate, SHA256_DIGEST_LENGTH,
		    (const uint8_t *)region, strlen(region), kregion);
	hmac_sha256(kregion, SHA256_DIGEST_LENGTH,
		    (const uint8_t *)service, strlen(service), kservice);
	hmac_sha256(kservice, SHA256_DIGEST_LENGTH,
		    (const uint8_t *)"aws4_request",
		    sizeof("aws4_request") - 1, out_key);

	explicit_bzero(ksecret, sizeof ksecret);
	explicit_bzero(kdate, sizeof kdate);
	explicit_bzero(kregion, sizeof kregion);
	explicit_bzero(kservice, sizeof kservice);
	return 0;
}

/* ASCII string-to-sign. out_len is the byte count, no trailing NUL. */
static int build_string_to_sign(const char *datetime, const char *scope,
				const char *canonical, size_t canonical_len,
				char *out, size_t out_cap, size_t *out_len) {
	uint8_t canon_hash[SHA256_DIGEST_LENGTH];
	char hex_hash[65];
	int i, n;

	sha256_bytes((const uint8_t *)canonical, canonical_len, canon_hash);
	for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		snprintf(hex_hash + i * 2, 3, "%02x", canon_hash[i]);
	}
	n = snprintf(out, out_cap, "AWS4-HMAC-SHA256\n%s\n%s\n%s",
		     datetime, scope, hex_hash);
	if (n < 0 || (size_t)n >= out_cap) return -1;
	*out_len = (size_t)n;
	return 0;
}

static int sigv4_verify_signature(const uint8_t *expected, const char *provided) {
	uint8_t provided_bin[SHA256_DIGEST_LENGTH];
	if (hex_decode(provided, provided_bin, SHA256_DIGEST_LENGTH) != 0)
		return 0;
	return CRYPTO_memcmp(expected, provided_bin, SHA256_DIGEST_LENGTH) == 0;
}

static int unreserved(unsigned char c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '_' ||
	       c == '.' || c == '~';
}

/* Percent-decode then encode once. '/' is not left literal; the path
 * walker inserts real slashes itself. Bare '%' is rejected.
 */
static int reencode(const char *in, size_t in_len, char *out, size_t cap) {
	static const char hex[] = "0123456789ABCDEF";
	size_t i, o = 0;

	for (i = 0; i < in_len; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c == '%') {
			int hi, lo;
			if (i + 2 >= in_len) return -1;
			hi = hex_nibble(in[i + 1]);
			lo = hex_nibble(in[i + 2]);
			if (hi < 0 || lo < 0) return -1;
			c = (unsigned char)((hi << 4) | lo);
			i += 2;
		}
		if (unreserved(c)) {
			if (o + 1 >= cap) return -1;
			out[o++] = (char)c;
		} else {
			if (o + 3 >= cap) return -1;
			out[o++] = '%';
			out[o++] = hex[c >> 4];
			out[o++] = hex[c & 0xf];
		}
	}
	if (o >= cap) return -1;
	out[o] = '\0';
	return (int)o;
}

static int canon_path(const char *path, char *out, size_t cap) {
	const char *p;
	size_t o = 0;

	if (path == NULL) return -1;
	if (path[0] == '\0') {
		if (cap < 2) return -1;
		out[0] = '/';
		out[1] = '\0';
		return 0;
	}
	if (path[0] != '/') return -1;
	p = path;
	while (*p) {
		char enc[4096];
		size_t el;
		const char *seg;
		if (*p == '/') {
			if (o + 1 >= cap) return -1;
			out[o++] = '/';
			p++;
			continue;
		}
		seg = p;
		while (*p && *p != '/') p++;
		if (reencode(seg, (size_t)(p - seg), enc, sizeof enc) < 0)
			return -1;
		el = strlen(enc);
		if (o + el >= cap) return -1;
		memcpy(out + o, enc, el);
		o += el;
	}
	if (o == 0) {
		if (cap < 2) return -1;
		out[0] = '/';
		out[1] = '\0';
		return 0;
	}
	out[o] = '\0';
	return 0;
}

#define QMAX 24

struct qpair {
	char name[256];
	char value[1024];
};

static int qcmp(const void *a, const void *b) {
	const struct qpair *pa = a;
	const struct qpair *pb = b;
	int c = strcmp(pa->name, pb->name);
	if (c != 0) return c;
	return strcmp(pa->value, pb->value);
}

/* '+' is not a space. A parameter with no '=' gets an empty value. */
static int canon_query(const char *query, char *out, size_t cap) {
	struct qpair items[QMAX];
	const char *p;
	int n = 0;
	size_t o = 0;
	int i;

	if (query == NULL || query[0] == '\0') {
		if (cap < 1) return -1;
		out[0] = '\0';
		return 0;
	}
	p = query;
	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seglen = amp ? (size_t)(amp - p) : strlen(p);
		const char *eq = NULL;
		const char *ns, *vs;
		size_t nl, vl, j;

		if (seglen == 0) {
			if (!amp) break;
			p = amp + 1;
			continue;
		}
		if (n >= QMAX) return -1;
		for (j = 0; j < seglen; j++) {
			if (p[j] == '=') {
				eq = p + j;
				break;
			}
		}
		if (eq) {
			ns = p;
			nl = (size_t)(eq - p);
			vs = eq + 1;
			vl = seglen - nl - 1;
		} else {
			ns = p;
			nl = seglen;
			vs = "";
			vl = 0;
		}
		if (reencode(ns, nl, items[n].name, sizeof items[n].name) < 0)
			return -1;
		if (reencode(vs, vl, items[n].value, sizeof items[n].value) < 0)
			return -1;
		n++;
		if (!amp) break;
		p = amp + 1;
	}
	qsort(items, (size_t)n, sizeof items[0], qcmp);
	for (i = 0; i < n; i++) {
		size_t nl = strlen(items[i].name);
		size_t vl = strlen(items[i].value);
		size_t need = nl + 1 + vl + (i + 1 < n ? 1 : 0);
		if (o + need >= cap) return -1;
		memcpy(out + o, items[i].name, nl);
		o += nl;
		out[o++] = '=';
		memcpy(out + o, items[i].value, vl);
		o += vl;
		if (i + 1 < n) out[o++] = '&';
	}
	out[o] = '\0';
	return 0;
}

static int trim_copy(const char *in, char *out, size_t cap) {
	size_t n;
	if (in == NULL) return -1;
	while (*in == ' ' || *in == '\t') in++;
	n = strlen(in);
	while (n > 0 && (in[n - 1] == ' ' || in[n - 1] == '\t')) n--;
	if (n + 1 > cap) return -1;
	memcpy(out, in, n);
	out[n] = '\0';
	return 0;
}

/* Trim ends and collapse internal space/tab runs to one space. */
static int trimall(const char *in, char *out, size_t cap) {
	size_t o = 0;
	int gap = 0;
	while (*in == ' ' || *in == '\t') in++;
	while (*in) {
		unsigned char c = (unsigned char)*in++;
		if (c == ' ' || c == '\t') {
			gap = 1;
			continue;
		}
		if (gap) {
			if (o + 1 >= cap) return -1;
			out[o++] = ' ';
			gap = 0;
		}
		if (o + 1 >= cap) return -1;
		out[o++] = (char)c;
	}
	out[o] = '\0';
	return 0;
}

static int blob_field(const char *blob, size_t len, size_t off,
		      const char **sp, size_t *np, size_t *next) {
	size_t i;
	if (off >= len) return 0;
	i = off;
	while (i < len && blob[i] != '\0') i++;
	if (i >= len) return -1;
	*sp = blob + off;
	*np = i - off;
	*next = i + 1;
	return 1;
}

static int name_eq(const char *a, size_t alen, const char *b) {
	size_t i, blen = strlen(b);
	if (alen != blen) return 0;
	for (i = 0; i < alen; i++) {
		unsigned char ca = (unsigned char)a[i];
		unsigned char cb = (unsigned char)b[i];
		if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
		if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
		if (ca != cb) return 0;
	}
	return 1;
}

static int header_value(const char *blob, size_t len, const char *name,
			char *out, size_t cap) {
	size_t off = 0;
	int found = 0;
	char raw[4096];

	while (off < len) {
		const char *n, *v;
		size_t nl, vl, nnext, vnext;
		int rc = blob_field(blob, len, off, &n, &nl, &nnext);
		if (rc == 0) break;
		if (rc < 0) return -1;
		if (nl == 0) break;
		off = nnext;
		rc = blob_field(blob, len, off, &v, &vl, &vnext);
		if (rc != 1) return -1;
		off = vnext;
		if (!name_eq(n, nl, name)) continue;
		if (vl >= sizeof raw) return -1;
		memcpy(raw, v, vl);
		raw[vl] = '\0';
		if (trimall(raw, out, cap) != 0) return -1;
		found = 1;
	}
	return found ? 0 : -1;
}

static int normalize_hash(const char *in, char out[65]) {
	char tmp[80];
	int i;
	if (in == NULL || in[0] == '\0') {
		memcpy(out, empty_payload_hash, 65);
		return 0;
	}
	if (trim_copy(in, tmp, sizeof tmp) != 0) return -1;
	if (strcmp(tmp, "UNSIGNED-PAYLOAD") == 0) {
		memcpy(out, tmp, sizeof "UNSIGNED-PAYLOAD");
		return 0;
	}
	/* aws-chunked streaming. The token is signed literally as the
	 * payload hash, so keep it as is. Signed streaming variants are
	 * accepted here so the signature verifies; storage then answers
	 * 400 NotImplemented for them. */
	if (strcmp(tmp, "STREAMING-UNSIGNED-PAYLOAD-TRAILER") == 0 ||
	    strcmp(tmp, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") == 0 ||
	    strcmp(tmp, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER") == 0) {
		memcpy(out, tmp, strlen(tmp) + 1);
		return 0;
	}
	if (strlen(tmp) != 64) return -1;
	for (i = 0; i < 64; i++) {
		unsigned char c = (unsigned char)tmp[i];
		if (c >= 'A' && c <= 'F')
			c = (unsigned char)(c - 'A' + 'a');
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return -1;
		out[i] = (char)c;
	}
	out[64] = '\0';
	return 0;
}

static int app(char *out, size_t cap, size_t *o, const char *s, size_t n) {
	if (*o + n + 1 > cap) return -1;
	if (n > 0) memcpy(out + *o, s, n);
	*o += n;
	out[*o] = '\0';
	return 0;
}

int stash_sigv4_check_payload_hash(const char *payload_hash, size_t body_len) {
	char hash[65];
	char tmp[80];

	/* Absent header: the canonical request then carries SHA256(""),
	 * so the signature vouches only for an empty body. A body that
	 * follows is not covered by it and put_fd has no digest to check
	 * it against, so refuse.
	 */
	if (payload_hash == NULL || payload_hash[0] == '\0')
		return body_len == 0 ? STASH_OK : STASH_ERR_SIGV4;
	if (trim_copy(payload_hash, tmp, sizeof tmp) != 0)
		return STASH_ERR_SIGV4;
	/* rclone streams the body and signs this token instead of a
	 * digest. There is nothing to compare. A real hex digest is
	 * still checked against the bytes in stash_put_fd. */
	if (strcmp(tmp, "UNSIGNED-PAYLOAD") == 0 ||
	    strncmp(tmp, "STREAMING-", 10) == 0)
		return STASH_OK;
	if (normalize_hash(tmp, hash) != 0)
		return STASH_ERR_SIGV4;
	if (body_len == 0) {
		if (CRYPTO_memcmp(hash, empty_payload_hash, 64) != 0)
			return STASH_ERR_SIGV4;
	}
	/* body_len > 0: object bytes are not here. The disk path hashes
	 * while it reads and calls stash_sigv4_payload_digest_match.
	 */
	return STASH_OK;
}

int stash_sigv4_payload_digest_match(const char *payload_hash,
				     const uint8_t *digest, size_t digest_len) {
	char expect[65];
	uint8_t got[SHA256_DIGEST_LENGTH];

	if (digest == NULL || digest_len != SHA256_DIGEST_LENGTH)
		return STASH_ERR_INVAL;
	if (normalize_hash(payload_hash, expect) != 0)
		return STASH_ERR_SIGV4;
	if (hex_decode(expect, got, SHA256_DIGEST_LENGTH) != 0)
		return STASH_ERR_SIGV4;
	if (CRYPTO_memcmp(got, digest, SHA256_DIGEST_LENGTH) != 0)
		return STASH_ERR_SIGV4;
	return STASH_OK;
}

int stash_sigv4_canonical(const char *method, const char *path,
			  const char *query, const char *header_blob,
			  size_t header_blob_len, const char *signed_headers,
			  const char *payload_hash, char *out, size_t out_cap,
			  size_t *out_len) {
	char uri[8192];
	char qbuf[8192];
	char hash[65];
	char sh[2048];
	const char *names[64];
	char *tok;
	int nnames = 0;
	size_t o = 0;
	int i;

	if (out_len) *out_len = 0;
	if (!method || !path || !signed_headers || !out || !out_len || out_cap < 2)
		return STASH_ERR_INVAL;
	if (!query) query = "";
	if (!header_blob) {
		header_blob = "";
		header_blob_len = 0;
	}
	if (method[0] == '\0' || strlen(method) > 16)
		return STASH_ERR_INVAL;
	for (const char *m = method; *m; m++) {
		if (*m < 'A' || *m > 'Z') return STASH_ERR_INVAL;
	}
	if (canon_path(path, uri, sizeof uri) != 0) return STASH_ERR_INVAL;
	if (canon_query(query, qbuf, sizeof qbuf) != 0) return STASH_ERR_INVAL;
	if (normalize_hash(payload_hash, hash) != 0) return STASH_ERR_SIGV4;

	if (strlen(signed_headers) == 0 || strlen(signed_headers) >= sizeof sh)
		return STASH_ERR_INVAL;
	memcpy(sh, signed_headers, strlen(signed_headers) + 1);
	tok = sh;
	while (*tok) {
		char *semi = strchr(tok, ';');
		if (semi) *semi = '\0';
		if (*tok == '\0') return STASH_ERR_INVAL;
		for (char *c = tok; *c; c++) {
			unsigned char ch = (unsigned char)*c;
			if (!((ch >= 'a' && ch <= 'z') ||
			      (ch >= '0' && ch <= '9') || ch == '-'))
				return STASH_ERR_INVAL;
		}
		if (nnames >= 64) return STASH_ERR_INVAL;
		if (nnames > 0 && strcmp(names[nnames - 1], tok) >= 0)
			return STASH_ERR_INVAL;
		names[nnames++] = tok;
		if (!semi) break;
		tok = semi + 1;
	}
	if (nnames == 0) return STASH_ERR_INVAL;

	if (app(out, out_cap, &o, method, strlen(method)) ||
	    app(out, out_cap, &o, "\n", 1) ||
	    app(out, out_cap, &o, uri, strlen(uri)) ||
	    app(out, out_cap, &o, "\n", 1) ||
	    app(out, out_cap, &o, qbuf, strlen(qbuf)) ||
	    app(out, out_cap, &o, "\n", 1))
		return STASH_ERR_NOMEM;

	for (i = 0; i < nnames; i++) {
		char val[4096];
		if (header_value(header_blob, header_blob_len, names[i],
				 val, sizeof val) != 0)
			return STASH_ERR_INVAL;
		if (app(out, out_cap, &o, names[i], strlen(names[i])) ||
		    app(out, out_cap, &o, ":", 1) ||
		    app(out, out_cap, &o, val, strlen(val)) ||
		    app(out, out_cap, &o, "\n", 1))
			return STASH_ERR_NOMEM;
	}
	/* CanonicalHeaders already ends in '\n'. The spec then inserts
	 * another newline before SignedHeaders. */
	if (app(out, out_cap, &o, "\n", 1) ||
	    app(out, out_cap, &o, signed_headers, strlen(signed_headers)) ||
	    app(out, out_cap, &o, "\n", 1) ||
	    app(out, out_cap, &o, hash, strlen(hash)))
		return STASH_ERR_NOMEM;
	*out_len = o;
	return STASH_OK;
}

int stash_sigv4_verify(const char *access_key, const char *secret_key,
		       const char *region, const char *service,
		       const char *datetime, const char *signed_headers,
		       const char *signature,
		       const char *canonical_request,
		       size_t canonical_len) {
	char date[9];
	char scope[160];
	char sts[512];
	uint8_t signing_key[SHA256_DIGEST_LENGTH];
	uint8_t expect[SHA256_DIGEST_LENGTH];
	size_t sts_len = 0;
	int sn, ok;

	(void)access_key;
	(void)signed_headers;

	if (!secret_key || !region || !service || !datetime || !signature ||
	    !canonical_request)
		return STASH_ERR_INVAL;
	if (canonical_len > 1024 * 1024)
		return STASH_ERR_INVAL;
	if (credential_date(datetime, date) != 0)
		return STASH_ERR_SIGV4;
	if (!scope_token(region) || !scope_token(service))
		return STASH_ERR_INVAL;
	if (sigv4_derive_key(secret_key, date, region, service, signing_key) != 0)
		return STASH_ERR_SIGV4;

	sn = snprintf(scope, sizeof scope, "%s/%s/%s/aws4_request",
		      date, region, service);
	if (sn < 0 || (size_t)sn >= sizeof scope) {
		explicit_bzero(signing_key, sizeof signing_key);
		return STASH_ERR_INVAL;
	}
	if (build_string_to_sign(datetime, scope, canonical_request,
				 canonical_len, sts, sizeof sts, &sts_len) != 0) {
		explicit_bzero(signing_key, sizeof signing_key);
		return STASH_ERR_SIGV4;
	}

	hmac_sha256(signing_key, SHA256_DIGEST_LENGTH,
		    (const uint8_t *)sts, sts_len, expect);
	explicit_bzero(signing_key, sizeof signing_key);
	explicit_bzero(sts, sizeof sts);

	ok = sigv4_verify_signature(expect, signature);
	explicit_bzero(expect, sizeof expect);
	return ok ? STASH_OK : STASH_ERR_SIGV4;
}
