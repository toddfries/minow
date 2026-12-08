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
 * Perl entry points for libstash. Loaded with DynaLoader, not FFI.
 * Object bytes stay in the C buffer pool; these subs pass fds and headers.
 */

#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#include "stash.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void
hex16(const unsigned char *in, char *out)
{
	static const char hexd[] = "0123456789abcdef";
	int i;

	for (i = 0; i < 16; i++) {
		out[i * 2] = hexd[in[i] >> 4];
		out[i * 2 + 1] = hexd[in[i] & 0xf];
	}
	out[32] = '\0';
}

static XS(xs_ping)
{
	dXSARGS;
	(void)items;
	XSRETURN_IV(1);
}

static XS(xs_init)
{
	dXSARGS;
	int rc;

	if (items != 4)
		croak("Usage: Stash::init(dir, buf_size, pool_count, fsync)");
	rc = stash_init_args(SvPV_nolen(ST(0)), (size_t)SvUV(ST(1)),
	    (size_t)SvUV(ST(2)), (int)SvIV(ST(3)));
	XSRETURN_IV(rc);
}

static XS(xs_imsg_send)
{
	dXSARGS;
	STRLEN len = 0;
	const char *payload = "";
	int rc;

	if (items != 4)
		croak("Usage: Stash::imsg_send(sock, type, payload, fd)");
	if (SvOK(ST(2)))
		payload = SvPVbyte(ST(2), len);
	rc = stash_imsg_send((int)SvIV(ST(0)), (int)SvIV(ST(1)),
	    payload, (size_t)len, (int)SvIV(ST(3)));
	XSRETURN_IV(rc);
}

static XS(xs_imsg_recv)
{
	dXSARGS;
	unsigned char *payload;
	size_t paylen = 0;
	int type = 0, fd = -1, rc;

	if (items != 1)
		croak("Usage: Stash::imsg_recv(sock)");
	payload = malloc(STASH_IMSG_MAX);
	if (payload == NULL)
		croak("out of memory");
	rc = stash_imsg_recv((int)SvIV(ST(0)), &type, payload, STASH_IMSG_MAX,
	    &paylen, &fd);
	EXTEND(SP, 3);
	if (rc > 0) {
		ST(0) = sv_2mortal(newSViv(type));
		ST(1) = sv_2mortal(newSVpvn((char *)payload, paylen));
		ST(2) = sv_2mortal(newSViv(fd));
	} else if (rc == 0) {
		ST(0) = sv_2mortal(newSViv(-2));
		ST(1) = sv_2mortal(newSVpv("", 0));
		ST(2) = sv_2mortal(newSViv(-1));
	} else {
		ST(0) = sv_2mortal(newSViv(-1));
		ST(1) = sv_2mortal(newSVpv("", 0));
		ST(2) = sv_2mortal(newSViv(-1));
	}
	free(payload);
	XSRETURN(3);
}

static XS(xs_put)
{
	dXSARGS;
	struct stash_meta meta;
	char hex[33];
	const char *size_s;
	char *end = NULL;
	unsigned long long sz;
	int rc;

	const char *ph = NULL;

	if (items < 4 || items > 5)
		croak("Usage: Stash::put(bucket, key, fd, size, payload_hash=)");
	size_s = SvPV_nolen(ST(3));
	errno = 0;
	sz = strtoull(size_s, &end, 10);
	hex[0] = '\0';
	if (size_s[0] == '\0' || end == size_s || *end != '\0' || errno == ERANGE) {
		EXTEND(SP, 2);
		ST(0) = sv_2mortal(newSViv(STASH_ERR_INVAL));
		ST(1) = sv_2mortal(newSVpv("", 0));
		XSRETURN(2);
	}
	memset(&meta, 0, sizeof(meta));
	meta.size = (uint64_t)sz;
	meta.mtime = (uint64_t)time(NULL);
	if (items >= 5 && SvOK(ST(4)) && SvCUR(ST(4)) > 0)
		ph = SvPV_nolen(ST(4));
	rc = stash_put_fd(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)), (int)SvIV(ST(2)),
	    &meta, ph);
	if (rc == STASH_OK && meta.etag_len == 16)
		hex16(meta.etag, hex);
	else if (rc == STASH_OK)
		rc = STASH_ERR_IO;
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	XSRETURN(2);
}

/* Streaming-aware PUT / UploadPart.
 * Stash::put_body(bucket, key, fd, size, payload_hash, chunked, len_known,
 *                 trailer_decl) -> (rc, etag_hex, crc64nvme_b64)
 * Stash::mpu_part_body(bucket, key, upload, part, fd, size, payload_hash,
 *                 chunked, len_known, trailer_decl) -> same
 * size is Content-Length, or x-amz-decoded-content-length when chunked;
 * len_known = 0 means the decoded length was not declared. */
static int
stream_args(struct stash_body *b, int fd, int chunked, int len_known,
    uint64_t size, const char *trailer_decl)
{
	stash_body_init(b, fd, chunked);
	b->have_expect = len_known;
	b->expect_len = size;
	b->trailer_decl = trailer_decl;
	return 0;
}

static int
parse_size(SV *sv, unsigned long long *out)
{
	const char *s = SvPV_nolen(sv);
	char *end = NULL;

	errno = 0;
	*out = strtoull(s, &end, 10);
	return (s[0] == '\0' || end == s || *end != '\0' || errno == ERANGE)
	    ? -1 : 0;
}

static XS(xs_put_body)
{
	dXSARGS;
	struct stash_meta meta;
	struct stash_body body;
	char hex[33], crc[13];
	unsigned long long sz;
	const char *ph = NULL, *decl = NULL;
	int rc;

	if (items != 8)
		croak("Usage: Stash::put_body(bucket, key, fd, size, payload_hash, "
		    "chunked, len_known, trailer_decl)");
	hex[0] = '\0';
	crc[0] = '\0';
	if (parse_size(ST(3), &sz) != 0) {
		EXTEND(SP, 4);
		ST(0) = sv_2mortal(newSViv(STASH_ERR_INVAL));
		ST(1) = sv_2mortal(newSVpv("", 0));
		ST(2) = sv_2mortal(newSVpv("", 0));
		ST(3) = sv_2mortal(newSVpv("", 0));
		XSRETURN(4);
	}
	memset(&meta, 0, sizeof meta);
	meta.size = (uint64_t)sz;
	meta.mtime = (uint64_t)time(NULL);
	if (SvOK(ST(4)) && SvCUR(ST(4)) > 0)
		ph = SvPV_nolen(ST(4));
	if (SvOK(ST(7)) && SvCUR(ST(7)) > 0)
		decl = SvPV_nolen(ST(7));
	stream_args(&body, (int)SvIV(ST(2)), SvTRUE(ST(5)), SvTRUE(ST(6)),
	    (uint64_t)sz, decl);
	rc = stash_put_body(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    (int)SvIV(ST(2)), &meta, ph, &body, crc, sizeof crc);
	if (rc == STASH_OK && meta.etag_len == 16)
		hex16(meta.etag, hex);
	else if (rc == STASH_OK)
		rc = STASH_ERR_IO;
	EXTEND(SP, 4);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	ST(2) = sv_2mortal(newSVpv(rc == STASH_OK ? crc : "", 0));
	ST(3) = sv_2mortal(newSVpv(body.ck_detail, 0));
	XSRETURN(4);
}

static XS(xs_mpu_part_body)
{
	dXSARGS;
	struct stash_meta meta;
	struct stash_body body;
	char hex[33], crc[13];
	unsigned long long sz;
	const char *ph = NULL, *decl = NULL;
	int rc;

	if (items != 10)
		croak("Usage: Stash::mpu_part_body(bucket, key, upload, part, fd, "
		    "size, payload_hash, chunked, len_known, trailer_decl)");
	hex[0] = '\0';
	crc[0] = '\0';
	if (parse_size(ST(5), &sz) != 0)
		sz = 0;
	memset(&meta, 0, sizeof meta);
	meta.size = (uint64_t)sz;
	if (SvOK(ST(6)) && SvCUR(ST(6)) > 0)
		ph = SvPV_nolen(ST(6));
	if (SvOK(ST(9)) && SvCUR(ST(9)) > 0)
		decl = SvPV_nolen(ST(9));
	stream_args(&body, (int)SvIV(ST(4)), SvTRUE(ST(7)), SvTRUE(ST(8)),
	    (uint64_t)sz, decl);
	rc = stash_multipart_put_part_body(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), (int)SvIV(ST(3)), (int)SvIV(ST(4)), &meta, ph,
	    hex, &body, crc, sizeof crc);
	EXTEND(SP, 4);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	ST(2) = sv_2mortal(newSVpv(rc == STASH_OK ? crc : "", 0));
	ST(3) = sv_2mortal(newSVpv(body.ck_detail, 0));
	XSRETURN(4);
}

static XS(xs_head)
{
	dXSARGS;
	struct stash_meta meta;
	char hex[40];
	int rc;

	if (items != 2)
		croak("Usage: Stash::head(bucket, key)");
	memset(&meta, 0, sizeof(meta));
	rc = stash_head(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)), &meta);
	if (rc != STASH_OK)
		XSRETURN_EMPTY;
	hex[0] = '\0';
	if (meta.etag_len == 16) {
		hex16(meta.etag, hex);
	} else if (meta.etag_len == 18) {
		/* multipart: 16 digest bytes + part count (uint16 LE) */
		size_t hl;

		hex16(meta.etag, hex);
		hl = strlen(hex);
		snprintf(hex + hl, sizeof hex - hl, "-%u",
		    (unsigned)meta.etag[16] | ((unsigned)meta.etag[17] << 8));
	}
	EXTEND(SP, 3);
	ST(0) = sv_2mortal(newSVuv((UV)meta.size));
	ST(1) = sv_2mortal(newSVuv((UV)meta.mtime));
	ST(2) = sv_2mortal(newSVpv(hex, 0));
	XSRETURN(3);
}

static XS(xs_get)
{
	dXSARGS;
	int rc;

	if (items != 5)
		croak("Usage: Stash::get_sendfile(fd, bucket, key, offset, len)");
	rc = stash_get_sendfile((int)SvIV(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), (off_t)SvUV(ST(3)), (size_t)SvUV(ST(4)));
	XSRETURN_IV(rc);
}

static XS(xs_delete)
{
	dXSARGS;
	int rc;

	if (items != 2)
		croak("Usage: Stash::delete_obj(bucket, key)");
	rc = stash_delete(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)));
	XSRETURN_IV(rc);
}

static XS(xs_http_header)
{
	dXSARGS;
	const char *extra = "";
	int rc;

	if (items < 4)
		croak("Usage: Stash::http_header(fd, status, reason, len, extra)");
	if (items >= 5 && SvOK(ST(4)))
		extra = SvPV_nolen(ST(4));
	rc = stash_http_header((int)SvIV(ST(0)), (int)SvIV(ST(1)),
	    SvPV_nolen(ST(2)), (uint64_t)SvUV(ST(3)), extra);
	XSRETURN_IV(rc);
}

static XS(xs_http_simple)
{
	dXSARGS;
	STRLEN blen = 0;
	const char *extra = "";
	const char *body = "";
	int rc;

	if (items < 3)
		croak("Usage: Stash::http_simple(fd, status, reason, extra, body)");
	if (items >= 4 && SvOK(ST(3)))
		extra = SvPV_nolen(ST(3));
	if (items >= 5 && SvOK(ST(4)))
		body = SvPVbyte(ST(4), blen);
	rc = stash_http_simple((int)SvIV(ST(0)), (int)SvIV(ST(1)),
	    SvPV_nolen(ST(2)), extra, body, (size_t)blen);
	XSRETURN_IV(rc);
}

static XS(xs_http_list)
{
	dXSARGS;
	const char *prefix = "";
	const char *delim = "";
	const char *token = "";
	const char *encoding = "";
	int max_keys = 1000;
	int version = 2;
	int rc;

	if (items < 2)
		croak("Usage: Stash::http_list(fd, bucket, prefix, delim, max, "
		    "token[, version[, encoding]])");
	if (items >= 3 && SvOK(ST(2)))
		prefix = SvPV_nolen(ST(2));
	if (items >= 4 && SvOK(ST(3)))
		delim = SvPV_nolen(ST(3));
	if (items >= 5 && SvOK(ST(4)))
		max_keys = (int)SvIV(ST(4));
	if (items >= 6 && SvOK(ST(5)))
		token = SvPV_nolen(ST(5));
	if (items >= 7 && SvOK(ST(6)))
		version = (int)SvIV(ST(6)) == 1 ? 1 : 2;
	if (items >= 8 && SvOK(ST(7)))
		encoding = SvPV_nolen(ST(7));
	rc = stash_http_list_v((int)SvIV(ST(0)), SvPV_nolen(ST(1)), prefix,
	    delim, max_keys, token, version, encoding);
	XSRETURN_IV(rc);
}

static XS(xs_mpu_init)
{
	dXSARGS;
	char *id = NULL;
	int rc;

	if (items != 2)
		croak("Usage: Stash::mpu_init(bucket, key)");
	rc = stash_multipart_init(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)), &id);
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(id ? id : "", 0));
	free(id);
	XSRETURN(2);
}

static XS(xs_mpu_part)
{
	dXSARGS;
	struct stash_meta meta;
	int rc;

	const char *ph = NULL;
	char hex[33];

	hex[0] = '\0';
	if (items < 6 || items > 7)
		croak("Usage: Stash::mpu_part(bucket, key, upload, part, fd, size, payload_hash=)");
	memset(&meta, 0, sizeof(meta));
	meta.size = (uint64_t)strtoull(SvPV_nolen(ST(5)), NULL, 10);
	if (items >= 7 && SvOK(ST(6)) && SvCUR(ST(6)) > 0)
		ph = SvPV_nolen(ST(6));
	rc = stash_multipart_put_part(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), (int)SvIV(ST(3)), (int)SvIV(ST(4)), &meta, ph,
	    hex);
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	XSRETURN(2);
}

static XS(xs_mpu_complete)
{
	dXSARGS;
	const char *ph = NULL;
	int rc;

	if (items < 5 || items > 6)
		croak("Usage: Stash::mpu_complete(bucket, key, upload, fd, size, payload_hash=)");
	if (items >= 6 && SvOK(ST(5)) && SvCUR(ST(5)) > 0)
		ph = SvPV_nolen(ST(5));
	rc = stash_multipart_complete_fd(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), (int)SvIV(ST(3)),
	    (size_t)strtoull(SvPV_nolen(ST(4)), NULL, 10), ph);
	XSRETURN_IV(rc);
}

static XS(xs_mpu_abort)
{
	dXSARGS;
	int rc;

	if (items != 3)
		croak("Usage: Stash::mpu_abort(bucket, key, upload)");
	rc = stash_multipart_abort(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)));
	XSRETURN_IV(rc);
}

static XS(xs_mkbucket)
{
	dXSARGS;
	int rc;

	if (items != 1)
		croak("Usage: Stash::mkbucket(bucket)");
	rc = stash_mkbucket(SvPV_nolen(ST(0)));
	XSRETURN_IV(rc);
}

static XS(xs_rmbucket)
{
	dXSARGS;
	int rc;

	if (items != 1)
		croak("Usage: Stash::rmbucket(bucket)");
	rc = stash_rmbucket(SvPV_nolen(ST(0)));
	XSRETURN_IV(rc);
}

/* Stash::set_title(prog, role): process title "prog: role".
 * OpenBSD: setprogname(prog) then setproctitle("%s", role), which ps
 * shows as "prog: role". Assigning $0 there would show "perl: ...".
 * Other systems: set Perl's $0 to "prog: role" (Linux ps/pgrep -f read
 * the rewritten argv). */
static XS(xs_set_title)
{
	dXSARGS;
	const char *prog, *role;
#ifndef __OpenBSD__
	char title[128];
	int n;
#endif

	if (items != 2)
		croak("Usage: Stash::set_title(prog, role)");
	prog = SvPV_nolen(ST(0));
	role = SvPV_nolen(ST(1));
#ifdef __OpenBSD__
	setprogname(prog);
	setproctitle("%s", role);
#else
	{
		SV *zero = get_sv("0", GV_ADD);

		n = snprintf(title, sizeof title, "%s: %s", prog, role);
		if (n < 0 || (size_t)n >= sizeof title)
			XSRETURN_IV(-1);
		sv_setpv(zero, title);
		SvSETMAGIC(zero);
	}
#endif
	XSRETURN_IV(0);
}

static XS(xs_pledge)
{
	dXSARGS;
	int rc;

	if (items != 1)
		croak("Usage: Stash::pledge(promises)");
	rc = stash_pledge(SvPV_nolen(ST(0)));
	XSRETURN_IV(rc);
}

static XS(xs_unveil)
{
	dXSARGS;
	const char *path = NULL;
	const char *perms = NULL;
	int rc;

	if (items >= 1 && SvOK(ST(0)))
		path = SvPV_nolen(ST(0));
	if (items >= 2 && SvOK(ST(1)))
		perms = SvPV_nolen(ST(1));
	rc = stash_unveil(path, perms);
	XSRETURN_IV(rc);
}

static XS(xs_write_full)
{
	dXSARGS;
	STRLEN len = 0;
	const char *buf = "";
	int rc;

	if (items != 2)
		croak("Usage: Stash::write_full(fd, bytes)");
	if (SvOK(ST(1)))
		buf = SvPVbyte(ST(1), len);
	rc = stash_write_full((int)SvIV(ST(0)), buf, (size_t)len);
	XSRETURN_IV(rc);
}

XS(boot_Stash)
{
	dXSARGS;
	(void)items;
	newXS("Stash::ping", xs_ping, __FILE__);
	newXS("Stash::init", xs_init, __FILE__);
	newXS("Stash::imsg_send", xs_imsg_send, __FILE__);
	newXS("Stash::imsg_recv", xs_imsg_recv, __FILE__);
	newXS("Stash::put", xs_put, __FILE__);
	newXS("Stash::put_body", xs_put_body, __FILE__);
	newXS("Stash::mpu_part_body", xs_mpu_part_body, __FILE__);
	newXS("Stash::head", xs_head, __FILE__);
	newXS("Stash::get_sendfile", xs_get, __FILE__);
	newXS("Stash::delete_obj", xs_delete, __FILE__);
	newXS("Stash::http_header", xs_http_header, __FILE__);
	newXS("Stash::http_simple", xs_http_simple, __FILE__);
	newXS("Stash::http_list", xs_http_list, __FILE__);
	newXS("Stash::mkbucket", xs_mkbucket, __FILE__);
	newXS("Stash::rmbucket", xs_rmbucket, __FILE__);
	newXS("Stash::mpu_init", xs_mpu_init, __FILE__);
	newXS("Stash::mpu_part", xs_mpu_part, __FILE__);
	newXS("Stash::mpu_complete", xs_mpu_complete, __FILE__);
	newXS("Stash::mpu_abort", xs_mpu_abort, __FILE__);
	newXS("Stash::write_full", xs_write_full, __FILE__);
	newXS("Stash::set_title", xs_set_title, __FILE__);
	newXS("Stash::pledge", xs_pledge, __FILE__);
	newXS("Stash::unveil", xs_unveil, __FILE__);
	XSRETURN_YES;
}
