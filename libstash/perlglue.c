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

static XS(xs_read_headers)
{
	dXSARGS;
	char *buf;
	int n;

	if (items != 1)
		croak("Usage: Stash::read_headers(fd)");
	buf = malloc(8192);
	if (buf == NULL)
		croak("out of memory");
	n = stash_read_http_headers((int)SvIV(ST(0)), buf, 8192);
	if (n < 0) {
		free(buf);
		XSRETURN_UNDEF;
	}
	ST(0) = sv_2mortal(newSVpvn(buf, (STRLEN)n));
	free(buf);
	XSRETURN(1);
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

	if (items != 4)
		croak("Usage: Stash::put(bucket, key, fd, size)");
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
	rc = stash_put_fd(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)), (int)SvIV(ST(2)),
	    &meta);
	if (rc == STASH_OK && meta.etag_len == 16)
		hex16(meta.etag, hex);
	else if (rc == STASH_OK)
		rc = STASH_ERR_IO;
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	XSRETURN(2);
}

static XS(xs_head)
{
	dXSARGS;
	struct stash_meta meta;
	char hex[33];
	int rc;

	if (items != 2)
		croak("Usage: Stash::head(bucket, key)");
	memset(&meta, 0, sizeof(meta));
	rc = stash_head(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)), &meta);
	if (rc != STASH_OK)
		XSRETURN_EMPTY;
	hex[0] = '\0';
	if (meta.etag_len == 16)
		hex16(meta.etag, hex);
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
	int rc;

	if (items < 2)
		croak("Usage: Stash::http_list(fd, bucket, prefix)");
	if (items >= 3 && SvOK(ST(2)))
		prefix = SvPV_nolen(ST(2));
	rc = stash_http_list((int)SvIV(ST(0)), SvPV_nolen(ST(1)), prefix);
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
	newXS("Stash::read_headers", xs_read_headers, __FILE__);
	newXS("Stash::put", xs_put, __FILE__);
	newXS("Stash::head", xs_head, __FILE__);
	newXS("Stash::get_sendfile", xs_get, __FILE__);
	newXS("Stash::delete_obj", xs_delete, __FILE__);
	newXS("Stash::http_header", xs_http_header, __FILE__);
	newXS("Stash::http_simple", xs_http_simple, __FILE__);
	newXS("Stash::http_list", xs_http_list, __FILE__);
	newXS("Stash::write_full", xs_write_full, __FILE__);
	XSRETURN_YES;
}
