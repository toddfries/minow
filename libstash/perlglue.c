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
#include "globaldb.h"

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/uio.h>
#include <stdint.h>
#include <unistd.h>
#ifdef __OpenBSD__
#include <imsg.h>
#else
#include "compat/imsg.h"
#endif

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <syslog.h>
#include <fcntl.h>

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

static XS(xs_global_open)
{
	dXSARGS;
	const uint8_t *key;
	STRLEN klen;
	int rc;

	if (items != 2)
		croak("Usage: Stash::global_open(path, master_key)");
	key = (const uint8_t *)SvPVbyte(ST(1), klen);
	if (klen != 32) {
		explicit_bzero((void *)key, klen);
		croak("Stash::global_open: master key must be 32 bytes");
	}
	rc = global_open(SvPV_nolen(ST(0)), key);
	explicit_bzero((void *)key, klen);
	XSRETURN_IV(rc);
}

static XS(xs_global_import)
{
	dXSARGS;
	int rc;

	if (items != 2)
		croak("Usage: Stash::global_import(ak, sk)");
	rc = global_import(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)));
	XSRETURN_IV(rc);
}

static XS(xs_global_secret)
{
	dXSARGS;
	char buf[512];
	int rc;

	if (items != 1)
		croak("Usage: Stash::global_secret(ak)");
	rc = global_secret(SvPV_nolen(ST(0)), buf, sizeof buf);
	if (rc != 0) {
		explicit_bzero(buf, sizeof buf);
		XSRETURN_UNDEF;
	}
	ST(0) = sv_2mortal(newSVpv(buf, 0));
	explicit_bzero(buf, sizeof buf);
	XSRETURN(1);
}

static XS(xs_place)
{
	dXSARGS;
	const char *rel = "";

	if (items != 1)
		croak("Usage: Stash::place(rel)");
	if (SvOK(ST(0)))
		rel = SvPV_nolen(ST(0));
	stash_place_set(rel);
	XSRETURN_EMPTY;
}

static XS(xs_global_place)
{
	dXSARGS;
	char rel[80];
	int rc;

	if (items != 1)
		croak("Usage: Stash::global_place(bucket)");
	rc = global_place(SvPV_nolen(ST(0)), rel, sizeof rel);
	if (rc != 0)
		XSRETURN_UNDEF;
	ST(0) = sv_2mortal(newSVpv(rel, 0));
	XSRETURN(1);
}

static XS(xs_global_permit)
{
	dXSARGS;
	int rc;

	if (items != 3)
		croak("Usage: Stash::global_permit(ak, bucket, method)");
	rc = global_permit(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)));
	XSRETURN_IV(rc);
}

static XS(xs_global_ctl)
{
	dXSARGS;
	STRLEN n;
	const char *cmd;
	char out[4096];

	if (items != 1)
		croak("Usage: Stash::global_ctl(cmd)");
	cmd = SvPVbyte(ST(0), n);
	if (global_ctl(cmd, n, out, sizeof out) != 0)
		XSRETURN_UNDEF;
	/* The command buffer may hold a secret. The caller wipes it. */
	ST(0) = sv_2mortal(newSVpv(out, 0));
	XSRETURN(1);
}

static XS(xs_wipe)
{
	dXSARGS;
	SV *sv;
	STRLEN n;
	char *p;

	if (items != 1)
		croak("Usage: Stash::wipe(sv)");
	sv = ST(0);
	if (SvPOK(sv)) {
		p = SvPV(sv, n);
		if (p != NULL && n > 0)
			explicit_bzero(p, n);
		sv_setpvn(sv, "", 0);
	}
	XSRETURN_EMPTY;
}

static XS(xs_patrol_totals)
{
	dXSARGS;
	uint64_t files = 0, bytes = 0;

	(void)items;
	stash_patrol_totals(&files, &bytes);
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSVuv(files));
	ST(1) = sv_2mortal(newSVuv(bytes));
	XSRETURN(2);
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

/*
 * Stash::Imsg - thin wrappers of imsg(3): imsgbuf_init, imsg_compose,
 * imsgbuf_flush, imsgbuf_read, imsgbuf_get, imsgbuf_allow_fdpass.
 * OpenBSD links libutil (-lutil). Other systems build the vendored
 * OpenBSD imsg in compat/ (ISC), same API.
 *
 * The object is a blessed ref to an IV holding the struct imsgbuf
 * pointer (sv_setref_pv). Every method checks SvIOK and recovers the
 * pointer with INT2PTR; DESTROY runs imsgbuf_clear and frees it.
 */
static struct imsgbuf *
imsg_self(pTHX_ SV *self, const char *meth)
{
	SV *iv;

	if (!SvROK(self))
		croak("Stash::Imsg::%s: not an object", meth);
	iv = SvRV(self);
	if (!SvIOK(iv))
		croak("Stash::Imsg::%s: object is not an IV pointer", meth);
	return INT2PTR(struct imsgbuf *, SvIV(iv));
}

/* Stash::Imsg->new(fd): init, cap at STASH_IMSG_MAX, allow fd passing. */
static XS(xs_imsg_new)
{
	dXSARGS;
	struct imsgbuf *ib;
	const char *class;
	SV *obj;

	if (items != 2)
		croak("Usage: Stash::Imsg->new(fd)");
	class = SvPV_nolen(ST(0));
	ib = calloc(1, sizeof(*ib));
	if (ib == NULL)
		croak("Stash::Imsg::new: out of memory");
	if (imsgbuf_init(ib, (int)SvIV(ST(1))) == -1) {
		free(ib);
		XSRETURN_UNDEF;
	}
	if (imsgbuf_set_maxsize(ib, STASH_IMSG_MAX) == -1) {
		imsgbuf_clear(ib);
		free(ib);
		XSRETURN_UNDEF;
	}
	imsgbuf_allow_fdpass(ib);
	obj = sv_newmortal();
	sv_setref_pv(obj, class, (void *)ib);
	ST(0) = obj;
	XSRETURN(1);
}

/* $ib->compose(type, data, fd): fd -1 for none. The fd is dup'd first
 * because imsg_compose takes ownership (closes it once sent); the
 * caller keeps its own. Returns 1 on success, -1 on error. */
static XS(xs_imsg_compose)
{
	dXSARGS;
	struct imsgbuf *ib;
	const char *data = "";
	STRLEN len = 0;
	int fd = -1, dfd = -1, rc;
	uint32_t type;

	if (items < 3 || items > 4)
		croak("Usage: $ib->compose(type, data[, fd])");
	ib = imsg_self(aTHX_ ST(0), "compose");
	type = (uint32_t)SvUV(ST(1));
	if (SvOK(ST(2)))
		data = SvPVbyte(ST(2), len);
	if (items == 4 && SvOK(ST(3)))
		fd = (int)SvIV(ST(3));
	if (type < 1)
		XSRETURN_IV(-1);
	if (fd >= 0) {
		dfd = dup(fd);
		if (dfd == -1)
			XSRETURN_IV(-1);
	}
	rc = imsg_compose(ib, type, 0, 0, dfd, data, (size_t)len);
	if (rc != 1) {
		if (dfd >= 0)
			close(dfd);
		XSRETURN_IV(-1);
	}
	XSRETURN_IV(1);
}

/* $ib->flush: 0 when everything queued is written, -1 on error. */
static XS(xs_imsg_flush)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: $ib->flush");
	XSRETURN_IV(imsgbuf_flush(imsg_self(aTHX_ ST(0), "flush")));
}

/* $ib->write: one non-blocking write attempt of what is queued.
 * 0 written or would block (retry when writable), -1 error. */
static XS(xs_imsg_write)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: $ib->write");
	XSRETURN_IV(imsgbuf_write(imsg_self(aTHX_ ST(0), "write")));
}

/* $ib->queuelen: messages composed but not yet written. */
static XS(xs_imsg_queuelen)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: $ib->queuelen");
	XSRETURN_IV((IV)imsgbuf_queuelen(imsg_self(aTHX_ ST(0), "queuelen")));
}

/* Syslog sink for the log child in daemon mode.
 * Stash::syslog_open(ident): openlog(3). On OpenBSD, libc sends with
 * sendsyslog(2), which the "stdio" pledge allows; no socket is opened.
 * Stash::syslog_send(pri, line): pri "err", "warning" or "info",
 * facility daemon. Stash::syslog_close(). */
static XS(xs_syslog_open)
{
	dXSARGS;
	const char *ident = "objd";

	if (items > 1)
		croak("Usage: Stash::syslog_open([ident])");
	if (items == 1 && SvOK(ST(0)))
		ident = SvPV_nolen(ST(0));
	openlog(ident, LOG_PID | LOG_NDELAY, LOG_DAEMON);
	XSRETURN_IV(0);
}

static XS(xs_syslog_send)
{
	dXSARGS;
	const char *pri = "info", *line = "";
	int p = LOG_INFO;

	if (items != 2)
		croak("Usage: Stash::syslog_send(pri, line)");
	if (SvOK(ST(0)))
		pri = SvPV_nolen(ST(0));
	if (SvOK(ST(1)))
		line = SvPV_nolen(ST(1));
	if (strcmp(pri, "err") == 0)
		p = LOG_ERR;
	else if (strcmp(pri, "warning") == 0)
		p = LOG_WARNING;
	syslog(p, "%s", line);
	XSRETURN_IV(0);
}

static XS(xs_syslog_close)
{
	dXSARGS;

	if (items != 0)
		croak("Usage: Stash::syslog_close()");
	closelog();
	XSRETURN_EMPTY;
}

/* Stash::set_nonblock(fd): O_NONBLOCK on fd. 0 or -1. */
static XS(xs_set_nonblock)
{
	dXSARGS;
	int fd, fl;

	if (items != 1)
		croak("Usage: Stash::set_nonblock(fd)");
	fd = (int)SvIV(ST(0));
	fl = fcntl(fd, F_GETFL, 0);
	if (fd < 0 || fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
		XSRETURN_IV(-1);
	XSRETURN_IV(0);
}

/* Stash::dup2(old, new): dup2. 0 or -1. */
static XS(xs_dup2)
{
	dXSARGS;

	if (items != 2)
		croak("Usage: Stash::dup2(old, new)");
	if (dup2((int)SvIV(ST(0)), (int)SvIV(ST(1))) < 0)
		XSRETURN_IV(-1);
	XSRETURN_IV(0);
}

/* Stash::sock_timeouts(fd, secs): SO_RCVTIMEO and SO_SNDTIMEO, so a
 * stalled client cannot hold a storage worker for ever. 0 or -1. */
static XS(xs_sock_timeouts)
{
	dXSARGS;
	struct timeval tv;
	int fd;

	if (items != 2)
		croak("Usage: Stash::sock_timeouts(fd, secs)");
	fd = (int)SvIV(ST(0));
	memset(&tv, 0, sizeof tv);
	tv.tv_sec = (time_t)SvIV(ST(1));
	if (fd < 0 || tv.tv_sec < 0)
		XSRETURN_IV(-1);
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0)
		XSRETURN_IV(-1);
	XSRETURN_IV(0);
}

static XS(xs_sock_buffers)
{
	dXSARGS;
	int rc;

	if (items != 2)
		croak("Usage: Stash::sock_buffers(fd, bytes)");
	rc = stash_sock_buffers((int)SvIV(ST(0)), (int)SvIV(ST(1)));
	XSRETURN_IV(rc);
}

static XS(xs_tcp_nodelay)
{
	dXSARGS;
	int rc;

	if (items != 2)
		croak("Usage: Stash::tcp_nodelay(fd, on)");
	rc = stash_tcp_nodelay((int)SvIV(ST(0)), (int)SvIV(ST(1)));
	XSRETURN_IV(rc);
}

/* $ib->read: 1 data read, 0 EOF, -1 error. */
static XS(xs_imsg_read)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: $ib->read");
	XSRETURN_IV(imsgbuf_read(imsg_self(aTHX_ ST(0), "read")));
}

/* $ib->get: () when no complete message is buffered,
 * (type, data, fd) for one message (fd -1 if none),
 * (-1, "", -1) on error. The caller owns a returned fd. */
static XS(xs_imsg_get)
{
	dXSARGS;
	struct imsgbuf *ib;
	struct imsg imsg;
	size_t len;
	int n, fd;
	SV *data;

	if (items != 1)
		croak("Usage: $ib->get");
	ib = imsg_self(aTHX_ ST(0), "get");
	SP -= items;
	n = imsgbuf_get(ib, &imsg);
	if (n == 0) {
		PUTBACK;
		return;
	}
	EXTEND(SP, 3);
	if (n == -1) {
		PUSHs(sv_2mortal(newSViv(-1)));
		PUSHs(sv_2mortal(newSVpvn("", 0)));
		PUSHs(sv_2mortal(newSViv(-1)));
		PUTBACK;
		return;
	}
	len = imsg_get_len(&imsg);
	data = sv_2mortal(newSV(len + 1));
	SvPOK_on(data);
	if (len > 0 && imsg_get_data(&imsg, SvPVX(data), len) == -1) {
		imsg_free(&imsg);
		PUSHs(sv_2mortal(newSViv(-1)));
		PUSHs(sv_2mortal(newSVpvn("", 0)));
		PUSHs(sv_2mortal(newSViv(-1)));
		PUTBACK;
		return;
	}
	SvCUR_set(data, len);
	*SvEND(data) = '\0';
	fd = imsg_get_fd(&imsg);
	PUSHs(sv_2mortal(newSVuv(imsg_get_type(&imsg))));
	PUSHs(data);
	PUSHs(sv_2mortal(newSViv(fd)));
	imsg_free(&imsg);
	PUTBACK;
}

/* $ib->fd: the socket descriptor this buffer reads and writes. */
static XS(xs_imsg_fd)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: $ib->fd");
	XSRETURN_IV(imsg_self(aTHX_ ST(0), "fd")->fd);
}

static XS(xs_imsg_destroy)
{
	dXSARGS;
	struct imsgbuf *ib;

	if (items != 1)
		croak("Usage: Stash::Imsg::DESTROY(self)");
	if (!SvROK(ST(0)) || !SvIOK(SvRV(ST(0))))
		XSRETURN_EMPTY;
	ib = INT2PTR(struct imsgbuf *, SvIV(SvRV(ST(0))));
	if (ib != NULL) {
		imsgbuf_clear(ib);
		free(ib);
		sv_setiv(SvRV(ST(0)), 0);
	}
	XSRETURN_EMPTY;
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
	{
		char http[12288];
		int hr = stash_object_http(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
		    http, sizeof http);

		if (hr == STASH_ERR_CRC)
			XSRETURN_EMPTY;
		if (hr != STASH_OK)
			http[0] = '\0';
		EXTEND(SP, 4);
		ST(0) = sv_2mortal(newSVuv((UV)meta.size));
		ST(1) = sv_2mortal(newSVuv((UV)meta.mtime));
		ST(2) = sv_2mortal(newSVpv(hex, 0));
		ST(3) = sv_2mortal(newSVpv(http, 0));
		XSRETURN(4);
	}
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

static void
etag_text(const struct stash_meta *meta, char *hex, size_t hexcap)
{
	size_t hl;

	hex[0] = '\0';
	if (meta->etag_len == 16) {
		hex16(meta->etag, hex);
	} else if (meta->etag_len == 18 && hexcap > 40) {
		hex16(meta->etag, hex);
		hl = strlen(hex);
		snprintf(hex + hl, hexcap - hl, "-%u",
		    (unsigned)meta->etag[16] | ((unsigned)meta->etag[17] << 8));
	}
}

static XS(xs_bucket_exists)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: Stash::bucket_exists(bucket)");
	XSRETURN_IV(stash_bucket_exists(SvPV_nolen(ST(0))));
}

static XS(xs_copy_object)
{
	dXSARGS;
	struct stash_meta meta;
	char hex[48];
	int rc;

	if (items != 4 && items != 10)
		croak("Usage: Stash::copy_object(dst_bucket, dst_key, "
		    "src_bucket, src_key[, replace, ctype, disp, cache, enc, extra])");
	memset(&meta, 0, sizeof meta);
	if (items == 10) {
		STRLEN elen = 0;
		const void *extra = NULL;

		if (SvOK(ST(9)))
			extra = SvPV(ST(9), elen);
		rc = stash_copy_replace(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
		    SvPV_nolen(ST(2)), SvPV_nolen(ST(3)), &meta, SvTRUE(ST(4)),
		    SvOK(ST(5)) ? SvPV_nolen(ST(5)) : "",
		    SvOK(ST(6)) ? SvPV_nolen(ST(6)) : "",
		    SvOK(ST(7)) ? SvPV_nolen(ST(7)) : "",
		    SvOK(ST(8)) ? SvPV_nolen(ST(8)) : "",
		    extra, (size_t)elen);
	} else {
		rc = stash_copy_object(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
		    SvPV_nolen(ST(2)), SvPV_nolen(ST(3)), &meta);
	}
	hex[0] = '\0';
	if (rc == STASH_OK)
		etag_text(&meta, hex, sizeof hex);
	EXTEND(SP, 3);
	ST(0) = sv_2mortal(newSViv(rc));
	ST(1) = sv_2mortal(newSVpv(hex, 0));
	ST(2) = sv_2mortal(newSVuv(rc == STASH_OK ? (UV)meta.mtime : 0));
	XSRETURN(3);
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

static XS(xs_http_open)
{
	dXSARGS;
	const char *extra = "";
	int rc;

	if (items < 3)
		croak("Usage: Stash::http_open(fd, status, reason, extra)");
	if (items >= 4 && SvOK(ST(3)))
		extra = SvPV_nolen(ST(3));
	rc = stash_http_open((int)SvIV(ST(0)), (int)SvIV(ST(1)),
	    SvPV_nolen(ST(2)), extra);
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


/* Stash::conn_id: random 64-bit connection id as 16 lowercase hex digits.
 * arc4random_buf is in libc on OpenBSD and in glibc >= 2.36. */
static XS(xs_conn_id)
{
	dXSARGS;
	unsigned char b[8];
	char out[17];
	static const char hexd[] = "0123456789abcdef";
	int i;

	if (items != 0)
		croak("Usage: Stash::conn_id()");
	arc4random_buf(b, sizeof b);
	for (i = 0; i < 8; i++) {
		out[i * 2] = hexd[b[i] >> 4];
		out[i * 2 + 1] = hexd[b[i] & 0xf];
	}
	out[16] = '\0';
	XSRETURN_PV(out);
}


static XS(xs_conn_set_close)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: Stash::conn_set_close(close_after)");
	stash_conn_set_close((int)SvIV(ST(0)));
	XSRETURN_EMPTY;
}

static XS(xs_conn_is_close)
{
	dXSARGS;

	if (items != 0)
		croak("Usage: Stash::conn_is_close()");
	XSRETURN_IV(stash_conn_is_close());
}

/* (status, bytes) of the last response written; (0, 0) if none. */
static XS(xs_resp_info)
{
	dXSARGS;

	if (items != 0)
		croak("Usage: Stash::resp_info()");
	EXTEND(SP, 3);
	ST(0) = sv_2mortal(newSViv(stash_resp_status()));
	ST(1) = sv_2mortal(newSVuv(stash_resp_bytes()));
	ST(2) = sv_2mortal(newSViv(stash_conn_broken()));
	XSRETURN(3);
}

static XS(xs_resp_reset)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);

	stash_resp_reset();
	XSRETURN_EMPTY;
}

static XS(xs_circuit_link)
{
	dXSARGS;
	int rc;

	if (items != 3)
		croak("Usage: Stash::circuit_link(station, index, fd)");
	rc = stash_circuit_link(SvPV_nolen(ST(0)), (int)SvIV(ST(1)),
	    (int)SvIV(ST(2)));
	XSRETURN_IV(rc);
}

static XS(xs_circuit_nlinks)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	XSRETURN_IV(stash_circuit_nlinks());
}

static XS(xs_circuit_shuttle_link)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: Stash::circuit_shuttle_link(fd)");
	XSRETURN_IV(stash_circuit_shuttle_link((int)SvIV(ST(0))));
}

static XS(xs_circuit_shuttle_once)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	XSRETURN_IV(stash_circuit_shuttle_once());
}

static XS(xs_circuit_shuttle_queued)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	XSRETURN_IV(stash_circuit_shuttle_queued());
}

static XS(xs_circuit_start_put)
{
	dXSARGS;
	int id;

	if (items < 8 || items > 14)
		croak("Usage: Stash::circuit_start_put(fd, bucket, key, size, "
		    "chunked, len_known, payload_hash, trailer"
		    "[, ctype, disp, cache, enc, extra])");
	{
		STRLEN elen = 0;
		const void *extra = NULL;
		const char *ctype = "", *disp = "", *cache = "", *enc = "";

		if (items > 8 && SvOK(ST(8)))
			ctype = SvPV_nolen(ST(8));
		if (items > 9 && SvOK(ST(9)))
			disp = SvPV_nolen(ST(9));
		if (items > 10 && SvOK(ST(10)))
			cache = SvPV_nolen(ST(10));
		if (items > 11 && SvOK(ST(11)))
			enc = SvPV_nolen(ST(11));
		if (items > 12 && SvOK(ST(12)))
			extra = SvPV(ST(12), elen);
		id = stash_circuit_start_put((int)SvIV(ST(0)), SvPV_nolen(ST(1)),
		    SvPV_nolen(ST(2)), SvOK(ST(3)) ? SvPV_nolen(ST(3)) : "0",
		    SvTRUE(ST(4)), SvTRUE(ST(5)),
		    SvOK(ST(6)) ? SvPV_nolen(ST(6)) : "",
		    SvOK(ST(7)) ? SvPV_nolen(ST(7)) : "",
		    ctype, disp, cache, enc, extra, (size_t)elen);
	}
	XSRETURN_IV(id);
}

static XS(xs_pack_user_meta)
{
	dXSARGS;
	const char *names[32], *values[32];
	unsigned char buf[8192];
	size_t len = 0;
	int n, i, rc;

	if ((items % 2) != 0)
		croak("Usage: Stash::pack_user_meta(name, value, ...)");
	n = items / 2;
	if (n > 32) {
		EXTEND(SP, 2);
		ST(0) = sv_2mortal(newSViv(-1));
		ST(1) = sv_2mortal(newSVpvn("", 0));
		XSRETURN(2);
	}
	for (i = 0; i < n; i++) {
		names[i] = SvPV_nolen(ST(i * 2));
		values[i] = SvPV_nolen(ST(i * 2 + 1));
	}
	rc = stash_user_meta_pack(buf, sizeof buf, &len,
	    n > 0 ? names : NULL, n > 0 ? values : NULL, n);
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(rc == 0 ? 0 : -1));
	ST(1) = sv_2mortal(newSVpvn((const char *)buf, rc == 0 ? len : 0));
	XSRETURN(2);
}

static XS(xs_object_move)
{
	dXSARGS;

	if (items != 4)
		croak("Usage: Stash::object_move(src_bucket, src_key, "
		    "dst_bucket, dst_key)");
	XSRETURN_IV(stash_object_move(SvPV_nolen(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), SvPV_nolen(ST(3))));
}

static XS(xs_convert_one)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	XSRETURN_IV(stash_convert_one());
}

static XS(xs_test_write_legacy)
{
	dXSARGS;
	STRLEN len = 0;
	const void *data = "";

	if (items != 3)
		croak("Usage: Stash::test_write_legacy(bucket, key, bytes)");
	if (SvOK(ST(2)))
		data = SvPV(ST(2), len);
	XSRETURN_IV(stash_test_write_legacy(SvPV_nolen(ST(0)),
	    SvPV_nolen(ST(1)), data, (size_t)len));
}

static XS(xs_circuit_start_get)
{
	dXSARGS;
	const char *range = "";
	int id;

	if (items < 3 || items > 4)
		croak("Usage: Stash::circuit_start_get(fd, bucket, key[, range])");
	if (items == 4 && SvOK(ST(3)))
		range = SvPV_nolen(ST(3));
	id = stash_circuit_start_get((int)SvIV(ST(0)), SvPV_nolen(ST(1)),
	    SvPV_nolen(ST(2)), range);
	XSRETURN_IV(id);
}

static XS(xs_circuit_pump)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	stash_circuit_pump();
	XSRETURN_EMPTY;
}

static XS(xs_circuit_tick)
{
	dXSARGS;

	if (items != 1)
		croak("Usage: Stash::circuit_tick(idle_s)");
	stash_circuit_tick((int)SvIV(ST(0)));
	XSRETURN_EMPTY;
}

static XS(xs_circuit_nfds)
{
	dXSARGS;
	PERL_UNUSED_VAR(items);
	XSRETURN_IV(stash_circuit_nfds());
}

static XS(xs_circuit_fd_at)
{
	dXSARGS;
	int rw = 0, fd;

	if (items != 1)
		croak("Usage: Stash::circuit_fd_at(i)");
	fd = stash_circuit_fd_at((int)SvIV(ST(0)), &rw);
	if (fd < 0)
		XSRETURN_EMPTY;
	EXTEND(SP, 2);
	ST(0) = sv_2mortal(newSViv(fd));
	ST(1) = sv_2mortal(newSViv(rw));
	XSRETURN(2);
}

static XS(xs_circuit_take)
{
	dXSARGS;
	unsigned int id = 0;
	int http = 0;
	uint64_t bytes = 0;
	char etag[40], crc[16];

	PERL_UNUSED_VAR(items);
	etag[0] = crc[0] = '\0';
	if (!stash_circuit_take(&id, &http, &bytes, etag, sizeof etag,
	    crc, sizeof crc))
		XSRETURN_EMPTY;
	EXTEND(SP, 5);
	ST(0) = sv_2mortal(newSVuv(id));
	ST(1) = sv_2mortal(newSViv(http));
	ST(2) = sv_2mortal(newSVuv(bytes));
	ST(3) = sv_2mortal(newSVpv(etag, 0));
	ST(4) = sv_2mortal(newSVpv(crc, 0));
	XSRETURN(5);
}

XS(boot_Stash)
{
	dXSARGS;
	(void)items;
	newXS("Stash::global_open", xs_global_open, __FILE__);
	newXS("Stash::global_import", xs_global_import, __FILE__);
	newXS("Stash::global_secret", xs_global_secret, __FILE__);
	newXS("Stash::global_permit", xs_global_permit, __FILE__);
	newXS("Stash::global_place", xs_global_place, __FILE__);
	newXS("Stash::place", xs_place, __FILE__);
	newXS("Stash::global_ctl", xs_global_ctl, __FILE__);
	newXS("Stash::wipe", xs_wipe, __FILE__);
	newXS("Stash::patrol_totals", xs_patrol_totals, __FILE__);
	newXS("Stash::ping", xs_ping, __FILE__);
	newXS("Stash::init", xs_init, __FILE__);
	newXS("Stash::Imsg::new", xs_imsg_new, __FILE__);
	newXS("Stash::Imsg::compose", xs_imsg_compose, __FILE__);
	newXS("Stash::Imsg::flush", xs_imsg_flush, __FILE__);
	newXS("Stash::Imsg::read", xs_imsg_read, __FILE__);
	newXS("Stash::Imsg::write", xs_imsg_write, __FILE__);
	newXS("Stash::Imsg::queuelen", xs_imsg_queuelen, __FILE__);
	newXS("Stash::sock_timeouts", xs_sock_timeouts, __FILE__);
	newXS("Stash::sock_buffers", xs_sock_buffers, __FILE__);
	newXS("Stash::tcp_nodelay", xs_tcp_nodelay, __FILE__);
	newXS("Stash::circuit_link", xs_circuit_link, __FILE__);
	newXS("Stash::circuit_nlinks", xs_circuit_nlinks, __FILE__);
	newXS("Stash::circuit_shuttle_link", xs_circuit_shuttle_link, __FILE__);
	newXS("Stash::circuit_shuttle_once", xs_circuit_shuttle_once, __FILE__);
	newXS("Stash::circuit_shuttle_queued", xs_circuit_shuttle_queued, __FILE__);
	newXS("Stash::circuit_start_put", xs_circuit_start_put, __FILE__);
	newXS("Stash::pack_user_meta", xs_pack_user_meta, __FILE__);
	newXS("Stash::object_move", xs_object_move, __FILE__);
	newXS("Stash::convert_one", xs_convert_one, __FILE__);
	newXS("Stash::test_write_legacy", xs_test_write_legacy, __FILE__);
	newXS("Stash::circuit_start_get", xs_circuit_start_get, __FILE__);
	newXS("Stash::circuit_pump", xs_circuit_pump, __FILE__);
	newXS("Stash::circuit_tick", xs_circuit_tick, __FILE__);
	newXS("Stash::circuit_nfds", xs_circuit_nfds, __FILE__);
	newXS("Stash::circuit_fd_at", xs_circuit_fd_at, __FILE__);
	newXS("Stash::circuit_take", xs_circuit_take, __FILE__);
	newXS("Stash::Imsg::get", xs_imsg_get, __FILE__);
	newXS("Stash::Imsg::fd", xs_imsg_fd, __FILE__);
	newXS("Stash::Imsg::DESTROY", xs_imsg_destroy, __FILE__);
	newXS("Stash::put", xs_put, __FILE__);
	newXS("Stash::put_body", xs_put_body, __FILE__);
	newXS("Stash::mpu_part_body", xs_mpu_part_body, __FILE__);
	newXS("Stash::head", xs_head, __FILE__);
	newXS("Stash::get_sendfile", xs_get, __FILE__);
	newXS("Stash::delete_obj", xs_delete, __FILE__);
	newXS("Stash::bucket_exists", xs_bucket_exists, __FILE__);
	newXS("Stash::copy_object", xs_copy_object, __FILE__);
	newXS("Stash::http_header", xs_http_header, __FILE__);
	newXS("Stash::http_open", xs_http_open, __FILE__);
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
	newXS("Stash::conn_id", xs_conn_id, __FILE__);
	newXS("Stash::conn_set_close", xs_conn_set_close, __FILE__);
	newXS("Stash::conn_is_close", xs_conn_is_close, __FILE__);
	newXS("Stash::resp_info", xs_resp_info, __FILE__);
	newXS("Stash::resp_reset", xs_resp_reset, __FILE__);
	newXS("Stash::syslog_open", xs_syslog_open, __FILE__);
	newXS("Stash::syslog_send", xs_syslog_send, __FILE__);
	newXS("Stash::syslog_close", xs_syslog_close, __FILE__);
	newXS("Stash::set_nonblock", xs_set_nonblock, __FILE__);
	newXS("Stash::dup2", xs_dup2, __FILE__);
	newXS("Stash::pledge", xs_pledge, __FILE__);
	newXS("Stash::unveil", xs_unveil, __FILE__);
	XSRETURN_YES;
}
