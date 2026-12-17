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
 * A circuit is a list of stations. A shuttle carries one chunk along
 * one leg and is then free. v1 stations are "net" and "disk":
 *
 *   client -- net -- disk
 *
 * net owns the client socket. A disk shuttle only preads or pwrites.
 * The frame names every station, so a later route
 * "net,sat1,sat2,disk" is the same frame forwarded one hop at a time.
 * Object bytes stay in this file. They never become a Perl scalar,
 * and they never cross the parent.
 */

#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

#ifdef __OpenBSD__
#include <imsg.h>
#else
#include "compat/imsg.h"
#endif

#define CIR_LINKS	64
#define CIR_XFER	256
#define CIR_CHUNK	1048576
#define CIR_ROUTE	64
#define CIR_HDR		92
#define CIR_NAME	256
#define CIR_KEY		1024

enum {
	OP_WRITE = 1,
	OP_READ = 2,
	OP_DATA = 3,
	OP_ACK = 4,
	OP_FINISH = 5,
	OP_STAT = 6,
	OP_ERR = 7,
	OP_ABORT = 8
};

enum {
	PH_READ = 1,
	PH_HOLD = 2,
	PH_WAIT = 3,
	PH_SEND = 4,
	PH_STAT = 5
};

struct cir_link {
	int used;
	int dead;
	int fd;
	int index;
	char station[16];
	struct imsgbuf ib;
};

struct cir_res {
	int used;
	unsigned int id;
	int http;
	uint64_t bytes;
	char etag[40];
	char crc[16];
};

struct cir_xfer {
	int used;
	unsigned int id;
	int fd;
	int kind;		/* 1 put, 2 get */
	int phase;
	int finishing;
	int hdrs;
	int chunked;
	int len_known;
	int link;		/* index of the in-flight shuttle, or -1 */
	time_t progress;
	uint64_t size;
	uint64_t off;		/* next file offset to write or read */
	uint64_t sent;		/* get: bytes given to the client */
	uint64_t remain;
	uint64_t file_size;
	uint64_t mtime;
	char bucket[CIR_NAME];
	char key[CIR_KEY];
	char tag[20];
	char place[64];
	char ph[80];
	char trailer[256];
	char range[128];
	char etag[40];
	char crc_b64[16];
	char ctype[128];
	char cdisp[128];
	char ccache[128];
	char cenc[128];
	unsigned char *uextra;
	size_t uextra_len;
	struct stash_body body;
	MD5_CTX md5;
	SHA256_CTX sha;
	XXH3_state_t xxh;
	uint64_t crc;
	struct stash_digest *dg;
	unsigned char hold[CIR_CHUNK];
	size_t hold_len;
	unsigned char *out;
	size_t out_len;
	size_t out_off;
	int http;
	uint64_t bytes;
};

static struct cir_link links[CIR_LINKS];
static struct cir_xfer *xfers[CIR_XFER];
static struct cir_res results[64];
static char local_station[16] = "net";
static char route_str[CIR_ROUTE] = "net,disk";
static unsigned int xfer_seq = 1;

static int send_op(struct cir_xfer *x, int op, uint64_t offset, uint32_t aux,
    const void *pay, size_t paylen);
static void xfer_fail(struct cir_xfer *x, int http, const char *code,
    const char *reason, const char *msg);

static void
put_u16(unsigned char *p, unsigned v)
{
	p[0] = (unsigned char)(v & 0xff);
	p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void
put_u32(unsigned char *p, uint32_t v)
{
	int i;

	for (i = 0; i < 4; i++)
		p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

static void
put_u64(unsigned char *p, uint64_t v)
{
	int i;

	for (i = 0; i < 8; i++)
		p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

static unsigned
get_u16(const unsigned char *p)
{
	return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static uint32_t
get_u32(const unsigned char *p)
{
	int i;
	uint32_t v = 0;

	for (i = 0; i < 4; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

static uint64_t
get_u64(const unsigned char *p)
{
	int i;
	uint64_t v = 0;

	for (i = 0; i < 8; i++)
		v |= (uint64_t)p[i] << (8 * i);
	return v;
}

static int
hop_at(const char *route, int idx, char *out, size_t outsz)
{
	int i = 0;
	const char *p = route, *comma;

	if (route == NULL || idx < 0)
		return -1;
	while (*p) {
		comma = strchr(p, ',');
		size_t n = comma != NULL ? (size_t)(comma - p) : strlen(p);

		if (i == idx) {
			if (n == 0 || n + 1 > outsz)
				return -1;
			memcpy(out, p, n);
			out[n] = '\0';
			return 0;
		}
		if (comma == NULL)
			break;
		p = comma + 1;
		i++;
	}
	return -1;
}

static int
hop_of(const char *route, const char *name)
{
	int i;

	for (i = 0; i < 8; i++) {
		char h[16];

		if (hop_at(route, i, h, sizeof h) != 0)
			return -1;
		if (strcmp(h, name) == 0)
			return i;
	}
	return -1;
}

static void
hdr_pack(unsigned char *d, int op, int hop, unsigned int xfer,
    uint64_t offset, uint32_t paylen, int status, uint32_t aux)
{
	memset(d, 0, CIR_HDR);
	d[0] = 1;
	d[1] = (unsigned char)op;
	d[2] = (unsigned char)hop;
	d[3] = 0;
	put_u32(d + 4, xfer);
	put_u64(d + 8, offset);
	put_u32(d + 16, paylen);
	put_u32(d + 20, (uint32_t)status);
	put_u32(d + 24, aux);
	memcpy(d + 28, route_str, CIR_ROUTE);
}

static int
hdr_unpack(const unsigned char *d, size_t n, int *op, int *hop,
    unsigned int *xfer, uint64_t *offset, uint32_t *paylen, int *status,
    uint32_t *aux, char *route)
{
	if (n < CIR_HDR || d[0] != 1)
		return -1;
	*op = d[1];
	*hop = d[2];
	*xfer = get_u32(d + 4);
	*offset = get_u64(d + 8);
	*paylen = get_u32(d + 16);
	*status = (int)get_u32(d + 20);
	*aux = get_u32(d + 24);
	memcpy(route, d + 28, CIR_ROUTE);
	route[CIR_ROUTE - 1] = '\0';
	if ((size_t)CIR_HDR + (size_t)(*paylen) != n)
		return -1;
	return 0;
}

static int
names_pack(unsigned char *dst, size_t cap, const char *a, const char *b,
    const char *c, const char *place, const void *raw, size_t rawlen,
    size_t *out)
{
	size_t la = a != NULL ? strlen(a) : 0;
	size_t lb = b != NULL ? strlen(b) : 0;
	size_t lc = c != NULL ? strlen(c) : 0;
	size_t lp = place != NULL ? strlen(place) : 0;
	size_t n = 8 + la + lb + lc + lp + rawlen;
	unsigned char *p;

	if (n > cap)
		return -1;
	p = dst;
	put_u16(p, (unsigned)la); p += 2;
	put_u16(p, (unsigned)lb); p += 2;
	put_u16(p, (unsigned)lc); p += 2;
	put_u16(p, (unsigned)lp); p += 2;
	if (la) { memcpy(p, a, la); p += la; }
	if (lb) { memcpy(p, b, lb); p += lb; }
	if (lc) { memcpy(p, c, lc); p += lc; }
	if (lp) { memcpy(p, place, lp); p += lp; }
	if (rawlen)
		memcpy(p, raw, rawlen);
	*out = n;
	return 0;
}

static int
names_unpack(const unsigned char *src, size_t n, char *a, size_t asz,
    char *b, size_t bsz, char *c, size_t csz, char *place, size_t psz,
    const unsigned char **raw, size_t *rawlen)
{
	unsigned la, lb, lc, lp;
	size_t off;

	if (n < 8)
		return -1;
	la = get_u16(src);
	lb = get_u16(src + 2);
	lc = get_u16(src + 4);
	lp = get_u16(src + 6);
	off = 8;
	if (off + la + lb + lc + lp > n)
		return -1;
	if (la + 1 > asz || lb + 1 > bsz || lc + 1 > csz || lp + 1 > psz)
		return -1;
	memcpy(a, src + off, la); a[la] = '\0'; off += la;
	memcpy(b, src + off, lb); b[lb] = '\0'; off += lb;
	memcpy(c, src + off, lc); c[lc] = '\0'; off += lc;
	memcpy(place, src + off, lp); place[lp] = '\0'; off += lp;
	*raw = src + off;
	*rawlen = n - off;
	return 0;
}

static struct cir_link *
link_by_index(int index)
{
	int i;

	for (i = 0; i < CIR_LINKS; i++) {
		if (links[i].used && links[i].index == index && !links[i].dead)
			return &links[i];
	}
	return NULL;
}

static struct cir_link *
link_pick(const char *station)
{
	int i;
	struct cir_link *any = NULL;

	for (i = 0; i < CIR_LINKS; i++) {
		struct cir_link *L = &links[i];

		if (!L->used || L->dead || strcmp(L->station, station) != 0)
			continue;
		if (imsgbuf_queuelen(&L->ib) == 0)
			return L;
		if (any == NULL)
			any = L;
	}
	if (any != NULL && imsgbuf_queuelen(&any->ib) == 0)
		return any;
	return NULL;
}

static void
link_init(struct cir_link *L, int fd, int index, const char *station)
{
	int fl;

	if (L->used)
		imsgbuf_clear(&L->ib);
	memset(L, 0, sizeof *L);
	L->used = 1;
	L->fd = fd;
	L->index = index;
	snprintf(L->station, sizeof L->station, "%s", station);
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	/* A unix write fills the peer's receive buffer. SO_RCVBUF is allowed
	 * after pledge; SO_SNDBUF is not, and trying it aborts the process.
	 * 2 MiB lets one 1 MiB DATA frame land in a single write. */
	{
		int bytes = 2 * 1024 * 1024;

		(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes);
	}
	if (imsgbuf_init(&L->ib, fd) == -1 ||
	    imsgbuf_set_maxsize(&L->ib, STASH_IMSG_MAX) == -1) {
		L->dead = 1;
		return;
	}
}

int
stash_circuit_link(const char *station, int index, int fd)
{
	if (station == NULL || index < 0 || index >= CIR_LINKS || fd < 0)
		return -1;
	snprintf(local_station, sizeof local_station, "net");
	link_init(&links[index], fd, index, station);
	return links[index].dead ? -1 : 0;
}

int
stash_circuit_nlinks(void)
{
	int i, n = 0;

	for (i = 0; i < CIR_LINKS; i++) {
		if (links[i].used && !links[i].dead)
			n++;
	}
	return n;
}

int
stash_circuit_shuttle_link(int fd)
{
	if (fd < 0)
		return -1;
	snprintf(local_station, sizeof local_station, "disk");
	link_init(&links[0], fd, 0, "net");
	links[0].index = 0;
	return links[0].dead ? -1 : 0;
}

static int
link_send(struct cir_link *L, const void *msg, size_t len)
{
	if (L == NULL || L->dead)
		return -1;
	if (imsgbuf_write(&L->ib) == -1) {
		L->dead = 1;
		return -1;
	}
	if (imsgbuf_queuelen(&L->ib) > 0)
		return 0;
	if (imsg_compose(&L->ib, 1, 0, 0, -1, msg, len) != 1)
		return -1;
	if (imsgbuf_write(&L->ib) == -1) {
		L->dead = 1;
		return -1;
	}
	return 1;
}

static int
send_station(const char *station, const void *msg, size_t len, int *idx)
{
	struct cir_link *L = link_pick(station);
	int rc;

	if (L == NULL)
		return 0;
	rc = link_send(L, msg, len);
	if (rc == 1 && idx != NULL)
		*idx = L->index;
	return rc;
}

static void
hex16(const unsigned char *in, char *out)
{
	static const char *h = "0123456789abcdef";
	int i;

	for (i = 0; i < 16; i++) {
		out[i * 2] = h[in[i] >> 4];
		out[i * 2 + 1] = h[in[i] & 0xf];
	}
	out[32] = '\0';
}

static struct cir_xfer *
xfer_new(void)
{
	int i;

	for (i = 0; i < CIR_XFER; i++) {
		if (xfers[i] == NULL) {
			xfers[i] = calloc(1, sizeof(struct cir_xfer));
			if (xfers[i] == NULL)
				return NULL;
			xfers[i]->used = 1;
			xfers[i]->link = -1;
			return xfers[i];
		}
		if (!xfers[i]->used) {
			memset(xfers[i], 0, sizeof(struct cir_xfer));
			xfers[i]->used = 1;
			xfers[i]->link = -1;
			return xfers[i];
		}
	}
	return NULL;
}

static struct cir_xfer *
xfer_find(unsigned int id)
{
	int i;

	for (i = 0; i < CIR_XFER; i++) {
		if (xfers[i] != NULL && xfers[i]->used && xfers[i]->id == id)
			return xfers[i];
	}
	return NULL;
}

static void
result_push(struct cir_xfer *x)
{
	int i;

	for (i = 0; i < 64; i++) {
		if (results[i].used)
			continue;
		results[i].used = 1;
		results[i].id = x->id;
		results[i].http = x->http;
		results[i].bytes = x->bytes;
		snprintf(results[i].etag, sizeof results[i].etag, "%s", x->etag);
		snprintf(results[i].crc, sizeof results[i].crc, "%s", x->crc_b64);
		return;
	}
}

/* aux 1: this ABORT is the end of a GET, not a PUT temp. */
static void
get_done(struct cir_xfer *x)
{
	if (x->kind == 2 && x->bucket[0] != '\0')
		send_op(x, OP_ABORT, 0, 1, NULL, 0);
}

static void
xfer_free(struct cir_xfer *x)
{
	get_done(x);
	if (x->dg != NULL)
		stash_digest_free(x->dg);
	free(x->out);
	free(x->uextra);
	x->out = NULL;
	x->uextra = NULL;
	x->dg = NULL;
	x->used = 0;
}

static void
http_s3(int fd, int status, const char *reason, const char *code,
    const char *msg)
{
	char body[512];
	int n;

	n = snprintf(body, sizeof body,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<Error><Code>%s</Code><Message>%s</Message></Error>\n",
	    code, msg);
	if (n < 0 || (size_t)n >= sizeof body)
		return;
	stash_tcp_nodelay(fd, 1);
	stash_http_simple(fd, status, reason,
	    "Content-Type: application/xml\r\n", body, (size_t)n);
}

static void
xfer_fail(struct cir_xfer *x, int http, const char *code, const char *reason,
    const char *msg)
{
	if (x->kind == 2)
		get_done(x);
	if (x->kind == 1 && x->bucket[0] != '\0') {
		unsigned char pay[8 + CIR_NAME + CIR_KEY + 64 + 20];
		size_t names;

		if (names_pack(pay, sizeof pay, x->bucket, x->key, x->tag,
		    x->place, NULL, 0, &names) == 0)
			send_op(x, OP_ABORT, 0, 0, pay, names);
	}
	if (!x->hdrs && x->fd >= 0) {
		if (code != NULL)
			http_s3(x->fd, http, reason, code, msg);
		else {
			stash_tcp_nodelay(x->fd, 1);
			stash_http_simple(x->fd, http, reason, "", "", 0);
		}
		x->hdrs = 1;
	}
	x->http = http;
	x->phase = 0;
	result_push(x);
	x->used = 0;
	if (x->dg != NULL)
		stash_digest_free(x->dg);
	free(x->out);
	x->dg = NULL;
	x->out = NULL;
	/* used cleared above; keep the slot's memory via used=0 after
	 * result_push copied the fields. xfer_free would double-free dg. */
}

/* Same status and Code storage's upload_error uses, so a circuit PUT
 * refuses an unknown checksum by name. */
static void
body_fail(struct cir_xfer *x, int rc)
{
	char msg[160];

	if (rc == STASH_ERR_BADDIGEST) {
		xfer_fail(x, 400, "BadDigest", "Bad Request",
		    "The checksum trailer you specified did not match what we received");
		return;
	}
	if (rc == STASH_ERR_NOTIMPL) {
		if (x->body.ck_detail[0] != '\0')
			snprintf(msg, sizeof msg, "Not implemented: %s",
			    x->body.ck_detail);
		else
			snprintf(msg, sizeof msg, "%s",
			    "Signed aws-chunked streaming or this checksum algorithm is not implemented");
		xfer_fail(x, 400, "NotImplemented", "Bad Request", msg);
		return;
	}
	if (rc == STASH_ERR_BADCHUNK || rc == STASH_ERR_INVAL) {
		xfer_fail(x, 400, "InvalidRequest", "Bad Request",
		    "Malformed chunked body, missing checksum trailer, or decoded length mismatch");
		return;
	}
	xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
}

static int
send_op(struct cir_xfer *x, int op, uint64_t offset, uint32_t aux,
    const void *pay, size_t paylen)
{
	unsigned char *msg;
	size_t n = CIR_HDR + paylen;
	int hop, idx = -1, rc;
	char dest[16];

	if (n > STASH_IMSG_MAX)
		return -1;
	hop = hop_of(route_str, "disk");
	if (hop < 0)
		return -1;
	if (hop_at(route_str, hop, dest, sizeof dest) != 0)
		return -1;
	msg = malloc(n);
	if (msg == NULL)
		return -1;
	hdr_pack(msg, op, hop, x->id, offset, (uint32_t)paylen, 0, aux);
	if (paylen)
		memcpy(msg + CIR_HDR, pay, paylen);
	rc = send_station(dest, msg, n, &idx);
	free(msg);
	if (rc == 1)
		x->link = idx;
	return rc;
}

static int
reply_frame(int op, unsigned int xfer, uint64_t offset, int status,
    uint32_t aux, const void *pay, size_t paylen)
{
	unsigned char *msg;
	size_t n = CIR_HDR + paylen;
	int hop, rc;
	char dest[16];

	if (n > STASH_IMSG_MAX)
		return -1;
	hop = hop_of(route_str, "net");
	if (hop < 0)
		hop = 0;
	if (hop_at(route_str, hop, dest, sizeof dest) != 0)
		snprintf(dest, sizeof dest, "net");
	msg = malloc(n);
	if (msg == NULL)
		return -1;
	hdr_pack(msg, op, hop, xfer, offset, (uint32_t)paylen, status, aux);
	if (paylen)
		memcpy(msg + CIR_HDR, pay, paylen);
	rc = send_station(dest, msg, n, NULL);
	free(msg);
	return rc;
}

static void
note_progress(struct cir_xfer *x)
{
	x->progress = time(NULL);
}

/* Append a u16 length and the bytes of s at *o within dst. */
static int
put_lp(unsigned char *dst, size_t cap, size_t *o, const char *s)
{
	size_t n = s != NULL ? strlen(s) : 0;

	if (*o + 2 + n > cap)
		return -1;
	put_u16(dst + *o, (unsigned)n);
	if (n > 0)
		memcpy(dst + *o + 2, s, n);
	*o += 2 + n;
	return 0;
}

static int
take_lp(const unsigned char *src, size_t n, size_t *o, char *dst, size_t cap)
{
	unsigned ln;

	if (*o + 2 > n)
		return -1;
	ln = get_u16(src + *o);
	*o += 2;
	if (ln >= cap || *o + ln > n)
		return -1;
	if (ln > 0)
		memcpy(dst, src + *o, ln);
	dst[ln] = '\0';
	*o += ln;
	return 0;
}

static int
put_finish_send(struct cir_xfer *x)
{
	unsigned char dig[48];
	unsigned char *pay;
	size_t names, n;
	uint64_t crc_fin;
	uint64_t lo = 0, hi = 0;
	unsigned char md5[MD5_DIGEST_LENGTH];
	unsigned char sha[SHA256_DIGEST_LENGTH];
	int rc;

	rc = stash_body_finish(&x->body);
	if (rc != STASH_OK) {
		if (!x->body.chunked && x->len_known)
			rc = STASH_ERR_IO;
		body_fail(x, rc);
		return -1;
	}
	MD5_Final(md5, &x->md5);
	SHA256_Final(sha, &x->sha);
	if (x->ph[0] != '\0' &&
	    strcmp(x->ph, "UNSIGNED-PAYLOAD") != 0 &&
	    strcmp(x->ph, "STREAMING-UNSIGNED-PAYLOAD-TRAILER") != 0 &&
	    stash_sigv4_payload_digest_match(x->ph, sha, sizeof sha) != STASH_OK) {
		xfer_fail(x, 403, NULL, "Forbidden", NULL);
		return -1;
	}
	crc_fin = x->crc ^ CRC64_NVME_XOR;
	stash_digest_final(x->dg);
	rc = stash_trailer_verify(&x->body, x->body.trailer_decl, crc_fin,
	    x->dg, x->body.ck_detail, sizeof x->body.ck_detail);
	if (rc != STASH_OK) {
		body_fail(x, rc);
		return -1;
	}
	XXH3_128bits_digest(&x->xxh, &lo, &hi);
	hex16(md5, x->etag);
	stash_crc64_b64(crc_fin, x->crc_b64);
	pay = malloc(CIR_CHUNK);
	if (pay == NULL) {
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return -1;
	}
	if (names_pack(pay, CIR_CHUNK, x->bucket, x->key, x->tag, x->place,
	    NULL, 0, &names) != 0) {
		free(pay);
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return -1;
	}
	put_u64(dig, x->off);
	put_u64(dig + 8, crc_fin);
	put_u64(dig + 16, lo);
	put_u64(dig + 24, hi);
	memcpy(dig + 32, md5, 16);
	if (names + sizeof dig > CIR_CHUNK) {
		free(pay);
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return -1;
	}
	memcpy(pay + names, dig, sizeof dig);
	n = names + sizeof dig;
	if (put_lp(pay, CIR_CHUNK, &n, x->ctype) != 0 ||
	    put_lp(pay, CIR_CHUNK, &n, x->cdisp) != 0 ||
	    put_lp(pay, CIR_CHUNK, &n, x->ccache) != 0 ||
	    put_lp(pay, CIR_CHUNK, &n, x->cenc) != 0 ||
	    n + 4 + x->uextra_len > CIR_CHUNK) {
		free(pay);
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return -1;
	}
	put_u32(pay + n, (uint32_t)x->uextra_len);
	n += 4;
	if (x->uextra_len > 0)
		memcpy(pay + n, x->uextra, x->uextra_len);
	n += x->uextra_len;
	rc = send_op(x, OP_FINISH, 0, 0, pay, n);
	free(pay);
	if (rc == 1) {
		x->finishing = 1;
		x->phase = PH_WAIT;
		x->bytes = x->off;
	}
	return rc;
}

static void
put_progress(struct cir_xfer *x)
{
	ssize_t got;
	int rc;

	if (x->phase == PH_HOLD && x->hold_len > 0) {
		size_t cap = 8 + strlen(x->bucket) + strlen(x->key) +
		    strlen(x->tag) + strlen(x->place) + x->hold_len;
		unsigned char *pay = malloc(cap);
		size_t names;

		if (pay == NULL) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		if (names_pack(pay, cap, x->bucket, x->key, x->tag, x->place,
		    x->hold, x->hold_len, &names) != 0) {
			free(pay);
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		rc = send_op(x, OP_WRITE, x->off, (uint32_t)x->hold_len, pay,
		    names);
		free(pay);
		if (rc == 1) {
			x->off += x->hold_len;
			x->hold_len = 0;
			x->phase = PH_WAIT;
		}
		return;
	}
	if (x->phase != PH_READ)
		return;
	got = stash_body_read(&x->body, x->hold, CIR_CHUNK);
	if (got == -1 && x->body.err == STASH_ERR_AGAIN)
		return;
	if (got < 0) {
		body_fail(x, x->body.err);
		return;
	}
	note_progress(x);
	if (got == 0) {
		put_finish_send(x);
		return;
	}
	x->crc = crc64_nvme_update(x->crc, x->hold, (size_t)got);
	XXH3_128bits_update(&x->xxh, x->hold, (size_t)got);
	MD5_Update(&x->md5, x->hold, (size_t)got);
	SHA256_Update(&x->sha, x->hold, (size_t)got);
	stash_digest_update(x->dg, x->hold, (size_t)got);
	x->hold_len = (size_t)got;
	x->phase = PH_HOLD;
	put_progress(x);
}

static void
get_send(struct cir_xfer *x)
{
	while (x->out != NULL && x->out_off < x->out_len) {
		ssize_t n = send(x->fd, x->out + x->out_off,
		    x->out_len - x->out_off, MSG_NOSIGNAL);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (n <= 0) {
			x->http = x->hdrs ? 200 : 500;
			x->bytes = x->sent;
			result_push(x);
			xfer_free(x);
			return;
		}
		x->out_off += (size_t)n;
		x->sent += (uint64_t)n;
		note_progress(x);
	}
	free(x->out);
	x->out = NULL;
	x->out_len = x->out_off = 0;
	if (x->remain == 0) {
		x->http = 200;
		x->bytes = x->sent;
		result_push(x);
		xfer_free(x);
		return;
	}
	{
		unsigned char pay[8 + CIR_NAME + CIR_KEY + 64];
		size_t names;
		uint32_t want = x->remain > CIR_CHUNK
		    ? CIR_CHUNK : (uint32_t)x->remain;

		if (names_pack(pay, sizeof pay, x->bucket, x->key, "",
		    x->place, NULL, 0, &names) != 0) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		if (send_op(x, OP_READ, x->off, want, pay, names) == 1)
			x->phase = PH_WAIT;
	}
}

static int
http_date(uint64_t mtime, char *out, size_t outsz)
{
	time_t t = (time_t)mtime;
	struct tm tm;

	if (gmtime_r(&t, &tm) == NULL)
		return -1;
	return strftime(out, outsz, "%a, %d %b %Y %H:%M:%S GMT", &tm) > 0
	    ? 0 : -1;
}

static void
get_after_stat(struct cir_xfer *x, char *text)
{
	unsigned long long size = 0, mtime = 0;
	char etag[40] = "";
	char date[64];
	char *hdrs = "";
	uint64_t start, end, len;
	int status = 200;
	const char *reason = "OK";

	{
		char *nl = strchr(text, '\n');

		if (nl != NULL) {
			*nl = '\0';
			hdrs = nl + 1;
		}
	}
	if (sscanf(text, "%llu %llu %39s", &size, &mtime, etag) < 2) {
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return;
	}
	x->file_size = (uint64_t)size;
	start = 0;
	end = size == 0 ? 0 : (uint64_t)size - 1;
	len = (uint64_t)size;
	if (x->range[0] != '\0') {
		unsigned long long rs = 0, re = 0;
		int n = sscanf(x->range, "bytes=%llu-%llu", &rs, &re);

		if (n < 1 || (x->range[0] && strncmp(x->range, "bytes=", 6) != 0)) {
			char cr[80];

			snprintf(cr, sizeof cr, "Content-Range: bytes */%llu\r\n",
			    size);
			stash_tcp_nodelay(x->fd, 1);
			stash_http_simple(x->fd, 416, "Range Not Satisfiable",
			    cr, "", 0);
			x->hdrs = 1;
			x->http = 416;
			result_push(x);
			xfer_free(x);
			return;
		}
		if (n == 1) {
			const char *dash = strchr(x->range, '-');

			if (dash != NULL && dash[1] == '\0')
				re = size == 0 ? 0 : size - 1;
			else
				n = 0;
		}
		if (size == 0 || rs >= size || re < rs || re >= size) {
			char cr[80];

			snprintf(cr, sizeof cr, "Content-Range: bytes */%llu\r\n",
			    size);
			stash_tcp_nodelay(x->fd, 1);
			stash_http_simple(x->fd, 416, "Range Not Satisfiable",
			    cr, "", 0);
			x->hdrs = 1;
			x->http = 416;
			result_push(x);
			xfer_free(x);
			return;
		}
		start = (uint64_t)rs;
		end = (uint64_t)re;
		len = end - start + 1;
		status = 206;
		reason = "Partial Content";
	}
	date[0] = '\0';
	http_date((uint64_t)mtime, date, sizeof date);
	{
		size_t ercap = 640 + strlen(hdrs) + 8;
		char *er = malloc(ercap);
		int k = 0;

		if (er == NULL) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		er[0] = '\0';
		if (status == 206) {
			k = snprintf(er, ercap,
			    "Content-Range: bytes %llu-%llu/%llu\r\n",
			    (unsigned long long)start,
			    (unsigned long long)end, size);
		}
		if (k < 0)
			k = 0;
		snprintf(er + k, ercap - (size_t)k,
		    "Accept-Ranges: bytes\r\n%s%s%s%s%s",
		    etag[0] ? "ETag: \"" : "",
		    etag,
		    etag[0] ? "\"\r\n" : "",
		    date[0] ? "Last-Modified: " : "",
		    date[0] ? date : "");
		if (date[0]) {
			size_t L = strlen(er);
			if (L + 3 < ercap)
				memcpy(er + L, "\r\n", 3);
		}
		if (hdrs[0] != '\0') {
			size_t L = strlen(er);
			if (L + strlen(hdrs) + 1 < ercap)
				memcpy(er + L, hdrs, strlen(hdrs) + 1);
		}
		stash_tcp_nodelay(x->fd, 1);
		if (stash_http_header(x->fd, status, reason, len, er) != 0) {
			free(er);
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		free(er);
	}
	x->hdrs = 1;
	x->http = status;
	snprintf(x->etag, sizeof x->etag, "%s", etag);
	x->off = start;
	x->remain = len;
	x->bytes = len;
	if (len == 0) {
		result_push(x);
		xfer_free(x);
		return;
	}
	x->phase = PH_SEND;
	x->out = NULL;
	get_send(x);
}

static void
on_reply(struct cir_xfer *x, int op, uint64_t offset, int status,
    uint32_t aux, const unsigned char *pay, size_t paylen)
{
	(void)offset;
	x->link = -1;
	if (op == OP_ERR || status != STASH_OK) {
		if (x->kind == 2 && status == STASH_ERR_NOTFOUND && !x->hdrs) {
			stash_tcp_nodelay(x->fd, 1);
			stash_http_simple(x->fd, 404, "Not Found", "", "", 0);
			x->hdrs = 1;
			x->http = 404;
			result_push(x);
			xfer_free(x);
			return;
		}
		xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
		return;
	}
	if (x->kind == 1 && x->finishing && op == OP_ACK) {
		char extra[160];

		snprintf(extra, sizeof extra,
		    "ETag: \"%s\"\r\nx-amz-checksum-crc64nvme: %s\r\n",
		    x->etag, x->crc_b64);
		stash_tcp_nodelay(x->fd, 1);
		stash_http_simple(x->fd, 200, "OK", extra, "", 0);
		x->hdrs = 1;
		x->http = 200;
		result_push(x);
		xfer_free(x);
		return;
	}
	if (x->kind == 1 && op == OP_ACK) {
		x->phase = PH_READ;
		put_progress(x);
		return;
	}
	if (x->kind == 2 && x->phase == PH_STAT && op == OP_ACK) {
		char *text = malloc(paylen + 1);

		if (text == NULL) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		if (paylen > 0)
			memcpy(text, pay, paylen);
		text[paylen] = '\0';
		get_after_stat(x, text);
		free(text);
		return;
	}
	if (x->kind == 2 && op == OP_DATA) {
		if (paylen != aux && aux != 0 && paylen != aux) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		x->out = malloc(paylen ? paylen : 1);
		if (x->out == NULL) {
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
			return;
		}
		if (paylen)
			memcpy(x->out, pay, paylen);
		x->out_len = paylen;
		x->out_off = 0;
		if (x->remain >= paylen)
			x->remain -= paylen;
		else
			x->remain = 0;
		x->off += paylen;
		x->phase = PH_SEND;
		get_send(x);
	}
}

static void
handle_frame(const unsigned char *msg, size_t n)
{
	int op, hop, status;
	unsigned int xfer;
	uint64_t offset;
	uint32_t paylen, aux;
	char route[CIR_ROUTE];
	char who[16];
	const unsigned char *pay;

	if (hdr_unpack(msg, n, &op, &hop, &xfer, &offset, &paylen, &status,
	    &aux, route) != 0)
		return;
	if (strcmp(route, route_str) != 0 && route[0] != '\0') {
		/* A frame may name a longer circuit than this process
		 * was configured with. Remember it for the reply hop. */
		snprintf(route_str, sizeof route_str, "%s", route);
	}
	if (hop_at(route, hop, who, sizeof who) != 0)
		return;
	if (strcmp(who, local_station) != 0) {
		/* Not our station: forward toward that hop. */
		unsigned char *copy = malloc(n);

		if (copy == NULL)
			return;
		memcpy(copy, msg, n);
		send_station(who, copy, n, NULL);
		free(copy);
		return;
	}
	pay = msg + CIR_HDR;
	if (op == OP_ABORT && aux == 1 && strcmp(local_station, "net") != 0) {
		/* Net finished or abandoned a GET. Close the object fd. */
		stash_circuit_read_end(xfer);
		return;
	}
	if (strcmp(local_station, "net") == 0) {
		struct cir_xfer *x = xfer_find(xfer);

		if (x != NULL)
			on_reply(x, op, offset, status, aux, pay, paylen);
		return;
	}
	/* disk station */
	{
		char bucket[CIR_NAME], key[CIR_KEY], tag[20], place[64];
		const unsigned char *raw = NULL;
		size_t rawlen = 0;

		if (op == OP_WRITE || op == OP_READ || op == OP_FINISH ||
		    op == OP_ABORT || op == OP_STAT) {
			if (names_unpack(pay, paylen, bucket, sizeof bucket,
			    key, sizeof key, tag, sizeof tag, place,
			    sizeof place, &raw, &rawlen) != 0) {
				reply_frame(OP_ERR, xfer, offset, STASH_ERR_INVAL,
				    0, NULL, 0);
				return;
			}
			stash_place_set(place);
		}
		if (op == OP_WRITE) {
			int rc = stash_circuit_pwrite(bucket, key, tag, raw,
			    rawlen, offset);

			reply_frame(rc == STASH_OK ? OP_ACK : OP_ERR, xfer,
			    offset, rc, (uint32_t)rawlen, NULL, 0);
			return;
		}
		if (op == OP_READ) {
			unsigned char *buf;
			uint32_t want = aux;
			int rc;

			if (want == 0 || want > CIR_CHUNK)
				want = CIR_CHUNK;
			buf = malloc(want);
			if (buf == NULL) {
				reply_frame(OP_ERR, xfer, offset, STASH_ERR_NOMEM,
				    0, NULL, 0);
				return;
			}
			rc = stash_circuit_pread(bucket, key, buf, want, offset,
			    xfer);
			if (rc != STASH_OK) {
				free(buf);
				reply_frame(OP_ERR, xfer, offset, rc, 0, NULL, 0);
				return;
			}
			{
				struct timespec ts0, ts1;
				uint64_t a, b;

				clock_gettime(CLOCK_MONOTONIC, &ts0);
				reply_frame(OP_DATA, xfer, offset, STASH_OK, want,
				    buf, want);
				clock_gettime(CLOCK_MONOTONIC, &ts1);
				a = (uint64_t)ts0.tv_sec * 1000000000ull
				    + (uint64_t)ts0.tv_nsec;
				b = (uint64_t)ts1.tv_sec * 1000000000ull
				    + (uint64_t)ts1.tv_nsec;
				stash_circuit_read_send(xfer, b - a);
			}
			free(buf);
			return;
		}
		if (op == OP_STAT) {
			struct stash_meta m;
			char et[48];
			char http[12288];
			char *text;
			int rc = stash_head(bucket, key, &m);
			int hr;

			if (rc != STASH_OK) {
				reply_frame(OP_ERR, xfer, 0, rc, 0, NULL, 0);
				return;
			}
			/* stash_head already hashed the payload. The chunk
			 * reads of this transfer must not hash it again. */
			stash_circuit_read_trust(xfer);
			hr = stash_object_http(bucket, key, http, sizeof http);
			if (hr == STASH_ERR_CRC) {
				reply_frame(OP_ERR, xfer, 0, STASH_ERR_CRC, 0,
				    NULL, 0);
				return;
			}
			if (hr != STASH_OK)
				http[0] = '\0';
			et[0] = '\0';
			if (m.etag_len == 16 || m.etag_len == 18)
				hex16(m.etag, et);
			if (m.etag_len == 18)
				snprintf(et + strlen(et),
				    sizeof et - strlen(et), "-%u",
				    (unsigned)m.etag[16] |
				    ((unsigned)m.etag[17] << 8));
			text = malloc(96 + strlen(http) + 2);
			if (text == NULL) {
				reply_frame(OP_ERR, xfer, 0, STASH_ERR_NOMEM,
				    0, NULL, 0);
				return;
			}
			snprintf(text, 96 + strlen(http) + 2, "%llu %llu %s\n%s",
			    (unsigned long long)m.size,
			    (unsigned long long)m.mtime, et, http);
			reply_frame(OP_ACK, xfer, 0, STASH_OK, 0, text,
			    strlen(text));
			free(text);
			return;
		}
		if (op == OP_ABORT) {
			stash_circuit_abort(bucket, key, tag);
			reply_frame(OP_ACK, xfer, 0, STASH_OK, 0, NULL, 0);
			return;
		}
		if (op == OP_FINISH) {
			struct stash_meta m;
			const unsigned char *d;
			char ctype[128], disp[128], cache[128], enc[128];
			unsigned char *extra = NULL;
			size_t elen = 0, o = 48;
			int rc;

			if (rawlen < 32 + 16) {
				reply_frame(OP_ERR, xfer, 0, STASH_ERR_INVAL,
				    0, NULL, 0);
				return;
			}
			d = raw;
			memset(&m, 0, sizeof m);
			m.size = get_u64(d);
			m.crc64 = get_u64(d + 8);
			m.xxh3_lo = get_u64(d + 16);
			m.xxh3_hi = get_u64(d + 24);
			memcpy(m.etag, d + 32, 16);
			m.etag_len = 16;
			m.mtime = (uint64_t)time(NULL);
			ctype[0] = disp[0] = cache[0] = enc[0] = '\0';
			if (rawlen > 48) {
				uint32_t el;

				if (take_lp(d, rawlen, &o, ctype, sizeof ctype) != 0 ||
				    take_lp(d, rawlen, &o, disp, sizeof disp) != 0 ||
				    take_lp(d, rawlen, &o, cache, sizeof cache) != 0 ||
				    take_lp(d, rawlen, &o, enc, sizeof enc) != 0 ||
				    o + 4 > rawlen) {
					reply_frame(OP_ERR, xfer, 0,
					    STASH_ERR_INVAL, 0, NULL, 0);
					return;
				}
				el = get_u32(d + o);
				o += 4;
				if ((size_t)el > 8192 || o + el != rawlen) {
					reply_frame(OP_ERR, xfer, 0,
					    STASH_ERR_INVAL, 0, NULL, 0);
					return;
				}
				elen = el;
				if (elen > 0) {
					extra = malloc(elen);
					if (extra == NULL) {
						reply_frame(OP_ERR, xfer, 0,
						    STASH_ERR_NOMEM, 0, NULL, 0);
						return;
					}
					memcpy(extra, d + o, elen);
				}
			}
			rc = stash_circuit_commit(bucket, key, tag, &m,
			    ctype, disp, cache, enc, extra, elen);
			free(extra);
			if (rc != STASH_OK)
				stash_circuit_abort(bucket, key, tag);
			reply_frame(rc == STASH_OK ? OP_ACK : OP_ERR, xfer, 0,
			    rc, 0, NULL, 0);
			return;
		}
		reply_frame(OP_ERR, xfer, 0, STASH_ERR_INVAL, 0, NULL, 0);
	}
}

static int
link_drain(struct cir_link *L)
{
	for (;;) {
		struct imsg im;
		int g = imsgbuf_get(&L->ib, &im);

		if (g == 0) {
			int r = imsgbuf_read(&L->ib);

			if (r == 0) {
				L->dead = 1;
				return -1;
			}
			if (r < 0)
				return -1;
			g = imsgbuf_get(&L->ib, &im);
			if (g == 0)
				return 0;
		}
		if (g < 0)
			return -1;
		{
			size_t len = imsg_get_len(&im);
			uint32_t typ = imsg_get_type(&im);

			if (typ == 1 && len > 0) {
				unsigned char *buf = malloc(len);

				if (buf != NULL && imsg_get_data(&im, buf, len) == 0)
					handle_frame(buf, len);
				free(buf);
			}
		}
		imsg_free(&im);
	}
}

static void
fail_link(int index)
{
	int i, live = 0;

	for (i = 0; i < CIR_LINKS; i++) {
		if (links[i].used && !links[i].dead &&
		    strcmp(links[i].station, "disk") == 0)
			live++;
	}
	for (i = 0; i < CIR_XFER; i++) {
		struct cir_xfer *x = xfers[i];

		if (x == NULL || !x->used)
			continue;
		if (live == 0 || (x->phase == PH_WAIT && x->link == index))
			xfer_fail(x, 500, NULL, "Internal Server Error", NULL);
	}
}

void
stash_circuit_pump(void)
{
	int i, steps;

	for (i = 0; i < CIR_LINKS; i++) {
		if (!links[i].used || links[i].dead)
			continue;
		if (imsgbuf_write(&links[i].ib) == -1) {
			links[i].dead = 1;
			fail_link(links[i].index);
		}
	}
	for (i = 0; i < CIR_LINKS; i++) {
		if (!links[i].used || links[i].dead)
			continue;
		if (link_drain(&links[i]) < 0)
			fail_link(links[i].index);
	}
	for (steps = 0; steps < 8; steps++) {
		int busy = 0;

		for (i = 0; i < CIR_XFER; i++) {
			struct cir_xfer *x = xfers[i];

			if (x == NULL || !x->used)
				continue;
			if (x->phase == PH_READ || x->phase == PH_HOLD) {
				put_progress(x);
				busy = 1;
			} else if (x->phase == PH_SEND) {
				get_send(x);
				busy = 1;
			}
		}
		if (!busy)
			break;
	}
}

void
stash_circuit_tick(int idle_s)
{
	time_t now = time(NULL);
	int i;

	if (idle_s < 1)
		return;
	for (i = 0; i < CIR_XFER; i++) {
		struct cir_xfer *x = xfers[i];

		if (x == NULL || !x->used || x->progress == 0)
			continue;
		if (now - x->progress < idle_s)
			continue;
		/* Headers already promised a Content-Length. Stop sending
		 * and close: a 200 would keep the socket, and the client
		 * would wait for bytes that will not come. */
		if (x->hdrs) {
			x->http = 500;
			x->bytes = x->sent;
			result_push(x);
			xfer_free(x);
		} else {
			xfer_fail(x, 408, NULL, "Request Timeout", NULL);
		}
	}
}

int
stash_circuit_nfds(void)
{
	int i, n = 0;

	for (i = 0; i < CIR_LINKS; i++) {
		if (links[i].used && !links[i].dead)
			n++;
	}
	for (i = 0; i < CIR_XFER; i++) {
		if (xfers[i] != NULL && xfers[i]->used)
			n++;
	}
	return n;
}

int
stash_circuit_fd_at(int i, int *rw)
{
	int n = 0, k, want;

	for (k = 0; k < CIR_LINKS; k++) {
		if (!links[k].used || links[k].dead)
			continue;
		want = 1;
		if (imsgbuf_queuelen(&links[k].ib) > 0)
			want |= 2;
		if (n == i) {
			if (rw)
				*rw = want;
			return links[k].fd;
		}
		n++;
	}
	for (k = 0; k < CIR_XFER; k++) {
		struct cir_xfer *x = xfers[k];

		if (x == NULL || !x->used)
			continue;
		want = 0;
		if (x->phase == PH_READ || x->phase == PH_HOLD)
			want |= 1;
		if (x->phase == PH_SEND)
			want |= 2;
		if (n == i) {
			if (rw)
				*rw = want;
			return x->fd;
		}
		n++;
	}
	return -1;
}

int
stash_circuit_take(unsigned int *id, int *http, uint64_t *bytes,
    char *etag, size_t etag_cap, char *crc, size_t crc_cap)
{
	int i;

	for (i = 0; i < 64; i++) {
		if (!results[i].used)
			continue;
		if (id)
			*id = results[i].id;
		if (http)
			*http = results[i].http;
		if (bytes)
			*bytes = results[i].bytes;
		if (etag && etag_cap)
			snprintf(etag, etag_cap, "%s", results[i].etag);
		if (crc && crc_cap)
			snprintf(crc, crc_cap, "%s", results[i].crc);
		results[i].used = 0;
		return 1;
	}
	return 0;
}

static int
copy_name(char *dst, size_t dstsz, const char *src)
{
	size_t n;

	if (src == NULL)
		src = "";
	n = strlen(src);
	if (n + 1 > dstsz)
		return -1;
	memcpy(dst, src, n + 1);
	return 0;
}

static struct cir_xfer *
start_common(int fd)
{
	struct cir_xfer *x;
	int fl;

	if (fd < 0 || stash_circuit_nlinks() < 1)
		return NULL;
	x = xfer_new();
	if (x == NULL)
		return NULL;
	x->id = xfer_seq++;
	if (xfer_seq == 0)
		xfer_seq = 1;
	x->fd = fd;
	x->progress = time(NULL);
	snprintf(x->tag, sizeof x->tag, "%u", x->id);
	{
		const char *rel = stash_place_get();

		x->place[0] = '\0';
		if (rel != NULL && rel[0] != '\0')
			snprintf(x->place, sizeof x->place, "%s", rel);
	}
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	stash_tcp_nodelay(fd, 0);
	return x;
}

static int
std_header_ok(const char *s)
{
	size_t n;

	if (s == NULL || s[0] == '\0')
		return 1;
	n = strlen(s);
	if (n > 127)
		return 0;
	if (strchr(s, '\r') != NULL || strchr(s, '\n') != NULL)
		return 0;
	return 1;
}

int
stash_circuit_start_put(int fd, const char *bucket, const char *key,
    const char *size_str, int chunked, int len_known, const char *payload_hash,
    const char *trailer, const char *ctype, const char *disp,
    const char *cache, const char *enc, const void *extra, size_t extra_len)
{
	struct cir_xfer *x = start_common(fd);
	unsigned long long sz = 0;

	if (x == NULL)
		return -1;
	if (!std_header_ok(ctype) || !std_header_ok(disp) ||
	    !std_header_ok(cache) || !std_header_ok(enc) ||
	    extra_len > 8192 || (extra_len > 0 && extra == NULL)) {
		x->used = 0;
		return -1;
	}
	if (copy_name(x->bucket, sizeof x->bucket, bucket) != 0 ||
	    copy_name(x->key, sizeof x->key, key) != 0) {
		x->used = 0;
		return -1;
	}
	if (ctype != NULL)
		snprintf(x->ctype, sizeof x->ctype, "%s", ctype);
	if (disp != NULL)
		snprintf(x->cdisp, sizeof x->cdisp, "%s", disp);
	if (cache != NULL)
		snprintf(x->ccache, sizeof x->ccache, "%s", cache);
	if (enc != NULL)
		snprintf(x->cenc, sizeof x->cenc, "%s", enc);
	if (extra_len > 0) {
		x->uextra = malloc(extra_len);
		if (x->uextra == NULL) {
			x->used = 0;
			return -1;
		}
		memcpy(x->uextra, extra, extra_len);
		x->uextra_len = extra_len;
	}
	if (size_str != NULL && size_str[0] != '\0')
		sz = strtoull(size_str, NULL, 10);
	x->kind = 1;
	x->chunked = chunked ? 1 : 0;
	x->len_known = len_known ? 1 : 0;
	x->size = (uint64_t)sz;
	if (payload_hash != NULL)
		snprintf(x->ph, sizeof x->ph, "%s", payload_hash);
	stash_body_init(&x->body, fd, x->chunked);
	if (x->len_known) {
		x->body.have_expect = 1;
		x->body.expect_len = x->size;
	}
	if (trailer != NULL && trailer[0] != '\0') {
		snprintf(x->trailer, sizeof x->trailer, "%s", trailer);
		x->body.trailer_decl = x->trailer;
	}
	x->dg = stash_digest_new();
	if (x->dg == NULL) {
		free(x->uextra);
		x->uextra = NULL;
		x->used = 0;
		return -1;
	}
	MD5_Init(&x->md5);
	SHA256_Init(&x->sha);
	XXH3_128bits_reset(&x->xxh);
	x->crc = CRC64_NVME_INIT;
	x->phase = PH_READ;
	return (int)x->id;
}

int
stash_circuit_start_get(int fd, const char *bucket, const char *key,
    const char *range)
{
	struct cir_xfer *x = start_common(fd);
	unsigned char pay[8 + CIR_NAME + CIR_KEY + 64];
	size_t names;

	if (x == NULL)
		return -1;
	if (copy_name(x->bucket, sizeof x->bucket, bucket) != 0 ||
	    copy_name(x->key, sizeof x->key, key) != 0) {
		x->used = 0;
		return -1;
	}
	if (range != NULL)
		snprintf(x->range, sizeof x->range, "%s", range);
	x->kind = 2;
	x->phase = PH_STAT;
	if (names_pack(pay, sizeof pay, x->bucket, x->key, "", x->place,
	    NULL, 0, &names) != 0 ||
	    send_op(x, OP_STAT, 0, 0, pay, names) != 1) {
		x->used = 0;
		return -1;
	}
	return (int)x->id;
}

int
stash_circuit_shuttle_queued(void)
{
	if (!links[0].used || links[0].dead)
		return 0;
	return imsgbuf_queuelen(&links[0].ib) > 0 ? 1 : 0;
}

int
stash_circuit_shuttle_once(void)
{
	if (!links[0].used || links[0].dead)
		return -1;
	if (link_drain(&links[0]) < 0)
		return -1;
	if (imsgbuf_write(&links[0].ib) == -1) {
		links[0].dead = 1;
		return -1;
	}
	return 0;
}
