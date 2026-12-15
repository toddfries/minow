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
 * libstash - small HTTP responses and ListBucketResult
 * ISC License
 * Listing metadata is written from C. Object bytes are not.
 */

#include "stash.h"
#include "objv2.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_close_after;
static int g_resp_status;
static uint64_t g_resp_bytes;

void
stash_conn_set_close(int close_after)
{
	g_close_after = close_after ? 1 : 0;
}

int
stash_conn_is_close(void)
{
	return g_close_after;
}

void
stash_resp_reset(void)
{
	g_resp_status = 0;
	g_resp_bytes = 0;
	stash_conn_broken_reset();
}

int
stash_resp_status(void)
{
	return g_resp_status;
}

uint64_t
stash_resp_bytes(void)
{
	return g_resp_bytes;
}

int
stash_http_header(int fd, int status, const char *reason, uint64_t content_length,
    const char *extra)
{
	char hdr[1024];
	int n;
	const char *conn;

	if (fd < 0 || status < 100 || status > 599)
		return -1;
	/* Keep-alive unless net marked this client fd as the last response
	 * on its connection (stash_conn_close). */
	conn = stash_conn_is_close() ? "Connection: close\r\n" : "";
	g_resp_status = status;
	g_resp_bytes = content_length;
	if (stash_fs_trace_fd >= 0) {
		char st[8];

		snprintf(st, sizeof st, "%d", status);
		stash_fs_trace("reply", st, NULL);
	}
	if (reason == NULL || reason[0] == '\0')
		reason = "OK";
	if (strchr(reason, '\r') != NULL || strchr(reason, '\n') != NULL)
		return -1;
	if (extra == NULL)
		extra = "";
	n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "Content-Length: %llu\r\n"
	    "%s"
	    "%s"
	    "\r\n",
	    status, reason, (unsigned long long)content_length, conn, extra);
	if (n < 0 || (size_t)n >= sizeof(hdr))
		return -1;
	return stash_write_full(fd, hdr, (size_t)n);
}

int
stash_http_open(int fd, int status, const char *reason, const char *extra)
{
	char hdr[1024];
	int n;

	if (fd < 0 || status < 100 || status > 599)
		return -1;
	stash_conn_set_close(1);
	g_resp_status = status;
	g_resp_bytes = 0;
	if (reason == NULL || reason[0] == '\0')
		reason = "OK";
	if (strchr(reason, '\r') != NULL || strchr(reason, '\n') != NULL)
		return -1;
	if (extra == NULL)
		extra = "";
	n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "%s"
	    "Connection: close\r\n"
	    "\r\n",
	    status, reason, extra);
	if (n < 0 || (size_t)n >= sizeof(hdr))
		return -1;
	return stash_write_full(fd, hdr, (size_t)n);
}

int
stash_http_simple(int fd, int status, const char *reason, const char *extra,
    const void *body, size_t body_len)
{
	if (body_len > 0 && body == NULL)
		return -1;
	if (stash_http_header(fd, status, reason, (uint64_t)body_len, extra) != 0)
		return -1;
	if (body_len == 0)
		return 0;
	return stash_write_full(fd, body, body_len);
}

struct xmlbuf {
	char *p;
	size_t n;
	size_t cap;
};

static int
xb_add(struct xmlbuf *b, const char *s, size_t n)
{
	size_t nc;
	char *np;

	if (n > 8 * 1024 * 1024 || b->n + n + 1 < b->n)
		return -1;
	if (b->n + n + 1 > b->cap) {
		nc = b->cap ? b->cap * 2 : 4096;
		while (nc < b->n + n + 1) {
			if (nc > 8 * 1024 * 1024)
				return -1;
			nc *= 2;
		}
		np = realloc(b->p, nc);
		if (np == NULL)
			return -1;
		b->p = np;
		b->cap = nc;
	}
	if (n > 0)
		memcpy(b->p + b->n, s, n);
	b->n += n;
	b->p[b->n] = '\0';
	return 0;
}

static int
xb_str(struct xmlbuf *b, const char *s)
{
	return xb_add(b, s, strlen(s));
}

static int
xb_escape(struct xmlbuf *b, const char *s)
{
	const unsigned char *p;

	for (p = (const unsigned char *)s; *p; p++) {
		const char *rep = NULL;
		char one[1];

		if (*p == '&')
			rep = "&amp;";
		else if (*p == '<')
			rep = "&lt;";
		else if (*p == '>')
			rep = "&gt;";
		else if (*p == '"')
			rep = "&quot;";
		if (rep != NULL) {
			if (xb_str(b, rep) != 0)
				return -1;
		} else {
			one[0] = (char)*p;
			if (xb_add(b, one, 1) != 0)
				return -1;
		}
	}
	return 0;
}

static int
name_skip(const char *name)
{
	size_t n;

	if (name[0] == '\0' || name[0] == '.')
		return 1;
	n = strlen(name);
	if (n >= 5 && strcmp(name + n - 5, ".meta") == 0)
		return 1;
	if (strstr(name, ".tmp.") != NULL)
		return 1;
	return 0;
}

struct list_item {
	char *name;
	int common;
	unsigned long long size;
	time_t mtime;
};

static int
item_cmp(const void *a, const void *b)
{
	const struct list_item *x = a;
	const struct list_item *y = b;
	int c = strcmp(x->name, y->name);
	if (c != 0)
		return c;
	return x->common - y->common;
}

static int
item_add(struct list_item **items, size_t *n, size_t *cap, const char *name,
    int common, unsigned long long size, time_t mtime)
{
	size_t i;

	for (i = 0; i < *n; i++) {
		if (strcmp((*items)[i].name, name) == 0)
			return 0;
	}
	if (*n == *cap) {
		size_t nc = *cap ? *cap * 2 : 64;
		struct list_item *ni = realloc(*items, nc * sizeof(*ni));
		if (ni == NULL)
			return -1;
		*items = ni;
		*cap = nc;
	}
	(*items)[*n].name = strdup(name);
	if ((*items)[*n].name == NULL)
		return -1;
	(*items)[*n].common = common;
	(*items)[*n].size = size;
	(*items)[*n].mtime = mtime;
	(*n)++;
	return 0;
}

/* A v2 file's st_size includes the fixed header. List the payload. */
static unsigned long long
listed_size(const char *path, const struct stat *st)
{
	unsigned char mag[4];
	int fd;
	ssize_t n;

	if (st->st_size < OBJV2_HDR)
		return (unsigned long long)st->st_size;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return (unsigned long long)st->st_size;
	n = read(fd, mag, sizeof mag);
	close(fd);
	if (n == 4 && mag[0] == 'M' && mag[1] == '2' && mag[2] == 2 &&
	    mag[3] == 0)
		return (unsigned long long)st->st_size - OBJV2_HDR;
	return (unsigned long long)st->st_size;
}

static int
walk_dir(const char *dirpath, const char *rel, const char *prefix,
    const char *delim, struct list_item **items, size_t *n, size_t *cap)
{
	DIR *dir;
	struct dirent *ent;
	size_t prelen = prefix ? strlen(prefix) : 0;

	dir = opendir(dirpath);
	if (dir == NULL)
		return 0;
	while ((ent = readdir(dir)) != NULL) {
		char path[1200];
		char key[1200];
		struct stat st;
		int kn;

		if (ent->d_name[0] == '.')
			continue;
		if (strcmp(ent->d_name, ".multipart") == 0)
			continue;
		kn = snprintf(path, sizeof path, "%s/%s", dirpath, ent->d_name);
		if (kn < 0 || (size_t)kn >= sizeof path)
			continue;
		if (rel[0] == '\0')
			kn = snprintf(key, sizeof key, "%s", ent->d_name);
		else
			kn = snprintf(key, sizeof key, "%s/%s", rel, ent->d_name);
		if (kn < 0 || (size_t)kn >= sizeof key)
			continue;
		if (name_skip(ent->d_name) && !S_ISDIR(lstat(path, &st) == 0 ? st.st_mode : 0))
			continue;
		if (lstat(path, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			if (walk_dir(path, key, prefix, delim, items, n, cap) != 0) {
				closedir(dir);
				return -1;
			}
			continue;
		}
		if (!S_ISREG(st.st_mode))
			continue;
		if (name_skip(ent->d_name))
			continue;
		if (prelen > 0 && strncmp(key, prefix, prelen) != 0)
			continue;
		if (delim != NULL && delim[0] != '\0') {
			const char *rest = key + prelen;
			const char *hit = strstr(rest, delim);
			if (hit != NULL) {
				char common[1200];
				size_t clen = (size_t)(hit - key) + strlen(delim);
				if (clen >= sizeof common)
					continue;
				memcpy(common, key, clen);
				common[clen] = '\0';
				if (item_add(items, n, cap, common, 1, 0, 0) != 0) {
					closedir(dir);
					return -1;
				}
				continue;
			}
		}
		if (item_add(items, n, cap, key, 0, listed_size(path, &st),
		    st.st_mtime) != 0) {
			closedir(dir);
			return -1;
		}
	}
	closedir(dir);
	return 0;
}

/* XML-escape s; when url is set, percent-encode first (S3 encoding-type=url:
 * every byte except A-Z a-z 0-9 - _ . ~ and '/'). */
static int
xb_escape_enc(struct xmlbuf *b, const char *s, int url)
{
	static const char hex[] = "0123456789ABCDEF";
	const unsigned char *p;

	if (!url)
		return xb_escape(b, s);
	for (p = (const unsigned char *)s; *p; p++) {
		unsigned char c = *p;
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
		    c == '~' || c == '/') {
			char one[1];
			one[0] = (char)c;
			if (xb_add(b, one, 1) != 0)
				return -1;
		} else {
			char pct[3];
			pct[0] = '%';
			pct[1] = hex[c >> 4];
			pct[2] = hex[c & 0xf];
			if (xb_add(b, pct, 3) != 0)
				return -1;
		}
	}
	return 0;
}

/* ListObjectsV2 (the original entry point; unchanged output). */
int
stash_http_list(int fd, const char *bucket, const char *prefix,
    const char *delimiter, int max_keys, const char *continuation)
{
	return stash_http_list_v(fd, bucket, prefix, delimiter, max_keys,
	    continuation, 2, "");
}

int
stash_http_list_v(int fd, const char *bucket, const char *prefix,
    const char *delimiter, int max_keys, const char *continuation,
    int list_version, const char *encoding)
{
	struct list_item *items = NULL;
	size_t n = 0, cap = 0, i, shown = 0, start = 0;
	struct xmlbuf xb;
	char dirpath[1024];
	int disks, d, rc, truncated = 0;
	char countb[32], maxb[32];
	int url_encode = 0;

	if (fd < 0)
		return -1;
	if (prefix == NULL)
		prefix = "";
	if (delimiter == NULL)
		delimiter = "";
	if (continuation == NULL)
		continuation = "";
	if (encoding == NULL)
		encoding = "";
	url_encode = strcmp(encoding, "url") == 0;
	/* max-keys=0 asks for an empty page (S3: no keys, not truncated).
	 * Only a negative or oversize value falls back to 1000. */
	if (max_keys < 0 || max_keys > 1000)
		max_keys = 1000;
	if (stash_bucket_dir(dirpath, sizeof dirpath, bucket) != 0)
		return stash_http_simple(fd, 400, "Bad Request", "", "", 0);

	disks = stash_ndisks();
	if (disks < 1)
		disks = 1;
	for (d = 0; d < disks; d++) {
		const char *root = stash_disk(d);
		int pn;
		if (root == NULL)
			continue;
		pn = snprintf(dirpath, sizeof dirpath, "%s/%s", root, bucket);
		if (pn < 0 || (size_t)pn >= sizeof dirpath)
			continue;
		if (walk_dir(dirpath, "", prefix, delimiter, &items, &n, &cap) != 0) {
			for (i = 0; i < n; i++)
				free(items[i].name);
			free(items);
			return stash_http_simple(fd, 500, "Internal Server Error",
			    "", "", 0);
		}
	}
	if (n > 1)
		qsort(items, n, sizeof(items[0]), item_cmp);
	if (continuation[0] != '\0') {
		for (start = 0; start < n; start++) {
			if (strcmp(items[start].name, continuation) > 0)
				break;
		}
	}

	memset(&xb, 0, sizeof xb);
	snprintf(maxb, sizeof maxb, "%d", max_keys);
	if (xb_str(&xb, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<ListBucketResult>\n  <Name>") != 0 ||
	    xb_escape(&xb, bucket) != 0 ||
	    xb_str(&xb, "</Name>\n  <Prefix>") != 0 ||
	    xb_escape_enc(&xb, prefix, url_encode) != 0 ||
	    xb_str(&xb, "</Prefix>\n") != 0 ||
	    (list_version == 1 &&
	    (xb_str(&xb, "  <Marker>") != 0 ||
	    xb_escape_enc(&xb, continuation, url_encode) != 0 ||
	    xb_str(&xb, "</Marker>\n") != 0)) ||
	    xb_str(&xb, "  <Delimiter>") != 0 ||
	    xb_escape_enc(&xb, delimiter, url_encode) != 0 ||
	    xb_str(&xb, "</Delimiter>\n  <MaxKeys>") != 0 ||
	    xb_str(&xb, maxb) != 0 ||
	    xb_str(&xb, "</MaxKeys>\n") != 0) {
		rc = -1;
		goto done;
	}

	for (i = start; max_keys > 0 && i < n; i++) {
		if ((int)shown >= max_keys) {
			truncated = 1;
			break;
		}
		if (items[i].common) {
			if (xb_str(&xb, "  <CommonPrefixes>\n    <Prefix>") != 0 ||
			    xb_escape_enc(&xb, items[i].name, url_encode) != 0 ||
			    xb_str(&xb, "</Prefix>\n  </CommonPrefixes>\n") != 0) {
				rc = -1;
				goto done;
			}
		} else {
			struct tm tm;
			char ts[32], sizeb[32];
			if (gmtime_r(&items[i].mtime, &tm) == NULL)
				continue;
			if (strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
				continue;
			snprintf(sizeb, sizeof sizeb, "%llu", items[i].size);
			if (xb_str(&xb, "  <Contents>\n    <Key>") != 0 ||
			    xb_escape_enc(&xb, items[i].name, url_encode) != 0 ||
			    xb_str(&xb, "</Key>\n    <Size>") != 0 ||
			    xb_str(&xb, sizeb) != 0 ||
			    xb_str(&xb, "</Size>\n    <LastModified>") != 0 ||
			    xb_str(&xb, ts) != 0 ||
			    xb_str(&xb, "</LastModified>\n  </Contents>\n") != 0) {
				rc = -1;
				goto done;
			}
		}
		shown++;
	}
	snprintf(countb, sizeof countb, "%zu", shown);
	if (url_encode &&
	    xb_str(&xb, "  <EncodingType>url</EncodingType>\n") != 0) {
		rc = -1;
		goto done;
	}
	if (list_version == 1) {
		/* V1: no KeyCount, no continuation token. NextMarker is the last
		 * entry returned (object key or common prefix), sent whenever the
		 * listing is truncated. */
		if (xb_str(&xb, "  <IsTruncated>") != 0 ||
		    xb_str(&xb, truncated ? "true" : "false") != 0 ||
		    xb_str(&xb, "</IsTruncated>\n") != 0) {
			rc = -1;
			goto done;
		}
		if (truncated && i > 0) {
			if (xb_str(&xb, "  <NextMarker>") != 0 ||
			    xb_escape_enc(&xb, items[i - 1].name, url_encode) != 0 ||
			    xb_str(&xb, "</NextMarker>\n") != 0) {
				rc = -1;
				goto done;
			}
		}
	} else {
		if (xb_str(&xb, "  <KeyCount>") != 0 || xb_str(&xb, countb) != 0 ||
		    xb_str(&xb, "</KeyCount>\n  <IsTruncated>") != 0 ||
		    xb_str(&xb, truncated ? "true" : "false") != 0 ||
		    xb_str(&xb, "</IsTruncated>\n") != 0) {
			rc = -1;
			goto done;
		}
		if (truncated && i > 0) {
			if (xb_str(&xb, "  <NextContinuationToken>") != 0 ||
			    xb_escape(&xb, items[i - 1].name) != 0 ||
			    xb_str(&xb, "</NextContinuationToken>\n") != 0) {
				rc = -1;
				goto done;
			}
		}
	}
	if (xb_str(&xb, "</ListBucketResult>\n") != 0) {
		rc = -1;
		goto done;
	}
	rc = stash_http_simple(fd, 200, "OK", "Content-Type: application/xml\r\n",
	    xb.p, xb.n);
	free(xb.p);
	xb.p = NULL;

done:
	for (i = 0; i < n; i++)
		free(items[i].name);
	free(items);
	if (rc < 0) {
		free(xb.p);
		return stash_http_simple(fd, 500, "Internal Server Error", "", "", 0);
	}
	return rc;
}
