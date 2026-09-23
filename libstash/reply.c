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

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

int
stash_http_header(int fd, int status, const char *reason, uint64_t content_length,
    const char *extra)
{
	char hdr[1024];
	int n;

	if (fd < 0 || status < 100 || status > 599)
		return -1;
	if (reason == NULL || reason[0] == '\0')
		reason = "OK";
	if (strchr(reason, '\r') != NULL || strchr(reason, '\n') != NULL)
		return -1;
	if (extra == NULL)
		extra = "";
	n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "Content-Length: %llu\r\n"
	    "Connection: close\r\n"
	    "%s"
	    "\r\n",
	    status, reason, (unsigned long long)content_length, extra);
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

int
stash_http_list(int fd, const char *bucket, const char *prefix)
{
	char dirpath[1024];
	DIR *dir;
	struct dirent *ent;
	struct xmlbuf xb;
	int rc;

	if (fd < 0)
		return -1;
	if (prefix == NULL)
		prefix = "";
	if (stash_bucket_dir(dirpath, sizeof(dirpath), bucket) != 0)
		return stash_http_simple(fd, 400, "Bad Request", "", "", 0);

	dir = opendir(dirpath);
	if (dir == NULL) {
		return stash_http_simple(fd, 404, "Not Found", "", "", 0);
	}

	memset(&xb, 0, sizeof(xb));
	if (xb_str(&xb, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<ListBucketResult>\n") != 0) {
		closedir(dir);
		free(xb.p);
		return stash_http_simple(fd, 500, "Internal Server Error", "", "", 0);
	}

	while ((ent = readdir(dir)) != NULL) {
		char path[1200];
		struct stat st;
		struct tm tm;
		time_t mt;
		char ts[32];
		char sizeb[32];
		int n;

		if (name_skip(ent->d_name))
			continue;
		if (prefix[0] != '\0' &&
		    strncmp(ent->d_name, prefix, strlen(prefix)) != 0)
			continue;
		n = snprintf(path, sizeof(path), "%s/%s", dirpath, ent->d_name);
		if (n < 0 || (size_t)n >= sizeof(path))
			continue;
		if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
			continue;
		mt = st.st_mtime;
		if (gmtime_r(&mt, &tm) == NULL)
			continue;
		if (strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
			continue;
		snprintf(sizeb, sizeof(sizeb), "%llu",
		    (unsigned long long)st.st_size);
		if (xb_str(&xb, "  <Contents>\n    <Key>") != 0 ||
		    xb_escape(&xb, ent->d_name) != 0 ||
		    xb_str(&xb, "</Key>\n    <Size>") != 0 ||
		    xb_str(&xb, sizeb) != 0 ||
		    xb_str(&xb, "</Size>\n    <LastModified>") != 0 ||
		    xb_str(&xb, ts) != 0 ||
		    xb_str(&xb, "</LastModified>\n  </Contents>\n") != 0) {
			closedir(dir);
			free(xb.p);
			return stash_http_simple(fd, 500, "Internal Server Error",
			    "", "", 0);
		}
	}
	closedir(dir);
	if (xb_str(&xb, "</ListBucketResult>\n") != 0) {
		free(xb.p);
		return stash_http_simple(fd, 500, "Internal Server Error", "", "", 0);
	}
	rc = stash_http_simple(fd, 200, "OK", "Content-Type: application/xml\r\n",
	    xb.p, xb.n);
	free(xb.p);
	return rc;
}
