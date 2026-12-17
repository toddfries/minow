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

#include "stash.h"
#include "catalog.h"
#include "objv2.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/file.h>
#include <unistd.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

static unsigned pub_seq;
static __thread void (*pub_pace)(size_t);
static __thread int pub_store_file;
static __thread char pub_file_sha[41];
static __thread int64_t pub_verified;
static uint64_t patrol_files_n;
static uint64_t patrol_bytes_n;

void
stash_patrol_account(uint64_t bytes)
{
	patrol_files_n++;
	patrol_bytes_n += bytes;
}

void
stash_patrol_totals(uint64_t *files, uint64_t *bytes)
{
	if (files != NULL)
		*files = patrol_files_n;
	if (bytes != NULL)
		*bytes = patrol_bytes_n;
}

static void
publish_pace(size_t n)
{
	if (pub_pace != NULL && n > 0)
		pub_pace(n);
}

static int
copy_span(int in, off_t in_off, int out, off_t out_off, uint64_t len,
    struct stash_leafhash *leaf)
{
	unsigned char buf[65536];
	off_t dirty = out_off;
	off_t seen = in_off;

	while (len > 0) {
		size_t want = sizeof buf;
		ssize_t n;

		if ((uint64_t)want > len)
			want = (size_t)len;
		n = pread(in, buf, want, in_off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		publish_pace((size_t)n);
		if (pwrite(out, buf, (size_t)n, out_off) != n && n > 0) {
			/* short pwrite */
			ssize_t left = n;
			const unsigned char *p = buf;
			while (left > 0) {
				ssize_t w = pwrite(out, p, (size_t)left, out_off);
				if (w < 0) {
					if (errno == EINTR)
						continue;
					return -1;
				}
				if (w == 0)
					return -1;
				p += w;
				left -= w;
				out_off += w;
			}
		} else {
			out_off += n;
		}
		if (leaf != NULL && stash_leafhash_update(leaf, buf, (size_t)n) != 0)
			return -1;
		in_off += n;
		len -= (uint64_t)n;
		stash_pace_dirty(out, &dirty, out_off);
		if (in_off - seen >= (off_t)64 * 1024 * 1024) {
			stash_forget_read(in, seen, in_off);
			seen = in_off;
		}
	}
	stash_forget_read(in, seen, in_off);
	return 0;
}

static int
open_db(const char *disk, const char *bucket, stash_catalog **out)
{
	char path[1100];

	if (stash_catalog_path(path, sizeof path, disk, bucket) != 0)
		return STASH_ERR_INVAL;
	if (stash_catalog_open(path, out) != 0)
		return STASH_ERR_IO;
	return STASH_OK;
}

static void
put_field(char *dst, size_t cap, const char *src)
{
	if (src == NULL)
		return;
	snprintf(dst, cap, "%s", src);
}

static void
rec_from_meta(struct stash_catrec *r, const struct stash_meta *m,
    const char *sha, const char *ctype, const char *disp, const char *cache,
    const char *enc, const void *extra, size_t extra_len)
{
	memset(r, 0, sizeof *r);
	r->size = m->size;
	r->mtime = m->mtime ? m->mtime : (uint64_t)time(NULL);
	r->crc64 = m->crc64;
	r->xxh_lo = m->xxh3_lo;
	r->xxh_hi = m->xxh3_hi;
	r->etag_len = m->etag_len > 0 ? m->etag_len : 16;
	if (r->etag_len > 18)
		r->etag_len = 18;
	memcpy(r->etag, m->etag, (size_t)r->etag_len);
	if (sha)
		snprintf(r->obj_sha1, sizeof r->obj_sha1, "%s", sha);
	put_field(r->content_type, sizeof r->content_type, ctype);
	put_field(r->content_disp, sizeof r->content_disp, disp);
	put_field(r->cache_control, sizeof r->cache_control, cache);
	put_field(r->content_enc, sizeof r->content_enc, enc);
	if (extra && extra_len > 0) {
		if (extra_len > sizeof r->extra)
			extra_len = sizeof r->extra;
		memcpy(r->extra, extra, extra_len);
		r->extra_len = extra_len;
	}
}

/* Publish one disk. payload_fd holds the object bytes at payload_off.
 * obj_hex non-NULL is copied and the payload is not hashed again. */
static int
publish_disk(const char *disk, const char *bucket, const char *key,
    int payload_fd, off_t payload_off, uint64_t payload_len,
    const struct stash_meta *meta, const char *obj_hex,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len)
{
	char obj[1024], tmp[1200], dbp[1100];
	stash_catalog *cat = NULL;
	struct stash_catrec rec;
	int fd = -1, rc = STASH_ERR_IO;
	char sha[41];

	if (stash_object_path(obj, sizeof obj, disk, bucket, key) != 0)
		return STASH_ERR_INVAL;
	if (stash_mkdir_for(obj) != 0)
		return STASH_ERR_IO;
	snprintf(tmp, sizeof tmp, "%s.tmp.v2.%d.%u", obj, (int)getpid(),
	    pub_seq++);
	fd = open(tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd < 0)
		return STASH_ERR_IO;
	if (ftruncate(fd, (off_t)(OBJV2_HDR + payload_len)) != 0)
		goto out;
	{
		struct stash_leafhash leaf;

		if (obj_hex == NULL)
			stash_leafhash_init(&leaf, pub_store_file);
		if (payload_len > 0 &&
		    copy_span(payload_fd, payload_off, fd, OBJV2_HDR,
		    payload_len, obj_hex == NULL ? &leaf : NULL) != 0)
			goto out;
		if (obj_hex == NULL &&
		    stash_leafhash_final(&leaf, sha,
		    pub_store_file ? pub_file_sha : NULL) != 0)
			goto out;
	}
	if (open_db(disk, bucket, &cat) != STASH_OK)
		goto out;
	if (stash_catalog_begin(cat) != 0)
		goto out;
	rec_from_meta(&rec, meta, obj_hex ? obj_hex : sha, ctype, disp, cache, enc,
	    extra, extra_len);
	if (pub_store_file && pub_file_sha[0] != '\0') {
		snprintf(rec.file_sha1, sizeof rec.file_sha1, "%s", pub_file_sha);
		rec.verified_at = pub_verified;
	}
	if (obj_hex == NULL)
		obj_hex = rec.obj_sha1;
	if (stash_catalog_upsert(cat, key, &rec) != 0)
		goto out;
	if (objv3_seal(fd, rec.rowid, obj_hex) != 0)
		goto out;
	if (stash_fsync_file(fd, tmp) != 0)
		goto out;
	if (stash_catalog_commit(cat) != 0)
		goto out;
	stash_catalog_close(cat);
	cat = NULL;
	if (stash_catalog_path(dbp, sizeof dbp, disk, bucket) == 0)
		stash_fs_trace("catalog", dbp, NULL);
	if (stash_test_rename_delay() > 0)
		usleep(stash_test_rename_delay() * 1000);
	close(fd);
	fd = -1;
	if (stash_rename_file(tmp, obj) != 0) {
		unlink(tmp);
		return STASH_ERR_IO;
	}
	if (stash_dirsync_file(obj) != 0)
		return STASH_ERR_IO;
	return STASH_OK;
out:
	if (cat) {
		stash_catalog_rollback(cat);
		stash_catalog_close(cat);
	}
	if (fd >= 0)
		close(fd);
	unlink(tmp);
	return rc;
}

int
stash_publish_inplace(const char *bucket, const char *key, int fd,
    const char *tmp_path, uint64_t payload_len, const struct stash_meta *meta,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len, const char *root_hex)
{
	char obj[1024];
	const char *disk;
	int primary;

	if (meta == NULL || tmp_path == NULL || tmp_path[0] == '\0')
		return STASH_ERR_INVAL;
	primary = stash_disk_index(key);
	disk = stash_disk(primary);
	if (disk == NULL)
		disk = stash_disk(0);
	if (stash_object_path(obj, sizeof obj, disk, bucket, key) != 0)
		return STASH_ERR_INVAL;
	/* publish_disk seals a file it created. Hand it this fd by
	 * letting it copy only when the bytes are not already in place.
	 * Here they are: run the same seal by a zero-length copy from
	 * the file onto itself is wrong. Call publish_disk's seal by
	 * copying from this fd only for mirror disks, after sealing. */
	{
		stash_catalog *cat = NULL;
		struct stash_catrec rec;
		char sha[41], dbp[1100];
		int rc = STASH_ERR_IO;

		if (open_db(disk, bucket, &cat) != STASH_OK)
			goto fail;
		if (stash_catalog_begin(cat) != 0)
			goto fail;
		rec_from_meta(&rec, meta, "", ctype, disp, cache, enc,
		    extra, extra_len);
		if (root_hex != NULL && strlen(root_hex) == 40)
			snprintf(sha, sizeof sha, "%s", root_hex);
		else if (stash_leafhash_fd(fd, OBJV2_HDR, payload_len, sha,
		    NULL, pub_pace) != 0)
			goto fail;
		snprintf(rec.obj_sha1, sizeof rec.obj_sha1, "%s", sha);
		if (stash_catalog_upsert(cat, key, &rec) != 0)
			goto fail;
		if (objv3_seal(fd, rec.rowid, rec.obj_sha1) != 0)
			goto fail;
		if (stash_fsync_file(fd, tmp_path) != 0)
			goto fail;
		if (stash_catalog_commit(cat) != 0)
			goto fail;
		stash_catalog_close(cat);
		cat = NULL;
		if (stash_catalog_path(dbp, sizeof dbp, disk, bucket) == 0)
			stash_fs_trace("catalog", dbp, NULL);
		if (stash_test_rename_delay() > 0)
			usleep(stash_test_rename_delay() * 1000);
		if (stash_rename_file(tmp_path, obj) != 0) {
			unlink(tmp_path);
			return STASH_ERR_IO;
		}
		if (stash_dirsync_file(obj) != 0)
			return STASH_ERR_IO;
		if (stash_ndisks() > 1) {
			int mirror = open(obj, O_RDONLY | O_CLOEXEC);
			int i, nd = stash_ndisks();

			if (mirror < 0)
				return STASH_ERR_IO;
			for (i = 0; i < nd; i++) {
				int d = (primary + i) % nd;
				if (d == primary)
					continue;
				rc = publish_disk(stash_disk(d), bucket, key,
				    mirror, OBJV2_HDR, payload_len, meta,
				    rec.obj_sha1, ctype, disp, cache, enc,
				    extra, extra_len);
				if (rc != STASH_OK) {
					close(mirror);
					return rc;
				}
			}
			close(mirror);
		}
		return STASH_OK;
fail:
		if (cat) {
			stash_catalog_rollback(cat);
			stash_catalog_close(cat);
		}
		unlink(tmp_path);
		return rc;
	}
}

int
stash_publish(const char *bucket, const char *key, int fd,
    off_t payload_off, uint64_t payload_len, const struct stash_meta *meta,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len)
{
	int nd = stash_ndisks();
	int primary, i, opened = -1;
	int src = fd;
	off_t off = payload_off;

	if (nd < 1)
		nd = 1;
	primary = stash_disk_index(key);
	for (i = 0; i < nd; i++) {
		int d = (primary + i) % nd;
		const char *disk = stash_disk(d);
		int rc = publish_disk(disk, bucket, key, src, off, payload_len,
		    meta, NULL, ctype, disp, cache, enc, extra, extra_len);
		char path[1024];

		if (rc != STASH_OK) {
			if (opened >= 0)
				close(opened);
			return rc;
		}
		if (i + 1 < nd) {
			if (stash_object_path(path, sizeof path, disk, bucket, key) != 0)
				return STASH_ERR_INVAL;
			if (opened >= 0)
				close(opened);
			opened = open(path, O_RDONLY | O_CLOEXEC);
			if (opened < 0)
				return STASH_ERR_IO;
			src = opened;
			off = OBJV2_HDR;
		}
	}
	if (opened >= 0)
		close(opened);
	return STASH_OK;
}

static int
unlink_obj(const char *disk, const char *bucket, const char *key)
{
	char obj[1024];
	stash_catalog *cat = NULL;

	if (stash_object_path(obj, sizeof obj, disk, bucket, key) != 0)
		return STASH_ERR_INVAL;
	if (unlink(obj) != 0 && errno != ENOENT)
		return STASH_ERR_IO;
	if (open_db(disk, bucket, &cat) == STASH_OK) {
		if (stash_catalog_begin(cat) == 0 &&
		    stash_catalog_delete(cat, key) == 0 &&
		    stash_catalog_commit(cat) == 0) {
			stash_catalog_close(cat);
			stash_dirsync_file(obj);
			return STASH_OK;
		}
		stash_catalog_rollback(cat);
		stash_catalog_close(cat);
		return STASH_ERR_IO;
	}
	stash_dirsync_file(obj);
	return STASH_OK;
}

int
stash_object_remove(const char *bucket, const char *key)
{
	int nd = stash_ndisks();
	int i;

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		int rc = unlink_obj(stash_disk(i), bucket, key);

		if (rc != STASH_OK)
			return rc;
	}
	return STASH_OK;
}

int
stash_object_move(const char *src_bucket, const char *src_key,
    const char *dst_bucket, const char *dst_key)
{
	char src[1024];
	char objhex[41], hdrhex[41];
	struct stat st;
	struct stash_meta meta;
	stash_catalog *cat = NULL;
	struct stash_catrec rec;
	int fd, nd, primary, i, rc;
	uint64_t rowid, len;

	memset(&rec, 0, sizeof rec);
	if (stash_find_object(src, sizeof src, src_bucket, src_key) != 0)
		return STASH_ERR_NOTFOUND;
	fd = open(src, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return STASH_ERR_NOTFOUND;
	if (objv2_verify(fd, &rowid, objhex, hdrhex) != 0) {
		close(fd);
		return STASH_ERR_CRC;
	}
	if (fstat(fd, &st) != 0 || st.st_size < OBJV2_HDR) {
		close(fd);
		return STASH_ERR_IO;
	}
	len = (uint64_t)st.st_size - OBJV2_HDR;
	memset(&meta, 0, sizeof meta);
	meta.size = len;
	meta.mtime = (uint64_t)time(NULL);
	/* Carry checksums and headers from the source row when present. */
	primary = stash_disk_index(src_key);
	if (open_db(stash_disk(primary), src_bucket, &cat) == STASH_OK) {
		if (stash_catalog_get(cat, src_key, &rec) == 0) {
			meta.crc64 = rec.crc64;
			meta.xxh3_lo = rec.xxh_lo;
			meta.xxh3_hi = rec.xxh_hi;
			meta.etag_len = rec.etag_len;
			memcpy(meta.etag, rec.etag, (size_t)rec.etag_len);
			meta.size = rec.size;
		}
		stash_catalog_close(cat);
		cat = NULL;
	}
	nd = stash_ndisks();
	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		int d = (stash_disk_index(dst_key) + i) % nd;

		rc = publish_disk(stash_disk(d), dst_bucket, dst_key, fd,
		    OBJV2_HDR, len, &meta, objhex,
		    rec.content_type, rec.content_disp, rec.cache_control,
		    rec.content_enc, rec.extra, rec.extra_len);
		if (rc != STASH_OK) {
			close(fd);
			return rc;
		}
	}
	close(fd);
	for (i = 0; i < nd; i++) {
		rc = unlink_obj(stash_disk(i), src_bucket, src_key);
		if (rc != STASH_OK)
			return rc;
	}
	return STASH_OK;
}

int
stash_catalog_boot(void)
{
	int nd = stash_ndisks();
	int i;

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		const char *disk = stash_disk(i);
		char root[1100];
		DIR *dir;
		struct dirent *ent;

		if (snprintf(root, sizeof root, "%s/buckets", disk) >=
		    (int)sizeof root)
			return STASH_ERR_IO;
		dir = opendir(root);
		if (dir == NULL)
			continue;
		while ((ent = readdir(dir)) != NULL) {
			char path[1100], db[1100];
			struct stat st;

			if (ent->d_name[0] == '.')
				continue;
			if (snprintf(path, sizeof path, "%s/%s", root,
			    ent->d_name) >= (int)sizeof path)
				continue;
			if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode))
				continue;
			if (stash_catalog_path(db, sizeof db, disk, ent->d_name) != 0)
				continue;
			if (lstat(db, &st) == 0)
				continue;
			if (stash_catalog_create(db) != 0) {
				closedir(dir);
				return STASH_ERR_IO;
			}
		}
		closedir(dir);
	}
	return STASH_OK;
}

static int
convert_meta(const char *meta_path)
{
	size_t n = strlen(meta_path);
	char obj[1024], bucket[256], key[1024];
	const char *base, *slash;
	int fd, mfd;
	struct stat st;
	struct stash_meta m;
	char *k = NULL;
	int rc;

	if (n < 6 || strcmp(meta_path + n - 5, ".meta") != 0)
		return 0;
	if (strstr(meta_path, "/.multipart/") != NULL)
		return 0;
	if (n - 5 >= sizeof obj)
		return 0;
	memcpy(obj, meta_path, n - 5);
	obj[n - 5] = '\0';
	fd = open(obj, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0) {
		close(fd);
		return 0;
	}
	{
		uint64_t id;
		char hx[41], hh[41];
		if (objv2_verify(fd, &id, hx, hh) == 0) {
			close(fd);
			unlink(meta_path);
			return 1;
		}
	}
	mfd = open(meta_path, O_RDONLY | O_CLOEXEC);
	if (mfd < 0) {
		close(fd);
		return 0;
	}
	memset(&m, 0, sizeof m);
	if (stash_meta_read(mfd, &k, &m) != 0) {
		close(mfd);
		close(fd);
		return 0;
	}
	close(mfd);
	/* obj is <disk>/<bucket>/<key...> */
	base = obj;
	for (slash = obj; *slash; slash++) {
		if (*slash == '/')
			base = slash;
	}
	/* Find bucket as the component after the disk root. Walk disks. */
	{
		int i, found = 0;
		for (i = 0; i < stash_ndisks(); i++) {
			const char *disk = stash_disk(i);
			size_t dl = strlen(disk);
			if (strncmp(obj, disk, dl) == 0 && obj[dl] == '/') {
				const char *rest = obj + dl + 1;
				const char *ks;
				if (strncmp(rest, "buckets/", 8) != 0)
					break;
				rest += 8;
				ks = strchr(rest, '/');
				if (ks == NULL || (size_t)(ks - rest) >= sizeof bucket)
					break;
				memcpy(bucket, rest, (size_t)(ks - rest));
				bucket[ks - rest] = '\0';
				snprintf(key, sizeof key, "%s", ks + 1);
				found = 1;
				break;
			}
		}
		if (!found) {
			free(k);
			close(fd);
			return 0;
		}
	}
	(void)base;
	rc = stash_publish(bucket, key, fd, 0, (uint64_t)st.st_size, &m,
	    NULL, NULL, NULL, NULL, NULL, 0);
	close(fd);
	free(k);
	if (rc != STASH_OK)
		return -1;
	unlink(meta_path);
	{
		int i;
		for (i = 0; i < stash_ndisks(); i++) {
			char alt[1200];
			if (stash_object_path(alt, sizeof alt, stash_disk(i),
			    bucket, key) != 0)
				continue;
			{
				size_t al = strlen(alt);
				if (al + 5 < sizeof alt)
					memcpy(alt + al, ".meta", 6);
			}
			unlink(alt);
		}
	}
	return 1;
}

static int
walk_meta(const char *dir, int *did)
{
	DIR *d = opendir(dir);
	struct dirent *ent;

	if (d == NULL)
		return 0;
	while ((ent = readdir(d)) != NULL) {
		char path[1200];
		struct stat st;
		int rc;

		if (ent->d_name[0] == '.' &&
		    (ent->d_name[1] == '\0' ||
		     (ent->d_name[1] == '.' && ent->d_name[2] == '\0') ||
		     strcmp(ent->d_name, ".multipart") == 0))
			continue;
		if (snprintf(path, sizeof path, "%s/%s", dir, ent->d_name)
		    >= (int)sizeof path)
			continue;
		if (lstat(path, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			if (walk_meta(path, did) && *did)
				break;
			continue;
		}
		if (!S_ISREG(st.st_mode))
			continue;
		if (strlen(ent->d_name) < 6 ||
		    strcmp(ent->d_name + strlen(ent->d_name) - 5, ".meta") != 0)
			continue;
		rc = convert_meta(path);
		if (rc != 0) {
			*did = rc;
			break;
		}
	}
	closedir(d);
	return *did;
}

int
stash_convert_one(void)
{
	int i, did = 0;

	for (i = 0; i < stash_ndisks() && !did; i++) {
		char root[1100];
		DIR *d;
		struct dirent *ent;

		if (snprintf(root, sizeof root, "%s/buckets", stash_disk(i)) >=
		    (int)sizeof root)
			continue;
		d = opendir(root);
		if (d == NULL)
			continue;
		while ((ent = readdir(d)) != NULL && !did) {
			char path[1100];
			struct stat st;

			if (ent->d_name[0] == '.')
				continue;
			snprintf(path, sizeof path, "%s/%s", root, ent->d_name);
			if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
				walk_meta(path, &did);
		}
		closedir(d);
	}
	return did;
}

static int64_t
patrol_now(void)
{
	const char *e = getenv("OBJD_PATROL_NOW");

	if (e != NULL && e[0] != '\0')
		return (int64_t)strtoll(e, NULL, 10);
	return (int64_t)time(NULL);
}

static int64_t
env_i64(const char *name, int64_t def)
{
	const char *e = getenv(name);
	char *end = NULL;
	long long v;

	if (e == NULL || e[0] == '\0')
		return def;
	v = strtoll(e, &end, 10);
	if (end == e)
		return def;
	return (int64_t)v;
}

static int
peek_ver(const char *path)
{
	unsigned char mag[4];
	int fd;
	ssize_t n;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	n = read(fd, mag, 4);
	close(fd);
	if (n != 4 || mag[0] != 'M' || mag[3] != 0)
		return 0;
	if (mag[1] == '3' && mag[2] == 3)
		return 3;
	if (mag[1] == '2' && mag[2] == 2)
		return 2;
	return 0;
}

static void
mark_all(const char *bucket, const char *key, const char *file_sha1,
    int set_file, int64_t when)
{
	int i, nd = stash_ndisks();

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		char db[1100];
		stash_catalog *cat = NULL;

		if (stash_catalog_path(db, sizeof db, stash_disk(i), bucket) != 0)
			continue;
		if (stash_catalog_open(db, &cat) != 0)
			continue;
		if (stash_catalog_begin(cat) == 0) {
			if (stash_catalog_mark(cat, key, file_sha1, when, set_file) == 0)
				stash_catalog_commit(cat);
			else
				stash_catalog_rollback(cat);
		}
		stash_catalog_close(cat);
	}
}

/* 1 = did one file, 0 = this case has nothing. */
static int
patrol_case_empty(void)
{
	int i, nd = stash_ndisks();

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		char root[1100], rel[64];
		DIR *d;
		struct dirent *ent;
		const char *disk = stash_disk(i);
		int di;

		for (di = 0; stash_dbdir_at(disk, di, root, sizeof root,
		    rel, sizeof rel) == 0; di++) {
		stash_place_set(rel);
		d = opendir(root);
		if (d == NULL) {
			stash_place_set("");
			continue;
		}
		while ((ent = readdir(d)) != NULL) {
			size_t nl = strlen(ent->d_name);
			char bucket[256], db[1100], after[1024], key[1024];
			stash_catalog *cat = NULL;

			if (nl < 4 || strcmp(ent->d_name + nl - 3, ".db") != 0)
				continue;
			if (nl - 3 >= sizeof bucket)
				continue;
			memcpy(bucket, ent->d_name, nl - 3);
			bucket[nl - 3] = '\0';
			if (stash_catalog_path(db, sizeof db, disk, bucket) != 0)
				continue;
			if (stash_catalog_open(db, &cat) != 0)
				continue;
			after[0] = '\0';
			while (stash_catalog_next_empty(cat, after, key, sizeof key,
			    &(struct stash_catrec){0}) == 0) {
				char path[1200];
				int ver;

				snprintf(after, sizeof after, "%s", key);
				if (stash_object_path(path, sizeof path, disk,
				    bucket, key) != 0)
					continue;
				ver = peek_ver(path);
				if (ver != 3)
					continue;
				stash_catalog_close(cat);
				closedir(d);
				{
					char rh[41], fh[41], have[41];
					unsigned char hdr[OBJV2_HDR];
					int fd;
					struct stat st;
					int64_t now = patrol_now();

					fd = open(path, O_RDONLY | O_CLOEXEC);
					if (fd < 0 || fstat(fd, &st) != 0 ||
					    st.st_size < OBJV2_HDR ||
					    pread(fd, hdr, OBJV2_HDR, 0) != OBJV2_HDR ||
					    stash_leafhash_fd(fd, OBJV2_HDR,
					    (uint64_t)st.st_size - OBJV2_HDR,
					    rh, fh, stash_patrol_pace) != 0) {
						if (fd >= 0)
							close(fd);
						fprintf(stderr,
						    "patrol: read failed %s/%s\n",
						    bucket, key);
						mark_all(bucket, key, NULL, 0, now);
						return 1;
					}
					close(fd);
					fprintf(stderr,
					    "patrol: read %s/%s bytes=%llu\n",
					    bucket, key,
					    (unsigned long long)(st.st_size - OBJV2_HDR));
					stash_patrol_account((uint64_t)st.st_size - OBJV2_HDR);
					memcpy(have, hdr + 12, 40);
					have[40] = '\0';
					if (memcmp(have, rh, 40) != 0) {
						fprintf(stderr,
						    "patrol: mismatch %s/%s\n",
						    bucket, key);
						mark_all(bucket, key, NULL, 0, now);
						return 1;
					}
					mark_all(bucket, key, fh, 1, now);
					return 1;
				}
			}
			stash_catalog_close(cat);
		}
		closedir(d);
		stash_place_set("");
		}
	}
	stash_place_set("");
	return 0;
}

static int
patrol_case_v2(void)
{
	int i, nd = stash_ndisks();

	if (nd < 1)
		nd = 1;
	pub_store_file = 1;
	pub_verified = patrol_now();
	pub_file_sha[0] = '\0';
	for (i = 0; i < nd; i++) {
		char root[1100], rel[64];
		DIR *d;
		struct dirent *ent;
		const char *disk = stash_disk(i);
		int di;

		for (di = 0; stash_dbdir_at(disk, di, root, sizeof root,
		    rel, sizeof rel) == 0; di++) {
		stash_place_set(rel);
		d = opendir(root);
		if (d == NULL) {
			stash_place_set("");
			continue;
		}
		while ((ent = readdir(d)) != NULL) {
			size_t nl = strlen(ent->d_name);
			char bucket[256], db[1100], after[1024], key[1024];
			stash_catalog *cat = NULL;
			struct stash_catrec rec;

			if (nl < 4 || strcmp(ent->d_name + nl - 3, ".db") != 0)
				continue;
			if (nl - 3 >= sizeof bucket)
				continue;
			memcpy(bucket, ent->d_name, nl - 3);
			bucket[nl - 3] = '\0';
			if (stash_catalog_path(db, sizeof db, disk, bucket) != 0)
				continue;
			if (stash_catalog_open(db, &cat) != 0)
				continue;
			after[0] = '\0';
			while (stash_catalog_next_empty(cat, after, key, sizeof key,
			    &rec) == 0) {
				char path[1200];
				int fd, ver;
				struct stat st;
				struct stash_meta m;

				snprintf(after, sizeof after, "%s", key);
				if (stash_object_path(path, sizeof path, disk,
				    bucket, key) != 0)
					continue;
				ver = peek_ver(path);
				if (ver != 2)
					continue;
				fd = open(path, O_RDONLY | O_CLOEXEC);
				if (fd < 0 || fstat(fd, &st) != 0 ||
				    st.st_size < OBJV2_HDR) {
					if (fd >= 0)
						close(fd);
					continue;
				}
				memset(&m, 0, sizeof m);
				m.size = (uint64_t)st.st_size - OBJV2_HDR;
				m.mtime = rec.mtime;
				m.crc64 = rec.crc64;
				m.xxh3_lo = rec.xxh_lo;
				m.xxh3_hi = rec.xxh_hi;
				m.etag_len = (uint16_t)rec.etag_len;
				if (rec.etag_len > 0 && rec.etag_len <= 18)
					memcpy(m.etag, rec.etag, (size_t)rec.etag_len);
				stash_catalog_close(cat);
				closedir(d);
				if (stash_publish(bucket, key, fd, OBJV2_HDR, m.size,
				    &m, rec.content_type, rec.content_disp,
				    rec.cache_control, rec.content_enc,
				    rec.extra, rec.extra_len) != STASH_OK) {
					close(fd);
					pub_store_file = 0;
					fprintf(stderr, "patrol: convert failed %s/%s\n",
					    bucket, key);
					return -1;
				}
				close(fd);
				fprintf(stderr, "patrol: converted v2 %s/%s\n",
				    bucket, key);
				pub_store_file = 0;
				return 1;
			}
			stash_catalog_close(cat);
		}
		closedir(d);
		stash_place_set("");
		}
	}
	stash_place_set("");
	pub_store_file = 0;
	return 0;
}

static int
patrol_case_stale(void)
{
	int i, nd = stash_ndisks();
	int64_t days = env_i64("OBJD_PATROL_VERIFY_DAYS", 30);
	int64_t cutoff = patrol_now() - days * 86400;

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		char root[1100], rel[64];
		DIR *d;
		struct dirent *ent;
		const char *disk = stash_disk(i);
		int di;

		for (di = 0; stash_dbdir_at(disk, di, root, sizeof root,
		    rel, sizeof rel) == 0; di++) {
		stash_place_set(rel);
		d = opendir(root);
		if (d == NULL) {
			stash_place_set("");
			continue;
		}
		while ((ent = readdir(d)) != NULL) {
			size_t nl = strlen(ent->d_name);
			char bucket[256], db[1100], key[1024], path[1200];
			stash_catalog *cat = NULL;
			struct stash_catrec rec;

			if (nl < 4 || strcmp(ent->d_name + nl - 3, ".db") != 0)
				continue;
			if (nl - 3 >= sizeof bucket)
				continue;
			memcpy(bucket, ent->d_name, nl - 3);
			bucket[nl - 3] = '\0';
			if (stash_catalog_path(db, sizeof db, disk, bucket) != 0)
				continue;
			if (stash_catalog_open(db, &cat) != 0)
				continue;
			if (stash_catalog_next_stale(cat, cutoff, key, sizeof key,
			    &rec) != 0) {
				stash_catalog_close(cat);
				continue;
			}
			stash_catalog_close(cat);
			closedir(d);
			if (stash_object_path(path, sizeof path, disk, bucket, key) != 0)
				return 0;
			if (peek_ver(path) != 3) {
				mark_all(bucket, key, NULL, 0, patrol_now());
				return 1;
			}
			{
				char rh[41], fh[41], have[41];
				unsigned char hdr[OBJV2_HDR];
				int fd;
				struct stat st;
				int64_t now = patrol_now();

				fd = open(path, O_RDONLY | O_CLOEXEC);
				if (fd < 0 || fstat(fd, &st) != 0 ||
				    st.st_size < OBJV2_HDR ||
				    pread(fd, hdr, OBJV2_HDR, 0) != OBJV2_HDR ||
				    stash_leafhash_fd(fd, OBJV2_HDR,
				    (uint64_t)st.st_size - OBJV2_HDR, rh, fh,
				    stash_patrol_pace) != 0) {
					if (fd >= 0)
						close(fd);
					mark_all(bucket, key, NULL, 0, now);
					return 1;
				}
				close(fd);
				fprintf(stderr, "patrol: read %s/%s bytes=%llu\n",
				    bucket, key,
				    (unsigned long long)(st.st_size - OBJV2_HDR));
				stash_patrol_account((uint64_t)st.st_size - OBJV2_HDR);
				memcpy(have, hdr + 12, 40);
				have[40] = '\0';
				if (memcmp(have, rh, 40) != 0 ||
				    (rec.file_sha1[0] != '\0' &&
				     strcmp(rec.file_sha1, fh) != 0)) {
					fprintf(stderr, "patrol: mismatch %s/%s\n",
					    bucket, key);
					mark_all(bucket, key, NULL, 0, now);
					return 1;
				}
				mark_all(bucket, key, NULL, 0, now);
				return 1;
			}
		}
		closedir(d);
		stash_place_set("");
		}
	}
	stash_place_set("");
	return 0;
}

static void
patrol_scan_idle(void)
{
	int i, nd = stash_ndisks();
	int64_t every = env_i64("OBJD_PATROL_SCAN_INTERVAL", 86400);
	int64_t now = patrol_now();

	if (nd < 1)
		nd = 1;
	for (i = 0; i < nd; i++) {
		char root[1100], rel[64];
		DIR *d;
		struct dirent *ent;
		const char *disk = stash_disk(i);
		int di;

		for (di = 0; stash_bucketdir_at(disk, di, root, sizeof root,
		    rel, sizeof rel) == 0; di++) {
		stash_place_set(rel);
		d = opendir(root);
		if (d == NULL) {
			stash_place_set("");
			continue;
		}
		while ((ent = readdir(d)) != NULL) {
			char db[1100], bdir[1200];
			stash_catalog *cat = NULL;
			int64_t when = 0;
			DIR *bd;
			struct dirent *be;

			if (ent->d_name[0] == '.')
				continue;
			if (stash_catalog_path(db, sizeof db, disk, ent->d_name) != 0)
				continue;
			if (stash_catalog_open(db, &cat) != 0)
				continue;
			if (stash_catalog_bucket_scan(cat, &when) != 0 ||
			    (every > 0 && when != 0 && now - when < every)) {
				stash_catalog_close(cat);
				continue;
			}
			if (snprintf(bdir, sizeof bdir, "%s/%s", root, ent->d_name)
			    >= (int)sizeof bdir) {
				stash_catalog_close(cat);
				continue;
			}
			bd = opendir(bdir);
			if (bd != NULL) {
				while ((be = readdir(bd)) != NULL) {
					struct stash_catrec rec;
					char child[1400];
					struct stat st;

					if (be->d_name[0] == '.')
						continue;
					if (snprintf(child, sizeof child, "%s/%s",
					    bdir, be->d_name) >= (int)sizeof child)
						continue;
					if (lstat(child, &st) != 0 || !S_ISREG(st.st_mode))
						continue;
					if (stash_catalog_get(cat, be->d_name, &rec) == 1)
						fprintf(stderr,
						    "patrol: orphan %s/%s\n",
						    ent->d_name, be->d_name);
				}
				closedir(bd);
			}
			if (stash_catalog_begin(cat) == 0) {
				if (stash_catalog_set_bucket_scan(cat, now) == 0)
					stash_catalog_commit(cat);
				else
					stash_catalog_rollback(cat);
			}
			fprintf(stderr, "patrol: scan %s/%s\n", disk, ent->d_name);
			stash_catalog_close(cat);
		}
		closedir(d);
		stash_place_set("");
		}
	}
	stash_place_set("");
}

static void *
convert_thread(void *arg)
{
	(void)arg;
	for (;;) {
		int did = 0;
		int v2;
		int64_t idle = env_i64("OBJD_PATROL_INTERVAL", 3600);

		pub_pace = stash_patrol_pace;
		stash_place_set("");
		if (patrol_case_empty())
			did = 1;
		else {
			v2 = patrol_case_v2();
			if (v2 > 0)
				did = 1;
			else if (v2 == 0) {
				pub_store_file = 1;
				pub_verified = patrol_now();
				pub_file_sha[0] = '\0';
				if (stash_convert_one() > 0)
					did = 1;
				pub_store_file = 0;
			}
		}
		if (!did && patrol_case_stale() > 0)
			did = 1;
		pub_pace = NULL;
		if (did)
			continue;
		patrol_scan_idle();
		if (idle < 1)
			idle = 1;
		sleep((unsigned)idle);
	}
	return NULL;
}

void
stash_convert_start(void)
{
	char lockp[1100];
	int fd;
	pthread_t th;

	if (stash_ndisks() < 1)
		return;
	snprintf(lockp, sizeof lockp, "%s/.objd-convert.lock", stash_disk(0));
	fd = open(lockp, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0)
		return;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		close(fd);
		return;
	}
	if (pthread_create(&th, NULL, convert_thread, NULL) == 0)
		pthread_detach(th);
}

static int
field_clean(const char *s)
{
	if (s == NULL)
		return 0;
	return strchr(s, '\r') != NULL || strchr(s, '\n') != NULL;
}

static int
append_hdr(char *out, size_t cap, size_t *o, const char *name, const char *val)
{
	int n;

	if (val == NULL || val[0] == '\0')
		return 0;
	if (field_clean(val))
		return -1;
	n = snprintf(out + *o, cap - *o, "%s: %s\r\n", name, val);
	if (n < 0 || (size_t)n >= cap - *o)
		return -1;
	*o += (size_t)n;
	return 0;
}

int
stash_user_meta_pack(unsigned char *dst, size_t cap, size_t *outlen,
    const char *const *names, const char *const *values, int n)
{
	size_t o;
	int i;

	if (outlen == NULL || n < 0 || n > 32)
		return -1;
	if (n == 0) {
		*outlen = 0;
		return 0;
	}
	if (dst == NULL)
		return -1;
	o = 2;
	for (i = 0; i < n; i++) {
		size_t nl, vl;

		if (names == NULL || values == NULL || names[i] == NULL ||
		    values[i] == NULL)
			return -1;
		nl = strlen(names[i]);
		vl = strlen(values[i]);
		if (nl == 0 || nl > 65535 || vl > 65535)
			return -1;
		if (field_clean(names[i]) || strchr(names[i], ':') != NULL)
			return -1;
		if (field_clean(values[i]))
			return -1;
		if (o + 4 + nl + vl > cap || o + 4 + nl + vl > 8192)
			return -1;
		o += 4 + nl + vl;
	}
	dst[0] = (unsigned char)(n & 0xff);
	dst[1] = (unsigned char)((n >> 8) & 0xff);
	o = 2;
	for (i = 0; i < n; i++) {
		size_t nl = strlen(names[i]);
		size_t vl = strlen(values[i]);

		dst[o] = (unsigned char)(nl & 0xff);
		dst[o + 1] = (unsigned char)((nl >> 8) & 0xff);
		memcpy(dst + o + 2, names[i], nl);
		o += 2 + nl;
		dst[o] = (unsigned char)(vl & 0xff);
		dst[o + 1] = (unsigned char)((vl >> 8) & 0xff);
		memcpy(dst + o + 2, values[i], vl);
		o += 2 + vl;
	}
	*outlen = o;
	return 0;
}

int
stash_headers_format(const char *ctype, const char *disp, const char *cache,
    const char *enc, const void *extra, size_t extra_len, char *out,
    size_t outcap)
{
	const unsigned char *p = extra;
	size_t o = 0;
	unsigned count, i;

	if (out == NULL || outcap < 1)
		return -1;
	out[0] = '\0';
	if (append_hdr(out, outcap, &o, "Content-Type", ctype) != 0 ||
	    append_hdr(out, outcap, &o, "Content-Disposition", disp) != 0 ||
	    append_hdr(out, outcap, &o, "Cache-Control", cache) != 0 ||
	    append_hdr(out, outcap, &o, "Content-Encoding", enc) != 0)
		return -1;
	if (extra_len == 0)
		return 0;
	if (p == NULL || extra_len < 2)
		return -1;
	count = (unsigned)p[0] | ((unsigned)p[1] << 8);
	if (count > 32)
		return -1;
	p += 2;
	extra_len -= 2;
	for (i = 0; i < count; i++) {
		unsigned nl, vl;
		char name[300];
		char keyn[320];

		if (extra_len < 2)
			return -1;
		nl = (unsigned)p[0] | ((unsigned)p[1] << 8);
		p += 2;
		extra_len -= 2;
		if (nl == 0 || nl >= sizeof name || extra_len < nl)
			return -1;
		memcpy(name, p, nl);
		name[nl] = '\0';
		p += nl;
		extra_len -= nl;
		if (extra_len < 2)
			return -1;
		vl = (unsigned)p[0] | ((unsigned)p[1] << 8);
		p += 2;
		extra_len -= 2;
		if (extra_len < vl || vl > 8192)
			return -1;
		{
			char *val = malloc((size_t)vl + 1);
			int rc;

			if (val == NULL)
				return -1;
			memcpy(val, p, vl);
			val[vl] = '\0';
			p += vl;
			extra_len -= vl;
			snprintf(keyn, sizeof keyn, "x-amz-meta-%s", name);
			rc = append_hdr(out, outcap, &o, keyn, val);
			free(val);
			if (rc != 0)
				return -1;
		}
	}
	if (extra_len != 0)
		return -1;
	return 0;
}

int
stash_object_http(const char *bucket, const char *key, char *out, size_t outcap)
{
	char path[1024];
	stash_catalog *cat = NULL;
	struct stash_catrec rec;
	int i;

	if (out == NULL || outcap < 1)
		return STASH_ERR_INVAL;
	out[0] = '\0';
	if (stash_find_object(path, sizeof path, bucket, key) != 0)
		return STASH_ERR_NOTFOUND;
	for (i = 0; i < stash_ndisks(); i++) {
		const char *disk = stash_disk(i);
		size_t dl = strlen(disk);
		char db[1100];

		if (strncmp(path, disk, dl) != 0 || path[dl] != '/')
			continue;
		if (stash_catalog_path(db, sizeof db, disk, bucket) != 0)
			return STASH_ERR_IO;
		if (stash_catalog_open(db, &cat) != 0)
			return STASH_OK;
		if (stash_catalog_get(cat, key, &rec) != 0) {
			stash_catalog_close(cat);
			return STASH_OK;
		}
		stash_catalog_close(cat);
		if (stash_headers_format(rec.content_type, rec.content_disp,
		    rec.cache_control, rec.content_enc, rec.extra,
		    rec.extra_len, out, outcap) != 0)
			return STASH_ERR_CRC;
		return STASH_OK;
	}
	return STASH_OK;
}

int
stash_test_write_legacy(const char *bucket, const char *key,
    const void *data, size_t len)
{
	char obj[1024], meta_path[1100];
	struct stash_meta m;
	MD5_CTX ctx;
	int fd, mfd, d;

	d = stash_disk_index(key);
	if (stash_object_path(obj, sizeof obj, stash_disk(d), bucket, key) != 0)
		return STASH_ERR_INVAL;
	if (stash_mkdir_for(obj) != 0)
		return STASH_ERR_IO;
	fd = open(obj, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return STASH_ERR_IO;
	if (len > 0 && pwrite(fd, data, len, 0) != (ssize_t)len) {
		close(fd);
		return STASH_ERR_IO;
	}
	close(fd);
	memset(&m, 0, sizeof m);
	m.size = len;
	m.mtime = (uint64_t)time(NULL);
	MD5_Init(&ctx);
	if (len)
		MD5_Update(&ctx, data, len);
	MD5_Final(m.etag, &ctx);
	m.etag_len = 16;
	snprintf(meta_path, sizeof meta_path, "%s.meta", obj);
	mfd = open(meta_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (mfd < 0)
		return STASH_ERR_IO;
	if (stash_meta_write(mfd, key, &m) != 0) {
		close(mfd);
		return STASH_ERR_IO;
	}
	close(mfd);
	return STASH_OK;
}
