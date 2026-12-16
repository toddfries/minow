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

#include "catalog.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct stash_catalog {
	sqlite3 *db;
	int tx;
};

static const char schema[] =
    "PRAGMA journal_mode=DELETE;"
    "PRAGMA synchronous=FULL;"
    "CREATE TABLE IF NOT EXISTS obj ("
    " id INTEGER PRIMARY KEY,"
    " k TEXT NOT NULL UNIQUE,"
    " size INTEGER NOT NULL,"
    " mtime INTEGER NOT NULL,"
    " crc64 BLOB NOT NULL,"
    " xxh_lo BLOB NOT NULL,"
    " xxh_hi BLOB NOT NULL,"
    " etag BLOB NOT NULL,"
    " obj_sha1 TEXT NOT NULL,"
    " content_type TEXT NOT NULL DEFAULT '',"
    " content_disp TEXT NOT NULL DEFAULT '',"
    " cache_control TEXT NOT NULL DEFAULT '',"
    " content_enc TEXT NOT NULL DEFAULT '',"
    " extra BLOB NOT NULL DEFAULT X'',"
    " file_sha1 TEXT NOT NULL DEFAULT '',"
    " verified_at INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS patrol ("
    " id INTEGER PRIMARY KEY CHECK (id = 1),"
    " bucket_scan INTEGER NOT NULL DEFAULT 0"
    ");"
    "INSERT OR IGNORE INTO patrol(id, bucket_scan) VALUES(1, 0);";

static void
put64(unsigned char p[8], uint64_t v)
{
	int i;

	for (i = 0; i < 8; i++) {
		p[i] = (unsigned char)(v & 0xff);
		v >>= 8;
	}
}

static uint64_t
get64(const unsigned char *p)
{
	uint64_t v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

static int
apply_schema(sqlite3 *db)
{
	char *err = NULL;

	if (sqlite3_exec(db, schema, NULL, NULL, &err) != SQLITE_OK) {
		sqlite3_free(err);
		return -1;
	}
	/* Databases created before file_sha1. Duplicate-column is success. */
	if (sqlite3_exec(db,
	    "ALTER TABLE obj ADD COLUMN file_sha1 TEXT NOT NULL DEFAULT '';",
	    NULL, NULL, &err) != SQLITE_OK)
		sqlite3_free(err);
	err = NULL;
	if (sqlite3_exec(db,
	    "ALTER TABLE obj ADD COLUMN verified_at INTEGER NOT NULL DEFAULT 0;",
	    NULL, NULL, &err) != SQLITE_OK)
		sqlite3_free(err);
	return 0;
}

int
stash_catalog_create(const char *path)
{
	sqlite3 *db = NULL;

	if (sqlite3_open(path, &db) != SQLITE_OK) {
		if (db)
			sqlite3_close(db);
		return -1;
	}
	if (apply_schema(db) != 0) {
		sqlite3_close(db);
		return -1;
	}
	sqlite3_close(db);
	return 0;
}

int
stash_catalog_open(const char *path, stash_catalog **out)
{
	stash_catalog *c;
	sqlite3 *db = NULL;

	c = calloc(1, sizeof *c);
	if (c == NULL)
		return -1;
	if (sqlite3_open(path, &db) != SQLITE_OK) {
		if (db)
			sqlite3_close(db);
		free(c);
		return -1;
	}
	sqlite3_busy_timeout(db, 2000);
	if (apply_schema(db) != 0) {
		sqlite3_close(db);
		free(c);
		return -1;
	}
	c->db = db;
	*out = c;
	return 0;
}

void
stash_catalog_close(stash_catalog *c)
{
	if (c == NULL)
		return;
	if (c->tx)
		sqlite3_exec(c->db, "ROLLBACK", NULL, NULL, NULL);
	sqlite3_close(c->db);
	free(c);
}

int
stash_catalog_begin(stash_catalog *c)
{
	if (c->tx)
		return 0;
	if (sqlite3_exec(c->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return -1;
	c->tx = 1;
	return 0;
}

int
stash_catalog_commit(stash_catalog *c)
{
	if (!c->tx)
		return 0;
	if (sqlite3_exec(c->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		return -1;
	c->tx = 0;
	return 0;
}

int
stash_catalog_rollback(stash_catalog *c)
{
	if (!c->tx)
		return 0;
	sqlite3_exec(c->db, "ROLLBACK", NULL, NULL, NULL);
	c->tx = 0;
	return 0;
}

int
stash_catalog_upsert(stash_catalog *c, const char *key, struct stash_catrec *rec)
{
	sqlite3_stmt *st = NULL;
	unsigned char b[8];
	int rc;
	const char *sql =
	    "INSERT INTO obj(k,size,mtime,crc64,xxh_lo,xxh_hi,etag,obj_sha1,"
	    "content_type,content_disp,cache_control,content_enc,extra,"
	    "file_sha1,verified_at) "
	    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(k) DO UPDATE SET "
	    "size=excluded.size,mtime=excluded.mtime,crc64=excluded.crc64,"
	    "xxh_lo=excluded.xxh_lo,xxh_hi=excluded.xxh_hi,etag=excluded.etag,"
	    "obj_sha1=excluded.obj_sha1,content_type=excluded.content_type,"
	    "content_disp=excluded.content_disp,cache_control=excluded.cache_control,"
	    "content_enc=excluded.content_enc,extra=excluded.extra,"
	    "file_sha1=excluded.file_sha1,verified_at=excluded.verified_at";

	if (sqlite3_prepare_v2(c->db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 2, (sqlite3_int64)rec->size);
	sqlite3_bind_int64(st, 3, (sqlite3_int64)rec->mtime);
	put64(b, rec->crc64);
	sqlite3_bind_blob(st, 4, b, 8, SQLITE_TRANSIENT);
	put64(b, rec->xxh_lo);
	sqlite3_bind_blob(st, 5, b, 8, SQLITE_TRANSIENT);
	put64(b, rec->xxh_hi);
	sqlite3_bind_blob(st, 6, b, 8, SQLITE_TRANSIENT);
	sqlite3_bind_blob(st, 7, rec->etag, rec->etag_len > 0 ? rec->etag_len : 16,
	    SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 8, rec->obj_sha1, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 9, rec->content_type, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 10, rec->content_disp, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 11, rec->cache_control, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 12, rec->content_enc, -1, SQLITE_TRANSIENT);
	sqlite3_bind_blob(st, 13, rec->extra, (int)rec->extra_len, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 14, rec->file_sha1, -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(st, 15, (sqlite3_int64)rec->verified_at);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE)
		return -1;
	if (sqlite3_prepare_v2(c->db, "SELECT id FROM obj WHERE k=?", -1, &st,
	    NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	if (sqlite3_step(st) != SQLITE_ROW) {
		sqlite3_finalize(st);
		return -1;
	}
	rec->rowid = (uint64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return 0;
}

int
stash_catalog_get(stash_catalog *c, const char *key, struct stash_catrec *rec)
{
	sqlite3_stmt *st = NULL;
	const void *blob;
	int n;

	memset(rec, 0, sizeof *rec);
	if (sqlite3_prepare_v2(c->db,
	    "SELECT id,size,mtime,crc64,xxh_lo,xxh_hi,etag,obj_sha1,"
	    "content_type,content_disp,cache_control,content_enc,extra,"
	    "file_sha1,verified_at "
	    "FROM obj WHERE k=?", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	if (sqlite3_step(st) != SQLITE_ROW) {
		sqlite3_finalize(st);
		return 1;
	}
	rec->rowid = (uint64_t)sqlite3_column_int64(st, 0);
	rec->size = (uint64_t)sqlite3_column_int64(st, 1);
	rec->mtime = (uint64_t)sqlite3_column_int64(st, 2);
	blob = sqlite3_column_blob(st, 3);
	n = sqlite3_column_bytes(st, 3);
	if (blob && n == 8)
		rec->crc64 = get64(blob);
	blob = sqlite3_column_blob(st, 4);
	n = sqlite3_column_bytes(st, 4);
	if (blob && n == 8)
		rec->xxh_lo = get64(blob);
	blob = sqlite3_column_blob(st, 5);
	n = sqlite3_column_bytes(st, 5);
	if (blob && n == 8)
		rec->xxh_hi = get64(blob);
	blob = sqlite3_column_blob(st, 6);
	n = sqlite3_column_bytes(st, 6);
	if (n > 18)
		n = 18;
	if (blob && n > 0) {
		memcpy(rec->etag, blob, (size_t)n);
		rec->etag_len = n;
	}
	if (sqlite3_column_text(st, 7))
		snprintf(rec->obj_sha1, sizeof rec->obj_sha1, "%s",
		    sqlite3_column_text(st, 7));
	if (sqlite3_column_text(st, 8))
		snprintf(rec->content_type, sizeof rec->content_type, "%s",
		    sqlite3_column_text(st, 8));
	if (sqlite3_column_text(st, 9))
		snprintf(rec->content_disp, sizeof rec->content_disp, "%s",
		    sqlite3_column_text(st, 9));
	if (sqlite3_column_text(st, 10))
		snprintf(rec->cache_control, sizeof rec->cache_control, "%s",
		    sqlite3_column_text(st, 10));
	if (sqlite3_column_text(st, 11))
		snprintf(rec->content_enc, sizeof rec->content_enc, "%s",
		    sqlite3_column_text(st, 11));
	blob = sqlite3_column_blob(st, 12);
	n = sqlite3_column_bytes(st, 12);
	if (n > (int)sizeof rec->extra)
		n = (int)sizeof rec->extra;
	if (blob && n > 0) {
		memcpy(rec->extra, blob, (size_t)n);
		rec->extra_len = (size_t)n;
	}
	if (sqlite3_column_text(st, 13))
		snprintf(rec->file_sha1, sizeof rec->file_sha1, "%s",
		    sqlite3_column_text(st, 13));
	rec->verified_at = (int64_t)sqlite3_column_int64(st, 14);
	sqlite3_finalize(st);
	return 0;
}

static int
one_key(stash_catalog *c, sqlite3_stmt *st, char *key, size_t keycap,
    struct stash_catrec *rec)
{
	const char *k;
	int step = sqlite3_step(st);

	if (step != SQLITE_ROW) {
		sqlite3_finalize(st);
		return step == SQLITE_DONE ? 1 : -1;
	}
	k = (const char *)sqlite3_column_text(st, 0);
	if (k == NULL || strlen(k) + 1 > keycap) {
		sqlite3_finalize(st);
		return -1;
	}
	snprintf(key, keycap, "%s", k);
	sqlite3_finalize(st);
	return stash_catalog_get(c, key, rec);
}

int
stash_catalog_next_empty(stash_catalog *c, const char *after,
    char *key, size_t keycap, struct stash_catrec *rec)
{
	sqlite3_stmt *st = NULL;

	if (after == NULL)
		after = "";
	if (sqlite3_prepare_v2(c->db,
	    "SELECT k FROM obj WHERE file_sha1='' AND k>? ORDER BY k LIMIT 1",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, after, -1, SQLITE_TRANSIENT);
	return one_key(c, st, key, keycap, rec);
}

int
stash_catalog_next_stale(stash_catalog *c, int64_t cutoff,
    char *key, size_t keycap, struct stash_catrec *rec)
{
	sqlite3_stmt *st = NULL;

	if (sqlite3_prepare_v2(c->db,
	    "SELECT k FROM obj WHERE file_sha1!='' AND verified_at<? "
	    "ORDER BY verified_at, k LIMIT 1",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, (sqlite3_int64)cutoff);
	return one_key(c, st, key, keycap, rec);
}

int
stash_catalog_mark(stash_catalog *c, const char *key,
    const char *file_sha1, int64_t verified_at, int set_file)
{
	sqlite3_stmt *st = NULL;
	int rc;
	const char *sql = set_file
	    ? "UPDATE obj SET file_sha1=?, verified_at=? WHERE k=?"
	    : "UPDATE obj SET verified_at=? WHERE k=?";

	if (sqlite3_prepare_v2(c->db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	if (set_file) {
		sqlite3_bind_text(st, 1, file_sha1 ? file_sha1 : "", -1,
		    SQLITE_TRANSIENT);
		sqlite3_bind_int64(st, 2, (sqlite3_int64)verified_at);
		sqlite3_bind_text(st, 3, key, -1, SQLITE_TRANSIENT);
	} else {
		sqlite3_bind_int64(st, 1, (sqlite3_int64)verified_at);
		sqlite3_bind_text(st, 2, key, -1, SQLITE_TRANSIENT);
	}
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	return rc == SQLITE_DONE ? 0 : -1;
}

int
stash_catalog_bucket_scan(stash_catalog *c, int64_t *when)
{
	sqlite3_stmt *st = NULL;

	if (when == NULL)
		return -1;
	*when = 0;
	if (sqlite3_prepare_v2(c->db, "SELECT bucket_scan FROM patrol WHERE id=1",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(st) == SQLITE_ROW)
		*when = (int64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return 0;
}

int
stash_catalog_set_bucket_scan(stash_catalog *c, int64_t when)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(c->db,
	    "UPDATE patrol SET bucket_scan=? WHERE id=1", -1, &st, NULL)
	    != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, (sqlite3_int64)when);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	return rc == SQLITE_DONE ? 0 : -1;
}

int
stash_catalog_delete(stash_catalog *c, const char *key)
{
	sqlite3_stmt *st = NULL;

	if (sqlite3_prepare_v2(c->db, "DELETE FROM obj WHERE k=?", -1, &st,
	    NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
	if (sqlite3_step(st) != SQLITE_DONE) {
		sqlite3_finalize(st);
		return -1;
	}
	sqlite3_finalize(st);
	return 0;
}
