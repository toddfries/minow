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

#include "globaldb.h"
#include "secretwrap.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static sqlite3 *db;
static uint8_t master_key[32];
static int have_master;

/* Unwrapped secrets for the life of this process. bcrypt_pbkdf stays off
 * the request path. A removed key is overwritten here before it is freed. */
struct sec_ent {
	char *ak;
	char *sk;
	struct sec_ent *next;
};
static struct sec_ent *secrets;

static const char schema[] =
    "PRAGMA journal_mode=DELETE;"
    "PRAGMA synchronous=FULL;"
    "CREATE TABLE IF NOT EXISTS principal ("
    " id INTEGER PRIMARY KEY,"
    " kind TEXT NOT NULL,"
    " external_subject TEXT,"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now'))"
    ");"
    "CREATE TABLE IF NOT EXISTS access_key ("
    " id INTEGER PRIMARY KEY,"
    " principal_id INTEGER NOT NULL,"
    " access_key TEXT NOT NULL UNIQUE,"
    " secret_wrap BLOB NOT NULL,"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now'))"
    ");"
    "CREATE TABLE IF NOT EXISTS tenant ("
    " id INTEGER PRIMARY KEY,"
    " name TEXT NOT NULL UNIQUE,"
    " uuid TEXT NOT NULL DEFAULT '',"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now'))"
    ");"
    "CREATE TABLE IF NOT EXISTS subscription ("
    " id INTEGER PRIMARY KEY,"
    " tenant_id INTEGER NOT NULL,"
    " name TEXT NOT NULL,"
    " uuid TEXT NOT NULL DEFAULT '',"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now')),"
    " UNIQUE(tenant_id, name)"
    ");"
    "CREATE TABLE IF NOT EXISTS objectstore ("
    " id INTEGER PRIMARY KEY,"
    " subscription_id INTEGER NOT NULL,"
    " name TEXT NOT NULL,"
    " uuid TEXT NOT NULL DEFAULT '',"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now')),"
    " UNIQUE(subscription_id, name)"
    ");"
    "CREATE TABLE IF NOT EXISTS bucket ("
    " id INTEGER PRIMARY KEY,"
    " objectstore_id INTEGER NOT NULL,"
    " name TEXT NOT NULL,"
    " created INTEGER NOT NULL DEFAULT (strftime('%s','now')),"
    " UNIQUE(objectstore_id, name)"
    ");"
    "CREATE TABLE IF NOT EXISTS grant_row ("
    " id INTEGER PRIMARY KEY,"
    " access_key_id INTEGER NOT NULL,"
    " objectstore_id INTEGER NOT NULL,"
    " bucket_id INTEGER,"
    " perm TEXT NOT NULL"
    ");"
    "INSERT OR IGNORE INTO tenant(id, name) VALUES(1, 'default');"
    "INSERT OR IGNORE INTO subscription(id, tenant_id, name) VALUES(1, 1, 'default');"
    "INSERT OR IGNORE INTO objectstore(id, subscription_id, name) VALUES(1, 1, 'default');";

static int
exec_sql(const char *sql)
{
	char *err = NULL;

	if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
		sqlite3_free(err);
		return -1;
	}
	return 0;
}

static void
cache_drop(const char *ak)
{
	struct sec_ent **pp = &secrets;

	while (*pp != NULL) {
		if (strcmp((*pp)->ak, ak) == 0) {
			struct sec_ent *e = *pp;

			*pp = e->next;
			if (e->sk != NULL) {
				explicit_bzero(e->sk, strlen(e->sk));
				free(e->sk);
			}
			free(e->ak);
			free(e);
			return;
		}
		pp = &(*pp)->next;
	}
}

static void
cache_clear(void)
{
	while (secrets != NULL)
		cache_drop(secrets->ak);
}

static void
cache_put(const char *ak, const char *sk)
{
	struct sec_ent *e;

	if (ak == NULL || sk == NULL)
		return;
	for (e = secrets; e != NULL; e = e->next) {
		if (strcmp(e->ak, ak) == 0)
			return;
	}
	e = calloc(1, sizeof *e);
	if (e == NULL)
		return;
	e->ak = strdup(ak);
	e->sk = strdup(sk);
	if (e->ak == NULL || e->sk == NULL) {
		free(e->ak);
		if (e->sk != NULL) {
			explicit_bzero(e->sk, strlen(e->sk));
			free(e->sk);
		}
		free(e);
		return;
	}
	e->next = secrets;
	secrets = e;
}

static int
cache_copy(const char *ak, char *buf, size_t buflen)
{
	struct sec_ent *e;
	size_t n;

	for (e = secrets; e != NULL; e = e->next) {
		if (strcmp(e->ak, ak) != 0)
			continue;
		n = strlen(e->sk);
		if (n + 1 > buflen)
			return -1;
		memcpy(buf, e->sk, n + 1);
		return 0;
	}
	return 1;
}

static int
store_id(const char *name, sqlite3_int64 *out)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db,
	    "SELECT id FROM objectstore WHERE name=?", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
	rc = sqlite3_step(st);
	if (rc == SQLITE_ROW)
		*out = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return rc == SQLITE_ROW ? 0 : -1;
}

static int
key_id(const char *ak, sqlite3_int64 *out)
{
	sqlite3_stmt *st = NULL;
	int rc;

	if (sqlite3_prepare_v2(db,
	    "SELECT id FROM access_key WHERE access_key=?", -1, &st, NULL)
	    != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, ak, -1, SQLITE_TRANSIENT);
	rc = sqlite3_step(st);
	if (rc == SQLITE_ROW)
		*out = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return rc == SQLITE_ROW ? 0 : -1;
}

static int
insert_key(const char *ak, const char *sk, int grant_default)
{
	uint8_t *wrap = NULL;
	size_t wlen = 0;
	sqlite3_stmt *st = NULL;
	sqlite3_int64 pid, kid;
	int rc;

	if (key_id(ak, &kid) == 0)
		return 1;
	if (secret_wrap(master_key, sk, strlen(sk), &wrap, &wlen) != 0)
		return -1;
	if (exec_sql("BEGIN IMMEDIATE") != 0) {
		explicit_bzero(wrap, wlen);
		free(wrap);
		return -1;
	}
	if (sqlite3_prepare_v2(db,
	    "INSERT INTO principal(kind) VALUES('key')", -1, &st, NULL)
	    != SQLITE_OK || sqlite3_step(st) != SQLITE_DONE) {
		if (st)
			sqlite3_finalize(st);
		exec_sql("ROLLBACK");
		explicit_bzero(wrap, wlen);
		free(wrap);
		return -1;
	}
	sqlite3_finalize(st);
	pid = sqlite3_last_insert_rowid(db);
	st = NULL;
	if (sqlite3_prepare_v2(db,
	    "INSERT INTO access_key(principal_id, access_key, secret_wrap)"
	    " VALUES(?,?,?)", -1, &st, NULL) != SQLITE_OK) {
		exec_sql("ROLLBACK");
		explicit_bzero(wrap, wlen);
		free(wrap);
		return -1;
	}
	sqlite3_bind_int64(st, 1, pid);
	sqlite3_bind_text(st, 2, ak, -1, SQLITE_TRANSIENT);
	sqlite3_bind_blob(st, 3, wrap, (int)wlen, SQLITE_TRANSIENT);
	explicit_bzero(wrap, wlen);
	free(wrap);
	rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE) {
		exec_sql("ROLLBACK");
		return -1;
	}
	kid = sqlite3_last_insert_rowid(db);
	if (grant_default) {
		st = NULL;
		if (sqlite3_prepare_v2(db,
		    "INSERT INTO grant_row(access_key_id, objectstore_id,"
		    " bucket_id, perm) VALUES(?, 1, NULL, 'readwrite')",
		    -1, &st, NULL) != SQLITE_OK ||
		    (sqlite3_bind_int64(st, 1, kid), sqlite3_step(st)) != SQLITE_DONE) {
			if (st)
				sqlite3_finalize(st);
			exec_sql("ROLLBACK");
			return -1;
		}
		sqlite3_finalize(st);
	}
	if (exec_sql("COMMIT") != 0)
		return -1;
	cache_put(ak, sk);
	return 0;
}

static void uuid_backfill(const char *table);

int
global_open(const char *path, const uint8_t master[32])
{
	if (path == NULL || master == NULL)
		return -1;
	if (sqlite3_open(path, &db) != SQLITE_OK) {
		if (db)
			sqlite3_close(db);
		db = NULL;
		return -1;
	}
	sqlite3_busy_timeout(db, 2000);
	if (exec_sql(schema) != 0) {
		sqlite3_close(db);
		db = NULL;
		return -1;
	}
	uuid_backfill("tenant");
	uuid_backfill("subscription");
	uuid_backfill("objectstore");
	memcpy(master_key, master, 32);
	have_master = 1;
	chmod(path, 0600);
	{
		sqlite3_stmt *st = NULL;

		if (sqlite3_prepare_v2(db,
		    "SELECT access_key, secret_wrap FROM access_key",
		    -1, &st, NULL) == SQLITE_OK) {
			while (sqlite3_step(st) == SQLITE_ROW) {
				const char *ak =
				    (const char *)sqlite3_column_text(st, 0);
				const void *blob = sqlite3_column_blob(st, 1);
				int n = sqlite3_column_bytes(st, 1);
				char sec[512];

				if (ak != NULL && blob != NULL &&
				    secret_unwrap(master_key, blob, (size_t)n,
				    sec, sizeof sec) == 0)
					cache_put(ak, sec);
				explicit_bzero(sec, sizeof sec);
			}
			sqlite3_finalize(st);
		}
	}
	return 0;
}

void
global_close(void)
{
	cache_clear();
	if (db) {
		sqlite3_close(db);
		db = NULL;
	}
	if (have_master)
		explicit_bzero(master_key, sizeof master_key);
	have_master = 0;
}

int
global_import(const char *ak, const char *sk)
{
	int rc;

	if (!db || !have_master || ak == NULL || sk == NULL)
		return -1;
	rc = insert_key(ak, sk, 1);
	return rc < 0 ? -1 : 0;
}

int
global_secret(const char *ak, char *buf, size_t buflen)
{
	sqlite3_stmt *st = NULL;
	const void *blob;
	int n, rc;

	if (!db || ak == NULL || buf == NULL)
		return -1;
	rc = cache_copy(ak, buf, buflen);
	if (rc <= 0)
		return rc;
	if (sqlite3_prepare_v2(db,
	    "SELECT secret_wrap FROM access_key WHERE access_key=?",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, ak, -1, SQLITE_TRANSIENT);
	rc = sqlite3_step(st);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(st);
		return 1;
	}
	blob = sqlite3_column_blob(st, 0);
	n = sqlite3_column_bytes(st, 0);
	if (blob == NULL || secret_unwrap(master_key, blob, (size_t)n, buf,
	    buflen) != 0) {
		sqlite3_finalize(st);
		return -1;
	}
	cache_put(ak, buf);
	sqlite3_finalize(st);
	return 0;
}

static int
is_read_method(const char *m)
{
	return strcmp(m, "GET") == 0 || strcmp(m, "HEAD") == 0 ||
	    strcmp(m, "LIST") == 0 || strcmp(m, "LISTBUCKETS") == 0 ||
	    strcmp(m, "HEADBUCKET") == 0 || strcmp(m, "GETLOCATION") == 0;
}

static int
perm_allows(const char *perm, int readop)
{
	if (perm == NULL || strcmp(perm, "none") == 0)
		return 1;
	if (strcmp(perm, "readwrite") == 0)
		return 0;
	if (strcmp(perm, "read") == 0)
		return readop ? 0 : 1;
	if (strcmp(perm, "write") == 0)
		return readop ? 1 : 0;
	return 1;
}

int
global_permit(const char *ak, const char *bucket, const char *method)
{
	sqlite3_stmt *st = NULL;
	sqlite3_int64 kid, sid = 1, bid = 0;
	const char *perm = NULL;
	char specific[16], storewide[16];
	int readop, nrows = 0;

	if (!db || ak == NULL || method == NULL)
		return -1;
	if (key_id(ak, &kid) != 0)
		return 1;
	readop = is_read_method(method);
	if (bucket != NULL && bucket[0] != '\0') {
		if (sqlite3_prepare_v2(db,
		    "SELECT id, objectstore_id FROM bucket WHERE name=?",
		    -1, &st, NULL) != SQLITE_OK)
			return -1;
		sqlite3_bind_text(st, 1, bucket, -1, SQLITE_TRANSIENT);
		while (sqlite3_step(st) == SQLITE_ROW) {
			bid = sqlite3_column_int64(st, 0);
			sid = sqlite3_column_int64(st, 1);
			nrows++;
		}
		sqlite3_finalize(st);
		st = NULL;
		if (nrows > 1)
			return 1;
		if (nrows == 0) {
			sid = 1;
			bid = 0;
		}
	}
	specific[0] = storewide[0] = '\0';
	if (sqlite3_prepare_v2(db,
	    "SELECT perm, bucket_id FROM grant_row WHERE access_key_id=?"
	    " AND objectstore_id=?", -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, kid);
	sqlite3_bind_int64(st, 2, sid);
	while (sqlite3_step(st) == SQLITE_ROW) {
		const char *p = (const char *)sqlite3_column_text(st, 0);

		if (p == NULL)
			continue;
		if (sqlite3_column_type(st, 1) == SQLITE_NULL) {
			snprintf(storewide, sizeof storewide, "%s", p);
			continue;
		}
		if (nrows == 1 && sqlite3_column_int64(st, 1) == bid)
			snprintf(specific, sizeof specific, "%s", p);
	}
	sqlite3_finalize(st);
	perm = specific[0] ? specific : (storewide[0] ? storewide : NULL);
	return perm_allows(perm, readop);
}

static int
reply(char *out, size_t outlen, const char *s)
{
	if (out == NULL || outlen == 0)
		return -1;
	snprintf(out, outlen, "%s", s);
	return 0;
}

static const char *
field(char **p)
{
	char *s = *p;
	char *n;

	if (s == NULL)
		return "";
	n = strchr(s, '\0');
	/* caller walks a buffer; we advance past this field if more remain.
	 * The ctl buffer is a sequence of C strings. The walker is external. */
	*p = n + 1;
	return s;
}

static const char *
field_at(char *base, size_t len, int index)
{
	size_t i = 0;
	int n = 0;

	while (i < len) {
		size_t k = 0;

		while (i + k < len && base[i + k] != '\0')
			k++;
		if (n == index)
			return base + i;
		n++;
		i += k;
		if (i < len && base[i] == '\0')
			i++;
		else
			break;
	}
	return "";
}

static int
token_ok(const char *s)
{
	size_t n, i;

	if (s == NULL)
		return 0;
	n = strlen(s);
	if (n == 0 || n > 128)
		return 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c <= 0x20 || c == 0x7f || c == '/')
			return 0;
	}
	return 1;
}

static int
id_named(const char *sql, const char *name, sqlite3_int64 *out)
{
	sqlite3_stmt *st = NULL;
	int n = 0, step;
	sqlite3_int64 id = 0;

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
	while ((step = sqlite3_step(st)) == SQLITE_ROW) {
		id = sqlite3_column_int64(st, 0);
		n++;
	}
	sqlite3_finalize(st);
	if (step != SQLITE_DONE)
		return -1;
	if (n == 0)
		return 1;
	if (n > 1)
		return 2;
	*out = id;
	return 0;
}

static int
id_named2(const char *sql, const char *a, const char *b, sqlite3_int64 *out)
{
	sqlite3_stmt *st = NULL;
	int step;

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, a, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(st, 2, b, -1, SQLITE_TRANSIENT);
	step = sqlite3_step(st);
	if (step == SQLITE_ROW)
		*out = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	return step == SQLITE_ROW ? 0 : 1;
}

static int
count_id(const char *sql, sqlite3_int64 id, int *out)
{
	sqlite3_stmt *st = NULL;

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, id);
	if (sqlite3_step(st) != SQLITE_ROW) {
		sqlite3_finalize(st);
		return -1;
	}
	*out = sqlite3_column_int(st, 0);
	sqlite3_finalize(st);
	return 0;
}

static void
uuid_new(char out[37])
{
	uint8_t b[16];
	static const char hex[] = "0123456789abcdef";
	int i, o;

	arc4random_buf(b, sizeof b);
	b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);
	b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
	o = 0;
	for (i = 0; i < 16; i++) {
		if (i == 4 || i == 6 || i == 8 || i == 10)
			out[o++] = '-';
		out[o++] = hex[b[i] >> 4];
		out[o++] = hex[b[i] & 0x0f];
	}
	out[o] = '\0';
}

static void
uuid_backfill(const char *table)
{
	char sql[160];
	sqlite3_stmt *st = NULL;

	snprintf(sql, sizeof sql,
	    "ALTER TABLE %s ADD COLUMN uuid TEXT NOT NULL DEFAULT ''", table);
	exec_sql(sql);
	snprintf(sql, sizeof sql,
	    "SELECT id FROM %s WHERE uuid IS NULL OR uuid=''", table);
	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		return;
	while (sqlite3_step(st) == SQLITE_ROW) {
		sqlite3_stmt *up = NULL;
		char id[37];
		char usql[128];

		uuid_new(id);
		snprintf(usql, sizeof usql, "UPDATE %s SET uuid=? WHERE id=?",
		    table);
		if (sqlite3_prepare_v2(db, usql, -1, &up, NULL) == SQLITE_OK) {
			sqlite3_bind_text(up, 1, id, -1, SQLITE_TRANSIENT);
			sqlite3_bind_int64(up, 2, sqlite3_column_int64(st, 0));
			sqlite3_step(up);
			sqlite3_finalize(up);
		}
	}
	sqlite3_finalize(st);
}

static int
insert_name(const char *sql, sqlite3_int64 parent, const char *name,
    int with_uuid)
{
	sqlite3_stmt *st = NULL;
	int step;
	char id[37];

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_int64(st, 1, parent);
	sqlite3_bind_text(st, 2, name, -1, SQLITE_TRANSIENT);
	if (with_uuid) {
		uuid_new(id);
		sqlite3_bind_text(st, 3, id, -1, SQLITE_TRANSIENT);
	}
	step = sqlite3_step(st);
	sqlite3_finalize(st);
	return step == SQLITE_DONE ? 0 : -1;
}

static int
reply_ok_rel(char *out, size_t outlen, const char *rel)
{
	if (rel != NULL && rel[0] != '\0') {
		snprintf(out, outlen, "ok %s", rel);
		return 0;
	}
	return reply(out, outlen, "ok");
}

static void
place_of_store(sqlite3_int64 sid, char *rel, size_t n)
{
	sqlite3_stmt *st = NULL;
	sqlite3_int64 sub = 0, tid = 0;

	if (rel == NULL || n == 0)
		return;
	rel[0] = '\0';
	if (sid <= 1)
		return;
	if (sqlite3_prepare_v2(db,
	    "SELECT subscription_id FROM objectstore WHERE id=?",
	    -1, &st, NULL) != SQLITE_OK)
		return;
	sqlite3_bind_int64(st, 1, sid);
	if (sqlite3_step(st) == SQLITE_ROW)
		sub = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	st = NULL;
	if (sub == 0)
		return;
	if (sqlite3_prepare_v2(db,
	    "SELECT tenant_id FROM subscription WHERE id=?",
	    -1, &st, NULL) != SQLITE_OK)
		return;
	sqlite3_bind_int64(st, 1, sub);
	if (sqlite3_step(st) == SQLITE_ROW)
		tid = sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	if (tid == 0)
		return;
	snprintf(rel, n, "%lld/%lld/%lld",
	    (long long)tid, (long long)sub, (long long)sid);
}

int
global_place(const char *bucket, char *rel, size_t relsz)
{
	sqlite3_stmt *st = NULL;
	sqlite3_int64 sid = 0;
	int n = 0;

	if (rel == NULL || relsz == 0)
		return -1;
	rel[0] = '\0';
	if (!db || bucket == NULL || bucket[0] == '\0')
		return 0;
	if (sqlite3_prepare_v2(db,
	    "SELECT objectstore_id FROM bucket WHERE name=?",
	    -1, &st, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(st, 1, bucket, -1, SQLITE_TRANSIENT);
	while (sqlite3_step(st) == SQLITE_ROW) {
		sid = sqlite3_column_int64(st, 0);
		n++;
	}
	sqlite3_finalize(st);
	if (n > 1)
		return 1;
	if (n == 1)
		place_of_store(sid, rel, relsz);
	return 0;
}

/* 0 when op was handled (reply already written). 1 when op is unknown. */
static int
ctl_more(const char *op, const char *a, const char *b, const char *c,
    char *out, size_t outlen)
{
	sqlite3_int64 id, id2, bid;
	sqlite3_stmt *st = NULL;
	int kids = 0, rc;

	if (strcmp(op, "grant-rm") == 0) {
		if (key_id(a, &id) != 0 || store_id(b, &id2) != 0)
			return reply(out, outlen, "err: unknown key or store");
		if (c[0] != '\0') {
			if (sqlite3_prepare_v2(db,
			    "SELECT id FROM bucket WHERE objectstore_id=? AND name=?",
			    -1, &st, NULL) != SQLITE_OK)
				return reply(out, outlen, "err: bucket");
			sqlite3_bind_int64(st, 1, id2);
			sqlite3_bind_text(st, 2, c, -1, SQLITE_TRANSIENT);
			if (sqlite3_step(st) != SQLITE_ROW) {
				sqlite3_finalize(st);
				return reply(out, outlen, "err: unknown bucket");
			}
			bid = sqlite3_column_int64(st, 0);
			sqlite3_finalize(st);
			st = NULL;
			sqlite3_prepare_v2(db,
			    "DELETE FROM grant_row WHERE access_key_id=?"
			    " AND objectstore_id=? AND bucket_id=?",
			    -1, &st, NULL);
			sqlite3_bind_int64(st, 1, id);
			sqlite3_bind_int64(st, 2, id2);
			sqlite3_bind_int64(st, 3, bid);
		} else {
			sqlite3_prepare_v2(db,
			    "DELETE FROM grant_row WHERE access_key_id=?"
			    " AND objectstore_id=? AND bucket_id IS NULL",
			    -1, &st, NULL);
			sqlite3_bind_int64(st, 1, id);
			sqlite3_bind_int64(st, 2, id2);
		}
		if (st == NULL || sqlite3_step(st) != SQLITE_DONE) {
			if (st)
				sqlite3_finalize(st);
			return reply(out, outlen, "err: grant");
		}
		sqlite3_finalize(st);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "sub-add") == 0) {
		if (!token_ok(b) || id_named("SELECT id FROM tenant WHERE name=?",
		    a, &id) != 0)
			return reply(out, outlen, "err: tenant");
		if (insert_name(
		    "INSERT INTO subscription(tenant_id, name, uuid) VALUES(?,?,?)",
		    id, b, 1) != 0)
			return reply(out, outlen, "err: subscription");
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "sub-rm") == 0) {
		if (id_named2(
		    "SELECT s.id FROM subscription s JOIN tenant t"
		    " ON t.id=s.tenant_id WHERE t.name=? AND s.name=?",
		    a, b, &id) != 0)
			return reply(out, outlen, "err: unknown subscription");
		if (id == 1)
			return reply(out, outlen, "err: default");
		if (count_id(
		    "SELECT COUNT(*) FROM objectstore WHERE subscription_id=?",
		    id, &kids) != 0)
			return reply(out, outlen, "err: subscription");
		if (kids)
			return reply(out, outlen, "err: not empty");
		if (sqlite3_prepare_v2(db,
		    "DELETE FROM subscription WHERE id=?", -1, &st, NULL)
		    != SQLITE_OK)
			return reply(out, outlen, "err: subscription");
		sqlite3_bind_int64(st, 1, id);
		sqlite3_step(st);
		sqlite3_finalize(st);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "store-add") == 0) {
		rc = id_named("SELECT id FROM subscription WHERE name=?", a, &id);
		if (rc == 2)
			return reply(out, outlen, "err: ambiguous");
		if (rc != 0 || !token_ok(b))
			return reply(out, outlen, "err: subscription");
		if (insert_name(
		    "INSERT INTO objectstore(subscription_id, name, uuid) VALUES(?,?,?)",
		    id, b, 1) != 0)
			return reply(out, outlen, "err: store");
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "store-rm") == 0) {
		rc = id_named("SELECT id FROM subscription WHERE name=?", a, &id);
		if (rc == 2)
			return reply(out, outlen, "err: ambiguous");
		if (rc != 0)
			return reply(out, outlen, "err: unknown subscription");
		if (sqlite3_prepare_v2(db,
		    "SELECT id FROM objectstore WHERE subscription_id=? AND name=?",
		    -1, &st, NULL) != SQLITE_OK)
			return reply(out, outlen, "err: store");
		sqlite3_bind_int64(st, 1, id);
		sqlite3_bind_text(st, 2, b, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(st) != SQLITE_ROW) {
			sqlite3_finalize(st);
			return reply(out, outlen, "err: unknown store");
		}
		id2 = sqlite3_column_int64(st, 0);
		sqlite3_finalize(st);
		st = NULL;
		if (id2 == 1)
			return reply(out, outlen, "err: default");
		if (count_id("SELECT COUNT(*) FROM bucket WHERE objectstore_id=?",
		    id2, &kids) != 0)
			return reply(out, outlen, "err: store");
		if (kids)
			return reply(out, outlen, "err: not empty");
		sqlite3_prepare_v2(db, "DELETE FROM objectstore WHERE id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, id2);
		sqlite3_step(st);
		sqlite3_finalize(st);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "bucket-place") == 0) {
		sqlite3_int64 sid = 0, bid = 0;
		char rel[80];

		rc = id_named("SELECT id FROM objectstore WHERE name=?", a, &sid);
		if (rc == 2)
			return reply(out, outlen, "err: ambiguous");
		if (rc != 0)
			return reply(out, outlen, "err: unknown store");
		if (sqlite3_prepare_v2(db,
		    "SELECT id FROM bucket WHERE objectstore_id=? AND name=?",
		    -1, &st, NULL) != SQLITE_OK)
			return reply(out, outlen, "err: bucket");
		sqlite3_bind_int64(st, 1, sid);
		sqlite3_bind_text(st, 2, b, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(st) != SQLITE_ROW) {
			sqlite3_finalize(st);
			return reply(out, outlen, "err: unknown bucket");
		}
		bid = sqlite3_column_int64(st, 0);
		sqlite3_finalize(st);
		st = NULL;
		(void)bid;
		place_of_store(sid, rel, sizeof rel);
		return reply_ok_rel(out, outlen, rel);
	}
	if (strcmp(op, "bucket-add") == 0) {
		rc = id_named("SELECT id FROM objectstore WHERE name=?", a, &id);
		if (rc == 2)
			return reply(out, outlen, "err: ambiguous");
		if (rc != 0 || !token_ok(b))
			return reply(out, outlen, "err: store");
		if (insert_name(
		    "INSERT INTO bucket(objectstore_id, name) VALUES(?,?)",
		    id, b, 0) != 0)
			return reply(out, outlen, "err: bucket");
		{
			char rel[80];

			place_of_store(id, rel, sizeof rel);
			return reply_ok_rel(out, outlen, rel);
		}
	}
	if (strcmp(op, "bucket-rm") == 0) {
		rc = id_named("SELECT id FROM objectstore WHERE name=?", a, &id);
		if (rc == 2)
			return reply(out, outlen, "err: ambiguous");
		if (rc != 0)
			return reply(out, outlen, "err: unknown store");
		if (sqlite3_prepare_v2(db,
		    "SELECT id FROM bucket WHERE objectstore_id=? AND name=?",
		    -1, &st, NULL) != SQLITE_OK)
			return reply(out, outlen, "err: bucket");
		sqlite3_bind_int64(st, 1, id);
		sqlite3_bind_text(st, 2, b, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(st) != SQLITE_ROW) {
			sqlite3_finalize(st);
			return reply(out, outlen, "err: unknown bucket");
		}
		bid = sqlite3_column_int64(st, 0);
		sqlite3_finalize(st);
		st = NULL;
		exec_sql("BEGIN IMMEDIATE");
		sqlite3_prepare_v2(db, "DELETE FROM grant_row WHERE bucket_id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, bid);
		sqlite3_step(st);
		sqlite3_finalize(st);
		st = NULL;
		sqlite3_prepare_v2(db, "DELETE FROM bucket WHERE id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, bid);
		sqlite3_step(st);
		sqlite3_finalize(st);
		exec_sql("COMMIT");
		return reply(out, outlen, "ok");
	}
	return 1;
}

int
global_ctl(const char *cmd, size_t cmdlen, char *out, size_t outlen)
{
	char *buf;
	const char *op;

	if (!db || cmd == NULL)
		return reply(out, outlen, "err: no db");
	buf = malloc(cmdlen + 1);
	if (buf == NULL)
		return -1;
	memcpy(buf, cmd, cmdlen);
	buf[cmdlen] = '\0';
	op = buf;

	if (strcmp(op, "add") == 0) {
		const char *ak = field_at(buf, cmdlen + 1, 1);
		const char *sk = field_at(buf, cmdlen + 1, 2);
		int rc;

		if (ak[0] == '\0' || sk[0] == '\0') {
			free(buf);
			return reply(out, outlen, "err: missing key");
		}
		rc = insert_key(ak, sk, 1);
		explicit_bzero((void *)sk, strlen(sk));
		free(buf);
		if (rc < 0)
			return reply(out, outlen, "err: add failed");
		if (rc == 1)
			return reply(out, outlen, "err: exists");
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "rm") == 0) {
		sqlite3_int64 kid, pid = 0;
		sqlite3_stmt *st = NULL;

		if (key_id(field_at(buf, cmdlen + 1, 1), &kid) != 0) {
			free(buf);
			return reply(out, outlen, "err: unknown key");
		}
		cache_drop(field_at(buf, cmdlen + 1, 1));
		exec_sql("BEGIN IMMEDIATE");
		if (sqlite3_prepare_v2(db,
		    "SELECT principal_id FROM access_key WHERE id=?",
		    -1, &st, NULL) == SQLITE_OK) {
			sqlite3_bind_int64(st, 1, kid);
			if (sqlite3_step(st) == SQLITE_ROW)
				pid = sqlite3_column_int64(st, 0);
			sqlite3_finalize(st);
		}
		st = NULL;
		sqlite3_prepare_v2(db, "DELETE FROM grant_row WHERE access_key_id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, kid);
		sqlite3_step(st);
		sqlite3_finalize(st);
		st = NULL;
		sqlite3_prepare_v2(db, "DELETE FROM access_key WHERE id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, kid);
		sqlite3_step(st);
		sqlite3_finalize(st);
		st = NULL;
		if (pid != 0) {
			sqlite3_prepare_v2(db, "DELETE FROM principal WHERE id=?",
			    -1, &st, NULL);
			sqlite3_bind_int64(st, 1, pid);
			sqlite3_step(st);
			sqlite3_finalize(st);
		}
		exec_sql("COMMIT");
		free(buf);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "list") == 0) {
		sqlite3_stmt *st = NULL;
		size_t used = 0;

		if (sqlite3_prepare_v2(db,
		    "SELECT access_key FROM access_key ORDER BY access_key",
		    -1, &st, NULL) != SQLITE_OK) {
			free(buf);
			return reply(out, outlen, "err: list");
		}
		used = (size_t)snprintf(out, outlen, "ok");
		while (sqlite3_step(st) == SQLITE_ROW && used + 1 < outlen) {
			const char *ak = (const char *)sqlite3_column_text(st, 0);
			int n = snprintf(out + used, outlen - used, "\n%s",
			    ak ? ak : "");
			if (n < 0)
				break;
			used += (size_t)n;
		}
		sqlite3_finalize(st);
		free(buf);
		return 0;
	}
	if (strcmp(op, "grant-add") == 0) {
		const char *ak = field_at(buf, cmdlen + 1, 1);
		const char *store = field_at(buf, cmdlen + 1, 2);
		const char *bkt = field_at(buf, cmdlen + 1, 3);
		const char *perm = field_at(buf, cmdlen + 1, 4);
		sqlite3_int64 kid, sid, bid = 0;
		sqlite3_stmt *st = NULL;
		int has_b = bkt[0] != '\0';

		if (strcmp(perm, "read") != 0 && strcmp(perm, "write") != 0 &&
		    strcmp(perm, "readwrite") != 0 && strcmp(perm, "none") != 0) {
			free(buf);
			return reply(out, outlen, "err: bad perm");
		}
		if (key_id(ak, &kid) != 0 || store_id(store, &sid) != 0) {
			free(buf);
			return reply(out, outlen, "err: unknown key or store");
		}
		if (has_b) {
			if (sqlite3_prepare_v2(db,
			    "SELECT id FROM bucket WHERE objectstore_id=? AND name=?",
			    -1, &st, NULL) != SQLITE_OK) {
				free(buf);
				return reply(out, outlen, "err: bucket");
			}
			sqlite3_bind_int64(st, 1, sid);
			sqlite3_bind_text(st, 2, bkt, -1, SQLITE_TRANSIENT);
			if (sqlite3_step(st) != SQLITE_ROW) {
				sqlite3_finalize(st);
				free(buf);
				return reply(out, outlen, "err: unknown bucket");
			}
			bid = sqlite3_column_int64(st, 0);
			sqlite3_finalize(st);
			st = NULL;
		}
		if (has_b) {
			sqlite3_prepare_v2(db,
			    "DELETE FROM grant_row WHERE access_key_id=?"
			    " AND objectstore_id=? AND bucket_id=?",
			    -1, &st, NULL);
			if (st != NULL) {
				sqlite3_bind_int64(st, 1, kid);
				sqlite3_bind_int64(st, 2, sid);
				sqlite3_bind_int64(st, 3, bid);
				sqlite3_step(st);
				sqlite3_finalize(st);
				st = NULL;
			}
		} else {
			sqlite3_prepare_v2(db,
			    "DELETE FROM grant_row WHERE access_key_id=?"
			    " AND objectstore_id=? AND bucket_id IS NULL",
			    -1, &st, NULL);
			if (st != NULL) {
				sqlite3_bind_int64(st, 1, kid);
				sqlite3_bind_int64(st, 2, sid);
				sqlite3_step(st);
				sqlite3_finalize(st);
				st = NULL;
			}
		}
		if (sqlite3_prepare_v2(db,
		    "INSERT INTO grant_row(access_key_id, objectstore_id,"
		    " bucket_id, perm) VALUES(?,?,?,?)", -1, &st, NULL)
		    != SQLITE_OK) {
			free(buf);
			return reply(out, outlen, "err: grant");
		}
		sqlite3_bind_int64(st, 1, kid);
		sqlite3_bind_int64(st, 2, sid);
		if (has_b)
			sqlite3_bind_int64(st, 3, bid);
		else
			sqlite3_bind_null(st, 3);
		sqlite3_bind_text(st, 4, perm, -1, SQLITE_TRANSIENT);
		if (sqlite3_step(st) != SQLITE_DONE) {
			sqlite3_finalize(st);
			free(buf);
			return reply(out, outlen, "err: grant");
		}
		sqlite3_finalize(st);
		free(buf);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "tenant-add") == 0) {
		sqlite3_stmt *st = NULL;

		sqlite3_prepare_v2(db, "INSERT INTO tenant(name, uuid) VALUES(?,?)",
		    -1, &st, NULL);
		if (st != NULL) {
			char id[37];

			uuid_new(id);
			sqlite3_bind_text(st, 1, field_at(buf, cmdlen + 1, 1), -1,
			    SQLITE_TRANSIENT);
			sqlite3_bind_text(st, 2, id, -1, SQLITE_TRANSIENT);
		}
		if (st == NULL || sqlite3_step(st) != SQLITE_DONE) {
			if (st)
				sqlite3_finalize(st);
			free(buf);
			return reply(out, outlen, "err: tenant");
		}
		sqlite3_finalize(st);
		free(buf);
		return reply(out, outlen, "ok");
	}
	if (strcmp(op, "tenant-rm") == 0) {
		sqlite3_stmt *st = NULL;
		sqlite3_int64 id;
		int kids = 0;

		sqlite3_prepare_v2(db, "SELECT id FROM tenant WHERE name=?",
		    -1, &st, NULL);
		sqlite3_bind_text(st, 1, field_at(buf, cmdlen + 1, 1), -1,
		    SQLITE_TRANSIENT);
		if (st == NULL || sqlite3_step(st) != SQLITE_ROW) {
			if (st)
				sqlite3_finalize(st);
			free(buf);
			return reply(out, outlen, "err: unknown tenant");
		}
		id = sqlite3_column_int64(st, 0);
		sqlite3_finalize(st);
		if (id == 1) {
			free(buf);
			return reply(out, outlen, "err: default");
		}
		st = NULL;
		sqlite3_prepare_v2(db,
		    "SELECT COUNT(*) FROM subscription WHERE tenant_id=?",
		    -1, &st, NULL);
		sqlite3_bind_int64(st, 1, id);
		if (sqlite3_step(st) == SQLITE_ROW)
			kids = sqlite3_column_int(st, 0);
		sqlite3_finalize(st);
		if (kids) {
			free(buf);
			return reply(out, outlen, "err: not empty");
		}
		st = NULL;
		sqlite3_prepare_v2(db, "DELETE FROM tenant WHERE id=?", -1, &st, NULL);
		sqlite3_bind_int64(st, 1, id);
		sqlite3_step(st);
		sqlite3_finalize(st);
		free(buf);
		return reply(out, outlen, "ok");
	}
	{
		int extra;

		extra = ctl_more(op,
		    field_at(buf, cmdlen + 1, 1),
		    field_at(buf, cmdlen + 1, 2),
		    field_at(buf, cmdlen + 1, 3),
		    out, outlen);
		free(buf);
		if (extra == 0)
			return 0;
		return reply(out, outlen, "err: unknown command");
	}
}
