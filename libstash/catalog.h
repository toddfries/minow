/* Bucket catalog. SQLite is one backend. Callers do not see SQL. */
#ifndef CATALOG_H
#define CATALOG_H

#include <stddef.h>
#include <stdint.h>

struct stash_catrec {
	uint64_t rowid;
	uint64_t size;
	uint64_t mtime;
	uint64_t crc64;
	uint64_t xxh_lo;
	uint64_t xxh_hi;
	unsigned char etag[18];
	int etag_len;
	char obj_sha1[41];
	char file_sha1[41];
	int64_t verified_at;
	char content_type[128];
	char content_disp[128];
	char cache_control[128];
	char content_enc[128];
	/* Length-prefixed user metadata, not JSON.
	 * u16le count, then count times: u16le nlen, name, u16le vlen, value.
	 * At most 32 names and 8192 bytes. */
	unsigned char extra[8192];
	size_t extra_len;
};

typedef struct stash_catalog stash_catalog;

int stash_catalog_create(const char *path);
int stash_catalog_open(const char *path, stash_catalog **out);
void stash_catalog_close(stash_catalog *c);
int stash_catalog_begin(stash_catalog *c);
int stash_catalog_upsert(stash_catalog *c, const char *key, struct stash_catrec *rec);
int stash_catalog_get(stash_catalog *c, const char *key, struct stash_catrec *rec);
int stash_catalog_delete(stash_catalog *c, const char *key);
int stash_catalog_commit(stash_catalog *c);
int stash_catalog_rollback(stash_catalog *c);
/* Next key with an empty file_sha1, after `after` (NULL starts). 0 found, 1 none. */
int stash_catalog_next_empty(stash_catalog *c, const char *after,
    char *key, size_t keycap, struct stash_catrec *rec);
/* Oldest row whose file_sha1 is set and verified_at is before cutoff. */
int stash_catalog_next_stale(stash_catalog *c, int64_t cutoff,
    char *key, size_t keycap, struct stash_catrec *rec);
/* set_file non-zero writes file_sha1. verified_at is always written. */
int stash_catalog_mark(stash_catalog *c, const char *key,
    const char *file_sha1, int64_t verified_at, int set_file);
int stash_catalog_bucket_scan(stash_catalog *c, int64_t *when);
int stash_catalog_set_bucket_scan(stash_catalog *c, int64_t when);

#endif
