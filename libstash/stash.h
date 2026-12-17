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
 * libstash - C core for objd
 * ISC License
 */

#ifndef STASH_H
#define STASH_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Error codes */
enum stash_err {
	STASH_OK = 0,
	STASH_ERR_INVAL = -1,
	STASH_ERR_IO = -2,
	STASH_ERR_NOMEM = -3,
	STASH_ERR_SIGV4 = -4,
	STASH_ERR_CRC = -5,
	STASH_ERR_NOTFOUND = -6,
	STASH_ERR_EXISTS = -7,
	STASH_ERR_PARTIAL = -8,
};

/* Object metadata (packed, no Perl SVs) */
struct stash_meta {
	uint64_t size;          /* object size in bytes */
	uint64_t mtime;         /* modification time (unix epoch) */
	uint64_t crc64;         /* CRC64-NVME, finalized */
	uint64_t xxh3_lo;       /* in-tree 128-bit mix, low half */
	uint64_t xxh3_hi;       /* in-tree 128-bit mix, high half */
	uint8_t  etag[32];      /* raw etag bytes, not hex; etag_len is the count */
	uint16_t etag_len;
	uint8_t  flags;         /* STASH_F_* */
	uint8_t  reserved[3];
};

/* Metadata flags */
#define STASH_F_MULTIPART  0x01
#define STASH_F_EC         0x02  /* erasure coded (later) */

/* Error codes for streaming uploads (chunked / aws-chunked). */
#define STASH_ERR_BADCHUNK	(-9)	/* malformed, truncated, size mismatch */
#define STASH_ERR_BADDIGEST	(-10)	/* checksum trailer does not match */
#define STASH_ERR_NOTIMPL	(-11)	/* signed streaming, unknown checksum */
#define STASH_ERR_AGAIN		(-12)	/* non-blocking reader would block */

/* Streaming body reader: identity (Content-Length) or HTTP/1.1 chunked
 * (which is also the aws-chunked framing). */
struct stash_body {
	int fd;
	int chunked;
	int state;
	int eof;
	int err;
	int signed_chunks;
	unsigned char buf[65536];
	size_t off, len;
	char line[1024];
	size_t line_len;
	uint64_t chunk_left;
	uint64_t total;		/* decoded bytes delivered */
	int have_expect;
	uint64_t expect_len;	/* x-amz-decoded-content-length / Content-Length */
	char trailers[8192];	/* trailer lines, '\n' separated */
	size_t trailer_len;
	const char *trailer_decl;	/* x-amz-trailer request header */
	char ck_detail[64];		/* checksum algorithm text, for errors */
	int line_partial;		/* br_line resumed after EAGAIN */
	int saw_cr;			/* chunk CRLF saw the CR */
};

void stash_body_init(struct stash_body *b, int fd, int chunked);
/* Decoded bytes: >0 count, 0 end of body, -1 error (b->err). */
ssize_t stash_body_read(struct stash_body *b, void *dst, size_t want);
int stash_body_finish(struct stash_body *b);

void stash_crc64_b64(uint64_t crc, char out[13]);
/* Verify trailers in b->trailers (and the x-amz-trailer request header
 * trailer_decl, or NULL) against digests of the decoded body.
 * crc64 is the finalized CRC64-NVME. detail gets the algorithm name. */
struct stash_digest;	/* opaque; see chunked.c */
int stash_trailer_verify(const struct stash_body *b, const char *trailer_decl,
    uint64_t crc64, const struct stash_digest *dg, char *detail, size_t detail_cap);
struct stash_digest *stash_digest_new(void);
void stash_digest_free(struct stash_digest *d);
void stash_digest_init(struct stash_digest *d);
void stash_digest_update(struct stash_digest *d, const void *p, size_t n);
void stash_digest_final(struct stash_digest *d);

/* Buffer pool for zero-copy I/O */
struct stash_bufpool;
struct stash_buf {
	void *data;
	size_t len;
	size_t cap;
	struct stash_buf *next;
};

/* Buffer pool API */
struct stash_bufpool *stash_bufpool_create(size_t buf_size, size_t count);
void stash_bufpool_destroy(struct stash_bufpool *pool);
struct stash_buf *stash_bufpool_get(struct stash_bufpool *pool);
void stash_bufpool_put(struct stash_bufpool *pool, struct stash_buf *buf);

/* File I/O helpers */
int stash_pwrite_full(int fd, const void *buf, size_t count, off_t offset);
int stash_pread_full(int fd, void *buf, size_t count, off_t offset);
/* pread in_fd at offset; write out_fd sequentially (a socket, not pwrite). */
int stash_sendfile(int out_fd, int in_fd, off_t offset, size_t count);
int stash_sock_buffers(int fd, int bytes);
int stash_tcp_nodelay(int fd, int on);
int stash_write_full(int fd, const void *buf, size_t count);
struct stash_buf *stash_buf_acquire(void);
void stash_buf_release(struct stash_buf *buf);

/* Largest imsg payload between objd processes (imsgbuf_set_maxsize adds
 * the 16-byte header on top); an oversized compose fails with ERANGE.
 * Object bytes do not belong in imsgs. */
#define STASH_IMSG_MAX 1114112

/* HTTP response framing. extra is "Name: value\r\n" lines or empty. */
int stash_http_header(int fd, int status, const char *reason,
                      uint64_t content_length, const char *extra);
/* Headers without Content-Length; Connection: close. Body follows, then
 * the caller closes. Used so CompleteMultipartUpload can send 200 and
 * keep the socket alive with spaces while parts are concatenated. */
int stash_http_open(int fd, int status, const char *reason, const char *extra);
int stash_http_simple(int fd, int status, const char *reason,
                      const char *extra, const void *body, size_t body_len);
int stash_http_list(int fd, const char *bucket, const char *prefix,
                   const char *delimiter, int max_keys,
                   const char *continuation);
/* list_version 1 = ListObjects (Marker/NextMarker), 2 = ListObjectsV2.
 * encoding "url" percent-encodes keys, prefixes and the delimiter. */
int stash_http_list_v(int fd, const char *bucket, const char *prefix,
                   const char *delimiter, int max_keys,
                   const char *continuation, int list_version,
                   const char *encoding);

/* Initialize/fini global buffer pool */
int stash_pledge(const char *promises);
int stash_unveil(const char *path, const char *perms);
int stash_io_init(size_t buf_size, size_t pool_count);
void stash_io_fini(void);

/* SigV4 (LibreSSL HMAC-SHA256).
 * datetime is X-Amz-Date, YYYYMMDDTHHMMSSZ. The signing key and the
 * credential scope use that YYYYMMDD prefix, not the full timestamp.
 * HMAC is over the ASCII string-to-sign, not a hash of it.
 * access_key is unused: the caller has already chosen secret_key.
 */
int stash_sigv4_verify(const char *access_key, const char *secret_key,
                       const char *region, const char *service,
                       const char *datetime, const char *signed_headers,
                       const char *signature,
                       const char *canonical_request,
                       size_t canonical_len);

/* Canonical request from the pieces acl already has.
 * header_blob is name\0value\0 pairs (length-bounded, not a C string).
 * payload_hash NULL or "" is SHA256(""); UNSIGNED-PAYLOAD is accepted
 * (rclone signs that token instead of a digest of the body).
 * Signed header names must be lowercase and strictly sorted.
 */
int stash_sigv4_canonical(const char *method, const char *path,
                          const char *query, const char *header_blob,
                          size_t header_blob_len, const char *signed_headers,
                          const char *payload_hash, char *out, size_t out_cap,
                          size_t *out_len);

/* Header-only. body_len 0 must be the empty-payload hash.
 * An absent hash with body_len > 0 is STASH_ERR_SIGV4: the signature
 * then covers only SHA256(""), not the body.
 * A positive body_len is not compared to object bytes.
 */
int stash_sigv4_check_payload_hash(const char *payload_hash, size_t body_len);

/* Disk-path hook: compare a 32-byte digest hashed while reading to the
 * signed x-amz-content-sha256. Not called on the HTTP path.
 */
int stash_sigv4_payload_digest_match(const char *payload_hash,
                                     const uint8_t *digest, size_t digest_len);

/* One buffer, then the final XOR. Do not chain this; the return value
 * is finished. A running CRC uses crc64_nvme_update and XORs once. */
uint64_t stash_crc64_nvme(const void *data, size_t len, uint64_t crc);
void stash_xxh3_128(const void *data, size_t len, uint64_t *out_lo, uint64_t *out_hi);

/* Metadata serialization */
size_t stash_meta_serialize(const struct stash_meta *meta, const char *key, uint8_t *buf, size_t buf_len);
int stash_meta_deserialize(const uint8_t *buf, size_t len, char **key_out, struct stash_meta *meta);

/* Metadata file I/O */
int stash_meta_write(int fd, const char *key, const struct stash_meta *meta);
int stash_meta_read(int fd, char **key_out, struct stash_meta *meta);

/* Object operations (storage process only).
 * stash_put_fd reads exactly meta->size bytes (not to EOF) and fills
 * crc64, xxh3, and a 16-byte raw MD5 etag on success. */
/* payload_hash NULL or "" skips the check. A non-empty hash that
 * does not match the bytes read is STASH_ERR_SIGV4 and the object
 * is not renamed into place. */
int stash_put_fd(const char *bucket, const char *key, int fd,
                 struct stash_meta *meta, const char *payload_hash);
int stash_put_body(const char *bucket, const char *key, int fd,
                   struct stash_meta *meta, const char *payload_hash,
                   struct stash_body *body, char *crc_b64, size_t crc_b64_cap);
int stash_mkbucket(const char *bucket);
int stash_rmbucket(const char *bucket);
/* STASH_OK if the bucket directory is on any data disk. */
int stash_bucket_exists(const char *bucket);
/* Copy object bytes and the stored record onto dst. New mtime.
 * Same durability as PUT. STASH_ERR_INVAL if dst is src and replace
 * is 0. STASH_ERR_NOTFOUND if the source object is gone. The caller
 * checks that both buckets exist. replace non-zero stores the given
 * headers (NULL is empty) instead of the source record, and may name
 * the same key. */
int stash_copy_object(const char *dst_bucket, const char *dst_key,
    const char *src_bucket, const char *src_key, struct stash_meta *out);
int stash_copy_replace(const char *dst_bucket, const char *dst_key,
    const char *src_bucket, const char *src_key, struct stash_meta *out,
    int replace, const char *ctype, const char *disp, const char *cache,
    const char *enc, const void *extra, size_t extra_len);

/* Publish payload bytes (already on fd at payload_off) as a v2 object
 * on every data disk, with the catalog row synced before the rename.
 * Header strings and extra may be NULL. Does not write a .meta file. */
int stash_publish(const char *bucket, const char *key, int fd,
    off_t payload_off, uint64_t payload_len, const struct stash_meta *meta,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len);
/* fd already holds the payload at offset 92, under tmp_path on the
 * primary disk. Seal the header in place, sync the catalog, rename
 * onto the object. Other disks get one copy of those bytes. */
/* root_hex is 40 hex chars from stash_leafhash, or NULL to run
 * stash_leafhash_fd on this fd. file_sha1 is left empty. */
int stash_publish_inplace(const char *bucket, const char *key, int fd,
    const char *tmp_path, uint64_t payload_len, const struct stash_meta *meta,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len, const char *root_hex);
/* 0 and *outlen set, or -1 when the blob would pass 32 names or 8192
 * bytes, or a name or value contains CR, LF, or (names) a colon. */
int stash_user_meta_pack(unsigned char *dst, size_t cap, size_t *outlen,
    const char *const *names, const char *const *values, int n);
/* HTTP header block, each line ending in CRLF. 0, or -1 if the blob
 * does not parse or a stored field contains CR or LF. */
int stash_headers_format(const char *ctype, const char *disp,
    const char *cache, const char *enc, const void *extra, size_t extra_len,
    char *out, size_t outcap);
/* Header block for a stored object. Empty string when the object has
 * no catalog row. STASH_ERR_CRC when the row's blob does not parse. */
int stash_object_http(const char *bucket, const char *key,
    char *out, size_t outcap);
int stash_object_move(const char *src_bucket, const char *src_key,
    const char *dst_bucket, const char *dst_key);
int stash_object_remove(const char *bucket, const char *key);
/* 1 converted one object, 0 nothing left, -1 error. */
int stash_convert_one(void);
int stash_catalog_boot(void);
void stash_convert_start(void);
/* Patrol byte accounting. storage reads the totals for objctl sysctl. */
void stash_patrol_account(uint64_t bytes);
void stash_patrol_totals(uint64_t *files, uint64_t *bytes);
int stash_test_write_legacy(const char *bucket, const char *key,
    const void *data, size_t len);
int stash_init_args(const char *data_dir, size_t buf_size, size_t pool_count,
                    int fsync_data);
const char *stash_data_dir(void);
int stash_ndisks(void);
const char *stash_disk(int i);
int stash_disk_index(const char *key);
/* Default store: <disk>/buckets/<bucket> and <disk>/dbs/<bucket>.db.
 * Any other store, place "tid/sub/store": <disk>/tid/sub/store/<bucket>
 * and <disk>/tid/sub/store-dbs/<bucket>.db. The place is per thread. */
void stash_place_set(const char *rel);
const char *stash_place_get(void);
/* index 0 is the default store. Later indexes are other stores on disk. */
int stash_dbdir_at(const char *disk, int index, char *dir, size_t dsz,
    char *rel, size_t rsz);
int stash_bucketdir_at(const char *disk, int index, char *dir, size_t dsz,
    char *rel, size_t rsz);
int stash_bucket_path(char *buf, size_t n, const char *disk, const char *bucket);
int stash_object_path(char *buf, size_t n, const char *disk, const char *bucket,
    const char *key);
int stash_catalog_path(char *buf, size_t n, const char *disk, const char *bucket);
/* fsync fd once *mark is 64 MiB behind now, so a multi-gigabyte
 * write cannot pin the whole object as dirty pages. */
void stash_pace_dirty(int fd, off_t *mark, off_t now);
/* Tell the kernel the bytes in [start, end) will not be read again. */
void stash_forget_read(int fd, off_t start, off_t end);
int stash_find_object(char *buf, size_t buflen, const char *bucket,
    const char *key);
int stash_mkdir_for(const char *file_path);
int stash_fsync_file(int fd, const char *path);
int stash_rename_file(const char *from, const char *to);
int stash_dirsync_file(const char *file_path);
unsigned stash_test_rename_delay(void);
int stash_bucket_dir(char *buf, size_t buflen, const char *bucket);
int stash_get_sendfile(int out_fd, const char *bucket, const char *key,
                       off_t offset, size_t len);
int stash_head(const char *bucket, const char *key, struct stash_meta *meta);
int stash_delete(const char *bucket, const char *key);

/* Multipart */
int stash_multipart_init(const char *bucket, const char *key, char **upload_id);
/* payload_hash as for stash_put_fd: a real hex digest that does not
 * match the part bytes is STASH_ERR_SIGV4 and the part is removed.
 * etag_hex (33 bytes, or NULL) gets the lowercase hex MD5 of the part,
 * the S3 part ETag. */
int stash_multipart_put_part(const char *bucket, const char *key,
                             const char *upload_id, int part_number, int fd,
                             const struct stash_meta *meta,
                             const char *payload_hash, char *etag_hex);
int stash_multipart_put_part_body(const char *bucket, const char *key,
                             const char *upload_id, int part_number, int fd,
                             const struct stash_meta *meta,
                             const char *payload_hash, char *etag_hex,
                             struct stash_body *body, char *crc_b64,
                             size_t crc_b64_cap);
int stash_multipart_complete(const char *bucket, const char *key,
                             const char *upload_id, int part_count,
                             const int *part_numbers,
                             const char **part_etags, int beat_fd);
int stash_multipart_abort(const char *bucket, const char *key,
                          const char *upload_id);
/* payload_hash covers the request XML (xml_len bytes) read from fd. */
/* The object's ETag is the S3 multipart form: hex MD5 of the
 * concatenated binary part MD5s, "-", part count. In the .meta it is
 * 18 etag bytes (16 digest + uint16 LE count) instead of 16. */
int stash_multipart_complete_fd(const char *bucket, const char *key,
                                const char *upload_id, int fd, size_t xml_len,
                                const char *payload_hash);

/* Circuit disk ops. tag is a decimal transfer id. Any shuttle may run
 * a chunk: the temp path is derived, not remembered. */
int stash_circuit_pwrite(const char *bucket, const char *key, const char *tag,
    const void *buf, size_t n, uint64_t offset);
int stash_circuit_commit(const char *bucket, const char *key, const char *tag,
    const struct stash_meta *meta, const char *ctype, const char *disp,
    const char *cache, const char *enc, const void *extra, size_t extra_len);
int stash_circuit_abort(const char *bucket, const char *key, const char *tag);
int stash_circuit_pread(const char *bucket, const char *key,
    void *buf, size_t n, uint64_t offset, unsigned int xfer);
/* GET finished or abandoned. Logs the one-line counter and closes
 * the object fd kept for that transfer. */
void stash_circuit_read_end(unsigned int xfer);
/* STAT already hashed this transfer. Later preads must not hash again. */
void stash_circuit_read_trust(unsigned int xfer);
/* Nanoseconds spent queueing one chunk toward net. */
void stash_circuit_read_send(unsigned int xfer, uint64_t ns);

/* Byte circuit between net and disk shuttles. Object bytes stay in
 * this C path; Perl only sees ids and status. */
int stash_circuit_link(const char *station, int index, int fd);
int stash_circuit_nlinks(void);
int stash_circuit_shuttle_link(int fd);
int stash_circuit_shuttle_once(void);
/* 1 when a disk shuttle still has frame bytes queued to net. */
int stash_circuit_shuttle_queued(void);
int stash_circuit_start_put(int fd, const char *bucket, const char *key,
    const char *size_str, int chunked, int len_known,
    const char *payload_hash, const char *trailer,
    const char *ctype, const char *disp, const char *cache, const char *enc,
    const void *extra, size_t extra_len);
int stash_circuit_start_get(int fd, const char *bucket, const char *key,
    const char *range);
void stash_circuit_pump(void);
void stash_circuit_tick(int idle_s);
int stash_circuit_nfds(void);
/* *rw: 1 read, 2 write, 3 both. Returns the fd, or -1. */
int stash_circuit_fd_at(int i, int *rw);
/* 1 and fills the outs, 0 if nothing finished. */
int stash_circuit_take(unsigned int *id, int *http, uint64_t *bytes,
    char *etag, size_t etag_cap, char *crc, size_t crc_cap);

/* Configuration */
struct stash_config {
	const char *data_dir;     /* root for bucket directories */
	size_t buf_size;          /* buffer pool buffer size (e.g., 64KiB) */
	size_t pool_count;        /* buffer pool count */
	int fsync_data;           /* fsync after each write */
};

int stash_init(const struct stash_config *cfg);
void stash_fini(void);

/* Response logging and keep-alive (pass 8D). stash_http_header records the
 * status and Content-Length of the last response written; net marks a
 * request as "close after this response" in the request header, and
 * storage calls stash_conn_set_close before it writes the response.
 * Storage serves one request at a time, so one flag is enough. */
void stash_conn_set_close(int close_after);
int stash_conn_is_close(void);
void stash_resp_reset(void);
void stash_conn_broken_set(void);
int stash_conn_broken(void);
void stash_conn_broken_reset(void);
extern int stash_fs_trace_fd;
void stash_fs_trace(const char *, const char *, const char *);
int stash_resp_status(void);
uint64_t stash_resp_bytes(void);

#ifdef __cplusplus
}
#endif

#endif /* STASH_H */
