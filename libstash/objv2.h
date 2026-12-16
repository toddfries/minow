/*
 * Fixed 92-byte header in front of the object bytes.
 * Payload starts at an even offset.
 *
 *   0  magic 'M','2'
 *   2  version uint16 LE = 2
 *   4  catalog rowid uint64 LE
 *  12  SHA1 of object bytes, 40 ASCII hex, or spaces
 *  52  SHA1 of the header with this field still spaces, 40 ASCII hex
 *  92  object bytes
 */
#ifndef OBJV2_H
#define OBJV2_H

#include <openssl/sha.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define OBJV2_HDR 92
#define OBJV2_SHA 40
/* Fixed leaf span. Not the S3 part size and not the 1 MiB shuttle cargo. */
#define STASH_LEAF_BYTES 33554432u

/* One SHA1 rule for writers and checkers. Feed payload bytes in order.
 * A full leaf is STASH_LEAF_BYTES. The tail is one shorter leaf.
 * No bytes means no leaves and the root is SHA1 of the empty string.
 * The root is SHA1 of the raw 20-byte leaf digests concatenated in order.
 * want_file also keeps SHA1 of the payload bytes. That is not the root. */
struct stash_leafhash {
	SHA_CTX leaf;
	SHA_CTX root;
	SHA_CTX file;
	uint64_t fill;
	uint64_t total;
	int want_file;
	int finalized;
	int bad;
};

/* 0 if fd is a sealed v2 object and both hashes match. Fills rowid
 * and the two hex fields (41 bytes each, NUL terminated). */
int objv2_verify(int fd, uint64_t *rowid, char objhex[41], char hdrhex[41]);

/* Write a sealed header at offset 0. Payload is already at OBJV2_HDR.
 * obj_hex NULL: hash the payload. Non-NULL: copy those 40 hex chars
 * and do not hash the payload. Syncs the fd. v2 only. */
int objv2_seal(int fd, uint64_t rowid, const char *obj_hex);

/* v3 header. root_hex is 40 hex chars from stash_leafhash_final. */
int objv3_seal(int fd, uint64_t rowid, const char *root_hex);

void stash_leafhash_init(struct stash_leafhash *st, int want_file);
int stash_leafhash_update(struct stash_leafhash *st, const void *p, size_t n);
int stash_leafhash_final(struct stash_leafhash *st, char root_hex[41],
    char file_hex[41]);
/* Read [off, off+len) and run the same update/final. pace is called
 * with each read size when non-NULL (the patrol). GET passes NULL. */
int stash_leafhash_fd(int fd, off_t off, uint64_t len, char root_hex[41],
    char file_hex[41], void (*pace)(size_t));
int stash_leafhash_save(const struct stash_leafhash *st, int fd);
int stash_leafhash_load(struct stash_leafhash *st, int fd);
/* Sleep so a patrol read stays under OBJD_PATROL_BPS and OBJD_PATROL_IOPS. */
void stash_patrol_pace(size_t n);

#endif
