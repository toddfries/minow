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

#define OBJV2_HDR 92
#define OBJV2_SHA 40

/* Running SHA1 of the payload. hashed is the next byte to read.
 * cont is the written prefix starting at byte 0. ahead_* is one
 * span already stored past a hole, or ahead_off is UINT64_MAX. */
struct objv2_hashq {
	SHA_CTX ctx;
	uint64_t hashed;
	uint64_t cont;
	uint64_t ahead_off;
	uint64_t ahead_len;
	int bad;
};

/* 0 if fd is a sealed v2 object and both hashes match. Fills rowid
 * and the two hex fields (41 bytes each, NUL terminated). */
int objv2_verify(int fd, uint64_t *rowid, char objhex[41], char hdrhex[41]);

/* Write a sealed header at offset 0. Payload is already at OBJV2_HDR.
 * obj_hex NULL: hash the payload. Non-NULL: copy those 40 hex chars
 * and do not hash the payload. Syncs the fd. */
int objv2_seal(int fd, uint64_t rowid, const char *obj_hex);

/* In-order read-back of payload bytes at OBJV2_HDR. note() records a
 * write of [off, off+len) and hashes every byte of the contiguous
 * prefix that is now on the fd. It stops at a hole. One span past
 * that hole is kept and hashed when the hole is filled. */
void objv2_hashq_init(struct objv2_hashq *q);
int objv2_hashq_note(struct objv2_hashq *q, int fd, uint64_t off, uint64_t len);
int objv2_hashq_finish(struct objv2_hashq *q, uint64_t payload_len, char hex[41]);
int objv2_hashq_save(const struct objv2_hashq *q, int fd);
int objv2_hashq_load(struct objv2_hashq *q, int fd);

#endif
