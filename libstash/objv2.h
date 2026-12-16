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

#include <stddef.h>
#include <stdint.h>

#define OBJV2_HDR 92
#define OBJV2_SHA 40

/* 0 if fd is a sealed v2 object and both hashes match. Fills rowid
 * and the two hex fields (41 bytes each, NUL terminated). */
int objv2_verify(int fd, uint64_t *rowid, char objhex[41], char hdrhex[41]);

/* Write a sealed header at offset 0. Payload is already at OBJV2_HDR.
 * obj_hex NULL: hash the payload. Non-NULL: copy those 40 hex chars
 * and do not hash the payload. Syncs the fd. */
int objv2_seal(int fd, uint64_t rowid, const char *obj_hex);

#endif
