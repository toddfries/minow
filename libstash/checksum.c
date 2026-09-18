/*
 * libstash checksum implementations
 * ISC License
 */

#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"

/* CRC64-NVME (S3 CRC64) */
uint64_t stash_crc64_nvme(const void *data, size_t len, uint64_t crc) {
    return crc64_nvme_update(crc, data, len) ^ CRC64_NVME_XOR;
}

/* XXH3 128-bit */
void stash_xxh3_128(const void *data, size_t len, uint64_t *out_lo, uint64_t *out_hi) {
    XXH3_128bits(data, len, out_lo, out_hi);
}