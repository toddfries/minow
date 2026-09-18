/*
 * CRC64-NVME (ECMA-182) implementation
 * Polynomial: 0xAD93D23594C935A9 (reversed: 0xA5A59356D2E16D3A)
 * Public domain / ISC compatible
 */

#ifndef CRC64_NVME_H
#define CRC64_NVME_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Initial CRC value */
#define CRC64_NVME_INIT 0xFFFFFFFFFFFFFFFFULL

/* Final XOR value */
#define CRC64_NVME_XOR  0xFFFFFFFFFFFFFFFFULL

/* Compute CRC64-NVME incrementally */
uint64_t crc64_nvme_update(uint64_t crc, const void *data, size_t len);

/* Compute CRC64-NVME from scratch */
static inline uint64_t crc64_nvme(const void *data, size_t len) {
    return crc64_nvme_update(CRC64_NVME_INIT, data, len) ^ CRC64_NVME_XOR;
}

#ifdef __cplusplus
}
#endif

#endif /* CRC64_NVME_H */