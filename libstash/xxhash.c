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
 * xxHash - Fast Hash algorithm
 * Reference implementation (BSD-2-Clause)
 * Adapted for objd - single file, no dependencies
 *
 * Copyright (c) 2012-2020 Yann Collet
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 * list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "xxhash.h"
#include <string.h>
#include <stdlib.h>

/* Constants */
#define XXH_PRIME32_1  0x9E3779B1U
#define XXH_PRIME32_2  0x85EBCA77U
#define XXH_PRIME32_3  0xC2B2AE3DU
#define XXH_PRIME32_4  0x27D4EB2DU
#define XXH_PRIME32_5  0x165667B1U

#define XXH_PRIME64_1  0x9E3779B185EBCA87ULL
#define XXH_PRIME64_2  0xC2B2AE3D27D4EB4FULL
#define XXH_PRIME64_3  0x165667B19E3779F9ULL
#define XXH_PRIME64_4  0x85EBCA77C2B2AE63ULL
#define XXH_PRIME64_5  0x27D4EB2F165667C5ULL

#define XXH_PRIME_1  XXH_PRIME64_1
#define XXH_PRIME_2  XXH_PRIME64_2
#define XXH_PRIME_3  XXH_PRIME64_3
#define XXH_PRIME_4  XXH_PRIME64_4
#define XXH_PRIME_5  XXH_PRIME64_5

#define XXH3_SECRET_SIZE_MIN 136
#define XXH3_SECRET_DEFAULT_SIZE 192
#define XXH3_SECRET_SIZE  XXH3_SECRET_DEFAULT_SIZE

#define XXH3_MIDSIZE_MAX 240

/* Secret default */
static const uint8_t XXH3_kSecret[XXH3_SECRET_DEFAULT_SIZE] = {
    0x2D, 0xB8, 0xAF, 0xFE, 0x1C, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49,
    0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49, 0x49
};

/* Rotations */
static inline uint64_t XXH_rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t XXH_readLE64(const void *ptr) {
    const uint8_t *p = (const uint8_t *)ptr;
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

/* Multiply with 128-bit result (emulated) */
static inline void XXH_mult128(uint64_t a, uint64_t b, uint64_t *low, uint64_t *high) {
    __uint128_t r = (__uint128_t)a * (__uint128_t)b;
    *low = (uint64_t)r;
    *high = (uint64_t)(r >> 64);
}

/* XXH3 mix functions */
static inline uint64_t XXH3_mix16B(const uint8_t *input, const uint8_t *secret, uint64_t seed) {
    uint64_t a = XXH_readLE64(input) ^ XXH_readLE64(secret);
    uint64_t b = XXH_readLE64(input + 8) ^ XXH_readLE64(secret + 8);
    XXH_mult128(a + seed, b + seed, &a, &b);
    return a ^ b;
}

static inline void XXH3_accumulate_512(void *dst, const void *input, const void *secret) {
    uint64_t *acc = (uint64_t *)dst;
    const uint8_t *i = (const uint8_t *)input;
    const uint8_t *s = (const uint8_t *)secret;
    for (int j = 0; j < 8; j++) {
        uint64_t data = XXH_readLE64(i + j * 8);
        uint64_t sec = XXH_readLE64(s + j * 8);
        XXH_mult128(data ^ sec, XXH_PRIME_1, &acc[2*j], &acc[2*j+1]);
    }
}

static inline void XXH3_scrambleAcc(void *dst, const void *secret) {
    uint64_t *acc = (uint64_t *)dst;
    const uint8_t *s = (const uint8_t *)secret;
    for (int j = 0; j < 8; j++) {
        uint64_t key = XXH_readLE64(s + j * 8);
        uint64_t a = acc[2*j];
        uint64_t b = acc[2*j+1];
        a ^= key;
        a = XXH_rotl64(a, 31);
        a *= XXH_PRIME_1;
        b ^= key;
        b = XXH_rotl64(b, 31);
        b *= XXH_PRIME_1;
        acc[2*j] = a;
        acc[2*j+1] = b;
    }
}

static uint64_t XXH3_avalanche(uint64_t h) {
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;
    return h;
}

/* XXH3 64-bit */
uint64_t XXH3_64bits(const void *input, size_t len) {
    const uint8_t *p = (const uint8_t *)input;
    uint64_t h64 = XXH_PRIME_5;

    if (len <= 16) {
        if (len >= 4) {
            uint32_t v1 = XXH_readLE64(p);
            uint32_t v2 = XXH_readLE64(p + len - 4);
            h64 = ((uint64_t)v1 << 32) | v2;
        } else if (len > 0) {
            h64 = p[0];
            h64 |= (uint64_t)p[len >> 1] << 8;
            h64 |= (uint64_t)p[len - 1] << 16;
        }
        h64 ^= (uint64_t)len;
        return XXH3_avalanche(h64);
    }

    if (len <= 240) {
        uint64_t acc = len * XXH_PRIME_5;
        size_t ptr = 0;
        while (ptr + 16 <= len) {
            acc += XXH3_mix16B(p + ptr, XXH3_kSecret + ptr, 0);
            ptr += 16;
        }
        acc = XXH_rotl64(acc, 11);
        acc *= XXH_PRIME_1;
        acc ^= acc >> 15;
        acc *= XXH_PRIME_2;
        acc ^= acc >> 13;
        return XXH3_avalanche(acc);
    }

    /* Large input - use streaming approach */
    {
        XXH3_state_t state;
        XXH3_128bits_reset(&state);
        XXH3_128bits_update(&state, input, len);
        uint64_t lo, hi;
        XXH3_128bits_digest(&state, &lo, &hi);
        return lo ^ hi;
    }
}

/* XXH3 128-bit */
void XXH3_128bits(const void *input, size_t len, uint64_t *out_lo, uint64_t *out_hi) {
    const uint8_t *p = (const uint8_t *)input;

    if (len <= 16) {
        uint64_t a = len * XXH_PRIME_5;
        uint64_t b = len * XXH_PRIME_5;
        if (len >= 8) {
            a ^= XXH_readLE64(p);
            b ^= XXH_readLE64(p + len - 8);
        } else if (len > 0) {
            a ^= p[0];
            a |= (uint64_t)p[len >> 1] << 8;
            a |= (uint64_t)p[len - 1] << 16;
            b ^= a;
        }
        a = XXH3_avalanche(a);
        b = XXH3_avalanche(b);
        *out_lo = a;
        *out_hi = b;
        return;
    }

    if (len <= 240) {
        uint64_t acc[8];
        for (int i = 0; i < 8; i++) acc[i] = 0;
        
        size_t ptr = 0;
        while (ptr + 32 <= len) {
            XXH3_accumulate_512(acc, p + ptr, XXH3_kSecret + ptr);
            ptr += 32;
        }
        
        uint64_t lo = 0, hi = 0;
        for (int i = 0; i < 8; i++) {
            lo ^= acc[2*i];
            hi ^= acc[2*i+1];
        }
        lo = XXH3_avalanche(lo);
        hi = XXH3_avalanche(hi);
        *out_lo = lo;
        *out_hi = hi;
        return;
    }

    /* Large input - use streaming */
    XXH3_state_t state;
    XXH3_128bits_reset(&state);
    XXH3_128bits_update(&state, input, len);
    XXH3_128bits_digest(&state, out_lo, out_hi);
}

/* Streaming API */
XXH3_state_t *XXH3_createState(void) {
    return (XXH3_state_t *)calloc(1, sizeof(XXH3_state_t));
}

void XXH3_freeState(XXH3_state_t *statePtr) {
    free(statePtr);
}

int XXH3_128bits_reset(XXH3_state_t *statePtr) {
    if (!statePtr) return -1;
    memset(statePtr, 0, sizeof(*statePtr));
    statePtr->seed[0] = XXH_PRIME_1;
    statePtr->seed[1] = XXH_PRIME_2;
    return 0;
}

int XXH3_128bits_update(XXH3_state_t *statePtr, const void *input, size_t len) {
    if (!statePtr) return -1;
    const uint8_t *p = (const uint8_t *)input;
    const uint8_t *end = p + len;
    
    if (statePtr->buffered + len <= XXH3_SECRET_SIZE) {
        memcpy(statePtr->buffer + statePtr->buffered, p, len);
        statePtr->buffered += len;
        statePtr->total_len += len;
        return 0;
    }

    /* Flush buffer first */
    if (statePtr->buffered > 0) {
        size_t take = XXH3_SECRET_SIZE - statePtr->buffered;
        memcpy(statePtr->buffer + statePtr->buffered, p, take);
        XXH3_accumulate_512(statePtr->acc, statePtr->buffer, XXH3_kSecret);
        statePtr->buffered = 0;
        statePtr->total_len += take;
        p += take;
    }

    /* Process full blocks */
    while (p + XXH3_SECRET_SIZE <= end) {
        XXH3_accumulate_512(statePtr->acc, p, XXH3_kSecret);
        statePtr->total_len += XXH3_SECRET_SIZE;
        p += XXH3_SECRET_SIZE;
    }

    /* Remainder to buffer */
    if (p < end) {
        size_t rem = end - p;
        memcpy(statePtr->buffer, p, rem);
        statePtr->buffered = rem;
        statePtr->total_len += rem;
    }

    return 0;
}

void XXH3_128bits_digest(const XXH3_state_t *statePtr, uint64_t *out_lo, uint64_t *out_hi) {
    uint64_t acc[8];
    memcpy(acc, statePtr->acc, sizeof(acc));
    
    /* Process buffered data */
    if (statePtr->buffered > 0) {
        memset((void *)(statePtr->buffer + statePtr->buffered), 0, XXH3_SECRET_SIZE - statePtr->buffered);
        XXH3_accumulate_512(acc, statePtr->buffer, XXH3_kSecret);
    }

    XXH3_scrambleAcc(acc, XXH3_kSecret);
    
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; i++) {
        lo ^= acc[2*i];
        hi ^= acc[2*i+1];
    }
    lo = XXH3_avalanche(lo);
    hi = XXH3_avalanche(hi);
    *out_lo = lo;
    *out_hi = hi;
}