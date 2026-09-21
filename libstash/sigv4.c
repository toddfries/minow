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
 * libstash - AWS SigV4 verification using LibreSSL
 * ISC License
 */

#include "stash.h"
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdio.h>

/* Internal helpers */

/* Convert hex string to binary */
static int hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    size_t hex_len = strlen(hex);
    if (hex_len != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        if (!isxdigit(hi) || !isxdigit(lo)) return -1;
        uint8_t v = 0;
        if (hi >= '0' && hi <= '9') v = (hi - '0') << 4;
        else if (hi >= 'a' && hi <= 'f') v = (hi - 'a' + 10) << 4;
        else v = (hi - 'A' + 10) << 4;
        if (lo >= '0' && lo <= '9') v |= lo - '0';
        else if (lo >= 'a' && lo <= 'f') v |= lo - 'a' + 10;
        else v |= lo - 'A' + 10;
        out[i] = v;
    }
    return 0;
}

/* Compute HMAC-SHA256 */
static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t *out) {
    HMAC(EVP_sha256(), key, key_len, data, data_len, out, NULL);
}

/* Compute SHA256 */
static void sha256(const uint8_t *data, size_t len, uint8_t *out) {
    SHA256(data, len, out);
}

/* AWS SigV4 key derivation */
static void sigv4_derive_key(const char *secret_key, const char *date,
                             const char *region, const char *service,
                             uint8_t *out_key) {
    char kdate[64];
    snprintf(kdate, sizeof(kdate), "AWS4%s", secret_key);
    
    uint8_t kdate_hash[SHA256_DIGEST_LENGTH];
    hmac_sha256((uint8_t *)kdate, strlen(kdate),
                (uint8_t *)date, strlen(date), kdate_hash);
    
    uint8_t kregion_hash[SHA256_DIGEST_LENGTH];
    hmac_sha256(kdate_hash, SHA256_DIGEST_LENGTH,
                (uint8_t *)region, strlen(region), kregion_hash);
    
    uint8_t kservice_hash[SHA256_DIGEST_LENGTH];
    hmac_sha256(kregion_hash, SHA256_DIGEST_LENGTH,
                (uint8_t *)service, strlen(service), kservice_hash);
    
    const char *signing = "aws4_request";
    hmac_sha256(kservice_hash, SHA256_DIGEST_LENGTH,
                (uint8_t *)signing, strlen(signing), out_key);
}



/* Compute string to sign */
static void sigv4_string_to_sign(const char *algorithm,
                                 const char *datetime,
                                 const char *credential_scope,
                                 const char *canonical_request,
                                 size_t canonical_len,
                                 uint8_t *out_hash) {
    uint8_t canon_hash[SHA256_DIGEST_LENGTH];
    sha256((uint8_t *)canonical_request, canonical_len, canon_hash);
    
    char hex_hash[65];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(hex_hash + i * 2, "%02x", canon_hash[i]);
    }
    
    size_t len = strlen(algorithm) + 1 + strlen(datetime) + 1 +
                 strlen(credential_scope) + 1 + 64;
    char *str = malloc(len + 1);
    snprintf(str, len + 1, "%s\n%s\n%s\n%s", algorithm, datetime, credential_scope, hex_hash);
    
    sha256((uint8_t *)str, len, out_hash);
    free(str);
}

/* Compute signature */
static void sigv4_compute_signature(const uint8_t *signing_key,
                                    const uint8_t *string_to_sign,
                                    uint8_t *out_sig) {
    hmac_sha256(signing_key, SHA256_DIGEST_LENGTH,
                string_to_sign, SHA256_DIGEST_LENGTH, out_sig);
}

/* Verify hex signature */
static int sigv4_verify_signature(const uint8_t *expected, const char *provided) {
    uint8_t provided_bin[SHA256_DIGEST_LENGTH];
    if (hex_decode(provided, provided_bin, SHA256_DIGEST_LENGTH) != 0) {
        return 0;
    }
    return CRYPTO_memcmp(expected, provided_bin, SHA256_DIGEST_LENGTH) == 0;
}

/* Public API */
int stash_sigv4_verify(const char *access_key, const char *secret_key,
                       const char *region, const char *service,
                       const char *datetime, const char *signed_headers,
                       const char *signature,
                       const char *canonical_request,
                       size_t canonical_len) {
    (void)access_key;  /* Used for lookup in real impl */
    (void)signed_headers;  /* Validated in canonical request */

    /* Derive signing key */
    uint8_t signing_key[SHA256_DIGEST_LENGTH];
    sigv4_derive_key(secret_key, datetime, region, service, signing_key);

    /* Build credential scope: date/region/service/aws4_request */
    char credential_scope[128];
    snprintf(credential_scope, sizeof(credential_scope), "%s/%s/%s/aws4_request", 
             datetime, region, service);

    /* Compute string to sign */
    uint8_t string_to_sign[SHA256_DIGEST_LENGTH];
    sigv4_string_to_sign("AWS4-HMAC-SHA256", datetime, credential_scope,
                         canonical_request, canonical_len, string_to_sign);

    /* Compute expected signature */
    uint8_t expected_sig[SHA256_DIGEST_LENGTH];
    sigv4_compute_signature(signing_key, string_to_sign, expected_sig);

    /* Verify */
    return sigv4_verify_signature(expected_sig, signature) ? STASH_OK : STASH_ERR_SIGV4;
}