/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * Platform crypto: SHA-256 and ECDSA P-256 over raw X9.63 keys.
 *   macOS: CommonCrypto and Security.framework (crypto_apple.c).
 *   Linux: the system OpenSSL 3 libcrypto (crypto_openssl.c).
 * Keys and signatures use the same encodings on every platform, so a receipt
 * signed on one platform verifies on another.
 */
#ifndef GASKET_CRYPTO_H
#define GASKET_CRYPTO_H

#include <stddef.h>

#define GASKET_EC_PUB_LEN 65  /* X9.63 uncompressed point: 04 || X || Y */
#define GASKET_EC_PRIV_LEN 97 /* X9.63 point || scalar */
#define GASKET_EC_SIG_MAX 80  /* X9.62 DER ECDSA signature */

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
typedef CC_SHA256_CTX gasket_sha256_ctx;
#else
typedef struct {
    void *md; /* EVP_MD_CTX * */
} gasket_sha256_ctx;
#endif

int gasket_sha256_init(gasket_sha256_ctx *c);
void gasket_sha256_update(gasket_sha256_ctx *c, const void *data, size_t len);
void gasket_sha256_final(gasket_sha256_ctx *c, unsigned char out[32]);
void gasket_sha256(const void *data, size_t len, unsigned char out[32]);

/* New random key pair. Returns 0 on success. */
int gasket_ec_generate(unsigned char priv[GASKET_EC_PRIV_LEN], unsigned char pub[GASKET_EC_PUB_LEN]);
/* Check that priv is a valid key; copy its public half to pub. Returns 0 if valid. */
int gasket_ec_check_private(const unsigned char priv[GASKET_EC_PRIV_LEN],
                            unsigned char pub[GASKET_EC_PUB_LEN]);
/* ECDSA-SHA256 over msg. *siglen is set to the DER length. Returns 0 on success. */
int gasket_ec_sign(const unsigned char priv[GASKET_EC_PRIV_LEN], const void *msg, size_t len,
                   unsigned char sig[GASKET_EC_SIG_MAX], size_t *siglen);
/* 1: valid signature, 0: invalid signature, -1: pub is not a valid P-256 point. */
int gasket_ec_verify(const unsigned char pub[GASKET_EC_PUB_LEN], const void *msg, size_t len,
                     const unsigned char *sig, size_t siglen);

#endif /* GASKET_CRYPTO_H */
