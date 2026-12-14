/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * crypto.h on Linux: the system OpenSSL 3 libcrypto (no other dependency).
 * Keys use the same raw X9.63 encoding as Security.framework on macOS.
 */
#include "crypto.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <string.h>

int gasket_sha256_init(gasket_sha256_ctx *c)
{
    c->md = EVP_MD_CTX_new();
    if (!c->md || EVP_DigestInit_ex(c->md, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(c->md);
        c->md = NULL;
        return -1;
    }
    return 0;
}

void gasket_sha256_update(gasket_sha256_ctx *c, const void *data, size_t len)
{
    if (c->md)
        EVP_DigestUpdate(c->md, data, len);
}

void gasket_sha256_final(gasket_sha256_ctx *c, unsigned char out[32])
{
    unsigned int n = 0;
    if (!c->md || EVP_DigestFinal_ex(c->md, out, &n) != 1 || n != 32)
        memset(out, 0, 32); /* never reached in practice; an all-zero hash never matches */
    EVP_MD_CTX_free(c->md);
    c->md = NULL;
}

void gasket_sha256(const void *data, size_t len, unsigned char out[32])
{
    unsigned int n = 0;
    if (EVP_Digest(data, len, out, &n, EVP_sha256(), NULL) != 1 || n != 32)
        memset(out, 0, 32);
}

/* Build an EVP_PKEY from a raw public point and, optionally, a private scalar. */
static EVP_PKEY *pkey_from_raw(const unsigned char pub[GASKET_EC_PUB_LEN],
                               const unsigned char *scalar /* 32 bytes or NULL */)
{
    EVP_PKEY *pkey = NULL;
    BIGNUM *d = NULL;
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!b || !ctx || pub[0] != 0x04)
        goto out;
    if (!OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub, GASKET_EC_PUB_LEN))
        goto out;
    if (scalar) {
        d = BN_bin2bn(scalar, 32, NULL);
        if (!d || !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d))
            goto out;
    }
    params = OSSL_PARAM_BLD_to_param(b);
    if (!params || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &pkey, scalar ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) != 1)
        pkey = NULL;
    if (pkey) {
        /* Reject points off the curve and private keys that do not match. */
        EVP_PKEY_CTX *chk = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        int ok = chk && (scalar ? EVP_PKEY_pairwise_check(chk) : EVP_PKEY_public_check(chk)) == 1;
        EVP_PKEY_CTX_free(chk);
        if (!ok) {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    }
out:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(b);
    BN_clear_free(d);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

int gasket_ec_generate(unsigned char priv[GASKET_EC_PRIV_LEN], unsigned char pub[GASKET_EC_PUB_LEN])
{
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!g || EVP_PKEY_keygen_init(g) != 1 || EVP_PKEY_CTX_set_group_name(g, "prime256v1") != 1 ||
        EVP_PKEY_generate(g, &k) != 1)
        k = NULL;
    EVP_PKEY_CTX_free(g);
    BIGNUM *d = NULL;
    unsigned char *enc = NULL;
    int rc = -1;
    /* Not EVP_PKEY_get_octet_string_param: OpenSSL 3.0.2 returns success with
     * a length of 0 for the public key. */
    if (k && EVP_PKEY_get1_encoded_public_key(k, &enc) == GASKET_EC_PUB_LEN && enc[0] == 0x04 &&
        EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
        BN_bn2binpad(d, priv + GASKET_EC_PUB_LEN, 32) == 32) {
        memcpy(pub, enc, GASKET_EC_PUB_LEN);
        memcpy(priv, pub, GASKET_EC_PUB_LEN);
        rc = 0;
    }
    OPENSSL_free(enc);
    BN_clear_free(d);
    EVP_PKEY_free(k);
    return rc;
}

int gasket_ec_check_private(const unsigned char priv[GASKET_EC_PRIV_LEN],
                            unsigned char pub[GASKET_EC_PUB_LEN])
{
    EVP_PKEY *k = pkey_from_raw(priv, priv + GASKET_EC_PUB_LEN);
    if (!k)
        return -1;
    EVP_PKEY_free(k);
    memcpy(pub, priv, GASKET_EC_PUB_LEN);
    return 0;
}

int gasket_ec_sign(const unsigned char priv[GASKET_EC_PRIV_LEN], const void *msg, size_t len,
                   unsigned char sig[GASKET_EC_SIG_MAX], size_t *siglen)
{
    EVP_PKEY *k = pkey_from_raw(priv, priv + GASKET_EC_PUB_LEN);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    size_t n = GASKET_EC_SIG_MAX;
    int rc = -1;
    if (k && m && EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k) == 1 &&
        EVP_DigestSign(m, sig, &n, msg, len) == 1) {
        *siglen = n;
        rc = 0;
    }
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    return rc;
}

int gasket_ec_verify(const unsigned char pub[GASKET_EC_PUB_LEN], const void *msg, size_t len,
                     const unsigned char *sig, size_t siglen)
{
    EVP_PKEY *k = pkey_from_raw(pub, NULL);
    if (!k)
        return -1;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = m && EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, k) == 1 &&
             EVP_DigestVerify(m, sig, siglen, msg, len) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    return ok ? 1 : 0;
}
