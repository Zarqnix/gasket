/*
 * Gasket: the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * crypto.h on macOS: CommonCrypto and Security.framework. Keys are never
 * stored in the Keychain.
 */
#include "crypto.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <string.h>

int gasket_sha256_init(gasket_sha256_ctx *c)
{
    return CC_SHA256_Init(c) == 1 ? 0 : -1;
}

void gasket_sha256_update(gasket_sha256_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = data;
    while (len) { /* CC_LONG is 32-bit */
        CC_LONG n = len > 0x40000000u ? 0x40000000u : (CC_LONG)len;
        CC_SHA256_Update(c, p, n);
        p += n;
        len -= n;
    }
}

void gasket_sha256_final(gasket_sha256_ctx *c, unsigned char out[32])
{
    CC_SHA256_Final(out, c);
}

void gasket_sha256(const void *data, size_t len, unsigned char out[32])
{
    gasket_sha256_ctx c;
    gasket_sha256_init(&c);
    gasket_sha256_update(&c, data, len);
    gasket_sha256_final(&c, out);
}

static CFDictionaryRef ec_attrs(CFStringRef key_class)
{
    int bits = 256;
    CFNumberRef nbits = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeySizeInBits, kSecAttrKeyClass };
    const void *vals[] = { kSecAttrKeyTypeECSECPrimeRandom, nbits, key_class };
    CFDictionaryRef d = CFDictionaryCreate(NULL, keys, vals, key_class ? 3 : 2,
                                           &kCFTypeDictionaryKeyCallBacks,
                                           &kCFTypeDictionaryValueCallBacks);
    CFRelease(nbits);
    return d;
}

static SecKeyRef key_from_bytes(const unsigned char *bytes, size_t len, CFStringRef key_class)
{
    CFDataRef data = CFDataCreate(NULL, bytes, (CFIndex)len);
    CFDictionaryRef attrs = ec_attrs(key_class);
    SecKeyRef key = SecKeyCreateWithData(data, attrs, NULL);
    CFRelease(attrs);
    CFRelease(data);
    return key;
}

static int copy_external(SecKeyRef key, unsigned char *out, size_t len)
{
    CFDataRef ext = key ? SecKeyCopyExternalRepresentation(key, NULL) : NULL;
    int ok = ext && (size_t)CFDataGetLength(ext) == len;
    if (ok)
        memcpy(out, CFDataGetBytePtr(ext), len);
    if (ext)
        CFRelease(ext);
    return ok ? 0 : -1;
}

int gasket_ec_generate(unsigned char priv[GASKET_EC_PRIV_LEN], unsigned char pub[GASKET_EC_PUB_LEN])
{
    CFDictionaryRef attrs = ec_attrs(NULL);
    SecKeyRef k = SecKeyCreateRandomKey(attrs, NULL); /* not stored in the keychain */
    CFRelease(attrs);
    if (!k)
        return -1;
    SecKeyRef p = SecKeyCopyPublicKey(k);
    int rc = copy_external(k, priv, GASKET_EC_PRIV_LEN) == 0 &&
             copy_external(p, pub, GASKET_EC_PUB_LEN) == 0 ? 0 : -1;
    if (p)
        CFRelease(p);
    CFRelease(k);
    return rc;
}

int gasket_ec_check_private(const unsigned char priv[GASKET_EC_PRIV_LEN],
                            unsigned char pub[GASKET_EC_PUB_LEN])
{
    SecKeyRef k = key_from_bytes(priv, GASKET_EC_PRIV_LEN, kSecAttrKeyClassPrivate);
    if (!k)
        return -1;
    SecKeyRef p = SecKeyCopyPublicKey(k);
    int rc = copy_external(p, pub, GASKET_EC_PUB_LEN);
    if (p)
        CFRelease(p);
    CFRelease(k);
    return rc;
}

int gasket_ec_sign(const unsigned char priv[GASKET_EC_PRIV_LEN], const void *msg, size_t len,
                   unsigned char sig[GASKET_EC_SIG_MAX], size_t *siglen)
{
    SecKeyRef k = key_from_bytes(priv, GASKET_EC_PRIV_LEN, kSecAttrKeyClassPrivate);
    if (!k)
        return -1;
    CFDataRef m = CFDataCreate(NULL, msg, (CFIndex)len);
    CFDataRef s = SecKeyCreateSignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, NULL);
    CFRelease(m);
    CFRelease(k);
    int rc = -1;
    if (s && (size_t)CFDataGetLength(s) <= GASKET_EC_SIG_MAX) {
        *siglen = (size_t)CFDataGetLength(s);
        memcpy(sig, CFDataGetBytePtr(s), *siglen);
        rc = 0;
    }
    if (s)
        CFRelease(s);
    return rc;
}

int gasket_ec_verify(const unsigned char pub[GASKET_EC_PUB_LEN], const void *msg, size_t len,
                     const unsigned char *sig, size_t siglen)
{
    SecKeyRef k = key_from_bytes(pub, GASKET_EC_PUB_LEN, kSecAttrKeyClassPublic);
    if (!k)
        return -1;
    CFDataRef m = CFDataCreate(NULL, msg, (CFIndex)len);
    CFDataRef s = CFDataCreate(NULL, sig, (CFIndex)siglen);
    Boolean ok = SecKeyVerifySignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, s, NULL);
    CFRelease(m);
    CFRelease(s);
    CFRelease(k);
    return ok ? 1 : 0;
}
