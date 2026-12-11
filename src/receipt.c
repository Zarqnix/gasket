/*
 * Gasket — the local sandbox and flight recorder for AI coding agents.
 * Copyright 2026 Zarqnix Private Limited
 * SPDX-License-Identifier: Apache-2.0
 *
 * receipt.c — signed execution receipts.
 *   - Local ECDSA P-256 identity in ~/.gasket/keys/ (created on first run).
 *   - gasket_receipt.json: a compact JSON payload (policy hash, command,
 *     exit code, workspace diff hash, violation count), its SHA-256 and an
 *     ECDSA P-256 / SHA-256 signature over the exact payload bytes.
 *   - Offline verification: payload hash + signature, and the whole file must
 *     match the canonical layout byte for byte. Exit 0 valid, 1 otherwise.
 *
 * Crypto comes from the system Security.framework (no third-party code).
 */
#define _DARWIN_C_SOURCE 1
#include "gasket.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ALG_NAME "ECDSA-P256-SHA256"
#define RECEIPT_FORMAT 1
#define PUB_LEN 65   /* X9.63 uncompressed point */
#define PRIV_LEN 97  /* X9.63 point || scalar */

/* ------------------------------------------------------------------------ */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------ */

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const unsigned char *in, size_t n)
{
    char *out = malloc(4 * ((n + 2) / 3) + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n)
            v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n)
            v |= in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = i + 1 < n ? B64[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? B64[v & 63] : '=';
    }
    out[o] = '\0';
    return out;
}

static int b64_val(char c)
{
    const char *p = c ? strchr(B64, c) : NULL;
    return p ? (int)(p - B64) : -1;
}

/* Strict decoder: canonical padding only. Returns length or -1. */
static long b64_decode(const char *in, size_t n, unsigned char *out, size_t cap)
{
    if (n % 4 != 0)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        int a = b64_val(in[i]), b = b64_val(in[i + 1]);
        int pad2 = in[i + 2] == '=', pad3 = in[i + 3] == '=';
        int c = pad2 ? 0 : b64_val(in[i + 2]), d = pad3 ? 0 : b64_val(in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 || (pad2 && !pad3) || ((pad2 || pad3) && i + 4 != n))
            return -1;
        unsigned v = ((unsigned)a << 18) | ((unsigned)b << 12) | ((unsigned)c << 6) | (unsigned)d;
        size_t k = pad2 ? 1 : pad3 ? 2 : 3;
        if (o + k > cap)
            return -1;
        out[o++] = (unsigned char)(v >> 16);
        if (k > 1)
            out[o++] = (unsigned char)(v >> 8);
        if (k > 2)
            out[o++] = (unsigned char)v;
    }
    return (long)o;
}

static const char *home_dir(void)
{
    const char *h = getenv("HOME");
    if (h && h[0] == '/')
        return h;
    struct passwd *pw = getpwuid(getuid());
    return (pw && pw->pw_dir) ? pw->pw_dir : NULL;
}

int gasket_keys_dir(char out[PATH_MAX])
{
    const char *home = home_dir();
    if (!home)
        return -1;
    return snprintf(out, PATH_MAX, "%s/.gasket/keys", home) >= PATH_MAX ? -1 : 0;
}

static int read_file(const char *path, unsigned char **data, size_t *len, size_t max)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size > max) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    unsigned char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            free(buf);
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    *data = buf;
    *len = got;
    return 0;
}

static int write_file_excl(const char *path, const void *data, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
    if (fd < 0)
        return -1;
    const unsigned char *p = data;
    while (len) {
        ssize_t w = write(fd, p, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            close(fd);
            unlink(path);
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return close(fd);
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

/* ------------------------------------------------------------------------ */
/* Local signing identity                                                    */
/* ------------------------------------------------------------------------ */

/* Load ~/.gasket/keys/signing.key, creating a new P-256 key on first use. */
static SecKeyRef load_or_create_key(int *created)
{
    char dir[PATH_MAX], path[PATH_MAX], pubpath[PATH_MAX], gdir[PATH_MAX];
    *created = 0;
    if (gasket_keys_dir(dir) != 0)
        return NULL;
    snprintf(gdir, sizeof(gdir), "%.*s", (int)(strlen(dir) - strlen("/keys")), dir);
    snprintf(path, sizeof(path), "%s/signing.key", dir);
    snprintf(pubpath, sizeof(pubpath), "%s/signing.pub", dir);

    unsigned char *raw = NULL;
    size_t len = 0;
    if (read_file(path, &raw, &len, 4096) == 0) {
        SecKeyRef k = len == PRIV_LEN ? key_from_bytes(raw, len, kSecAttrKeyClassPrivate) : NULL;
        memset(raw, 0, len);
        free(raw);
        if (!k)
            fprintf(stderr, "gasket: %s is not a valid P-256 private key\n", path);
        return k;
    }
    if (errno != ENOENT) {
        fprintf(stderr, "gasket: cannot read %s: %s\n", path, strerror(errno));
        return NULL;
    }

    if ((mkdir(gdir, 0700) < 0 && errno != EEXIST) || (mkdir(dir, 0700) < 0 && errno != EEXIST)) {
        fprintf(stderr, "gasket: cannot create %s: %s\n", dir, strerror(errno));
        return NULL;
    }
    CFDictionaryRef attrs = ec_attrs(NULL);
    CFErrorRef err = NULL;
    SecKeyRef priv = SecKeyCreateRandomKey(attrs, &err); /* not stored in the keychain */
    CFRelease(attrs);
    if (!priv) {
        fputs("gasket: cannot generate ECDSA P-256 key\n", stderr);
        if (err)
            CFRelease(err);
        return NULL;
    }
    CFDataRef ext = SecKeyCopyExternalRepresentation(priv, NULL);
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    CFDataRef pext = pub ? SecKeyCopyExternalRepresentation(pub, NULL) : NULL;
    int ok = ext && pext && CFDataGetLength(ext) == PRIV_LEN && CFDataGetLength(pext) == PUB_LEN &&
             write_file_excl(path, CFDataGetBytePtr(ext), PRIV_LEN, 0600) == 0 &&
             write_file_excl(pubpath, CFDataGetBytePtr(pext), PUB_LEN, 0644) == 0;
    if (ext)
        CFRelease(ext);
    if (pext)
        CFRelease(pext);
    if (pub)
        CFRelease(pub);
    if (!ok) {
        fprintf(stderr, "gasket: cannot store signing key in %s: %s\n", dir, strerror(errno));
        CFRelease(priv);
        return NULL;
    }
    *created = 1;
    return priv;
}

static void key_id_hex(const unsigned char *pub, size_t len, char out[17])
{
    char full[65];
    gasket_sha256_hex(pub, len, full);
    memcpy(out, full, 16);
    out[16] = '\0';
}

/* ------------------------------------------------------------------------ */
/* Receipt layout                                                            */
/* ------------------------------------------------------------------------ */

/*
 * The receipt is always laid out exactly like this, so verification can
 * rebuild it from its parts and compare byte for byte:
 *
 * {
 *   "gasket_receipt": 1,
 *   "payload": <compact JSON object, one line>,
 *   "payload_sha256": "<hex>",
 *   "signature": {
 *     "algorithm": "ECDSA-P256-SHA256",
 *     "key_id": "<first 16 hex of sha256(public key)>",
 *     "public_key": "<base64 X9.63>",
 *     "value": "<base64 DER signature>"
 *   }
 * }
 */
static char *render_receipt(const char *payload, size_t plen, const char *payload_hash,
                            const char *key_id, const char *pub_b64, const char *sig_b64)
{
    const char *fmt = "{\n"
                      "  \"gasket_receipt\": %d,\n"
                      "  \"payload\": %.*s,\n"
                      "  \"payload_sha256\": \"%s\",\n"
                      "  \"signature\": {\n"
                      "    \"algorithm\": \"" ALG_NAME "\",\n"
                      "    \"key_id\": \"%s\",\n"
                      "    \"public_key\": \"%s\",\n"
                      "    \"value\": \"%s\"\n"
                      "  }\n"
                      "}\n";
    int n = snprintf(NULL, 0, fmt, RECEIPT_FORMAT, (int)plen, payload, payload_hash, key_id, pub_b64,
                     sig_b64);
    if (n < 0)
        return NULL;
    char *out = malloc((size_t)n + 1);
    if (out)
        snprintf(out, (size_t)n + 1, fmt, RECEIPT_FORMAT, (int)plen, payload, payload_hash, key_id,
                 pub_b64, sig_b64);
    return out;
}

/* Append a JSON string literal (escape only what JSON requires). */
static int jstr(char **buf, size_t *len, size_t *cap, const char *s)
{
    size_t need = *len + 6 * strlen(s) + 3;
    if (need > *cap) {
        size_t nc = *cap ? *cap : 512;
        while (nc < need)
            nc *= 2;
        char *nb = realloc(*buf, nc);
        if (!nb)
            return -1;
        *buf = nb;
        *cap = nc;
    }
    char *o = *buf + *len;
    *o++ = '"';
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            *o++ = '\\';
            *o++ = (char)*p;
        } else if (*p < 0x20) {
            o += snprintf(o, 7, "\\u%04x", *p);
        } else {
            *o++ = (char)*p;
        }
    }
    *o++ = '"';
    *o = '\0';
    *len = (size_t)(o - *buf);
    return 0;
}

static int jraw(char **buf, size_t *len, size_t *cap, const char *s)
{
    size_t n = strlen(s);
    if (*len + n + 1 > *cap) {
        size_t nc = *cap ? *cap : 512;
        while (nc < *len + n + 1)
            nc *= 2;
        char *nb = realloc(*buf, nc);
        if (!nb)
            return -1;
        *buf = nb;
        *cap = nc;
    }
    memcpy(*buf + *len, s, n + 1);
    *len += n;
    return 0;
}

int gasket_receipt_write(const char *project, const gasket_run_opts *opts,
                         const gasket_run_result *res)
{
    /* 1. Payload (compact, deterministic field order). */
    char *p = NULL, num[64], ts[32];
    size_t plen = 0, pcap = 0;
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);

    int e = jraw(&p, &plen, &pcap, "{\"run_id\":");
    e |= jstr(&p, &plen, &pcap, res->run_id);
    e |= jraw(&p, &plen, &pcap, ",\"gasket_version\":\"" GASKET_VERSION "\",\"timestamp\":");
    e |= jstr(&p, &plen, &pcap, ts);
    e |= jraw(&p, &plen, &pcap, ",\"cwd\":");
    e |= jstr(&p, &plen, &pcap, project);
    e |= jraw(&p, &plen, &pcap, ",\"command\":[");
    for (int i = 0; i < opts->argc; i++) {
        if (i)
            e |= jraw(&p, &plen, &pcap, ",");
        e |= jstr(&p, &plen, &pcap, opts->argv[i]);
    }
    e |= jraw(&p, &plen, &pcap, "],\"command_sha256\":");
    e |= jstr(&p, &plen, &pcap, res->command_sha256);
    e |= jraw(&p, &plen, &pcap, ",\"policy_sha256\":");
    e |= jstr(&p, &plen, &pcap, res->policy_sha256);
    snprintf(num, sizeof(num), ",\"exit_code\":%d,\"diff_sha256\":", res->exit_code);
    e |= jraw(&p, &plen, &pcap, num);
    e |= jstr(&p, &plen, &pcap, res->diff_sha256);
    snprintf(num, sizeof(num), ",\"violation_count\":%zu,\"allow_net\":%s,\"allow_env\":[",
             res->violation_count, opts->allow_net ? "true" : "false");
    e |= jraw(&p, &plen, &pcap, num);
    for (size_t i = 0; i < opts->allow_env_count; i++) {
        if (i)
            e |= jraw(&p, &plen, &pcap, ",");
        e |= jstr(&p, &plen, &pcap, opts->allow_env[i]);
    }
    e |= jraw(&p, &plen, &pcap, "],\"allow_path\":[");
    for (size_t i = 0; i < opts->allow_path_count; i++) {
        if (i)
            e |= jraw(&p, &plen, &pcap, ",");
        e |= jstr(&p, &plen, &pcap, opts->allow_path[i]);
    }
    e |= jraw(&p, &plen, &pcap, res->pty ? "],\"pty\":true,\"options_sha256\":"
                                          : "],\"pty\":false,\"options_sha256\":");
    e |= jstr(&p, &plen, &pcap, res->options_sha256);
    e |= jraw(&p, &plen, &pcap, "}");
    if (e) {
        free(p);
        fputs("gasket: out of memory\n", stderr);
        return -1;
    }

    /* 2. Sign. */
    int created = 0;
    SecKeyRef priv = load_or_create_key(&created);
    if (!priv) {
        free(p);
        return -1;
    }
    if (created) {
        char dir[PATH_MAX];
        gasket_keys_dir(dir);
        fprintf(stderr, "gasket: created ECDSA P-256 signing key in %s\n", dir);
    }
    CFDataRef msg = CFDataCreate(NULL, (const UInt8 *)p, (CFIndex)plen);
    CFErrorRef err = NULL;
    CFDataRef sig = SecKeyCreateSignature(priv, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msg, &err);
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    CFDataRef pext = pub ? SecKeyCopyExternalRepresentation(pub, NULL) : NULL;
    CFRelease(msg);
    CFRelease(priv);
    if (pub)
        CFRelease(pub);
    if (!sig || !pext || CFDataGetLength(pext) != PUB_LEN) {
        fputs("gasket: cannot sign receipt\n", stderr);
        if (sig)
            CFRelease(sig);
        if (pext)
            CFRelease(pext);
        if (err)
            CFRelease(err);
        free(p);
        return -1;
    }

    char phash[65], kid[17];
    gasket_sha256_hex(p, plen, phash);
    key_id_hex(CFDataGetBytePtr(pext), PUB_LEN, kid);
    char *pub_b64 = b64_encode(CFDataGetBytePtr(pext), PUB_LEN);
    char *sig_b64 = b64_encode(CFDataGetBytePtr(sig), (size_t)CFDataGetLength(sig));
    CFRelease(sig);
    CFRelease(pext);
    char *doc = (pub_b64 && sig_b64) ? render_receipt(p, plen, phash, kid, pub_b64, sig_b64) : NULL;
    free(pub_b64);
    free(sig_b64);
    free(p);
    if (!doc) {
        fputs("gasket: out of memory\n", stderr);
        return -1;
    }

    /* 3. Write atomically: temp file in the project, then rename. */
    char path[PATH_MAX], tmp[PATH_MAX];
    snprintf(path, sizeof(path), "%s/" GASKET_RECEIPT_FILE, project);
    snprintf(tmp, sizeof(tmp), "%s/.gasket/receipt.%d.tmp", project, (int)getpid());
    unlink(tmp);
    int rc = write_file_excl(tmp, doc, strlen(doc), 0644);
    free(doc);
    if (rc != 0 || rename(tmp, path) != 0) {
        fprintf(stderr, "gasket: cannot write %s: %s\n", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Verification                                                              */
/* ------------------------------------------------------------------------ */

/* Length of the JSON object starting at s[0]=='{' (strings respected), or 0. */
static size_t object_len(const char *s, size_t n)
{
    int depth = 0, in_str = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (in_str) {
            if (c == '\\')
                i++;
            else if (c == '"')
                in_str = 0;
            else if ((unsigned char)c < 0x20)
                return 0;
        } else if (c == '"') {
            in_str = 1;
        } else if (c == '{' || c == '[') {
            depth++;
        } else if (c == '}' || c == ']') {
            if (--depth == 0)
                return c == '}' ? i + 1 : 0;
        } else if (c == '\n') {
            return 0; /* payload is always a single line */
        }
    }
    return 0;
}

/* Copy the string value of `"key": "` found after *pos into out. */
static int field(const char *doc, size_t n, size_t *pos, const char *key, char *out, size_t cap)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\": \"", key);
    const char *s = strstr(doc + *pos, pat);
    if (!s || (size_t)(s - doc) >= n)
        return -1;
    s += strlen(pat);
    const char *end = strchr(s, '"');
    if (!end || (size_t)(end - s) >= cap)
        return -1;
    memcpy(out, s, (size_t)(end - s));
    out[end - s] = '\0';
    *pos = (size_t)(end - doc);
    return 0;
}

static int invalid(const char *path, const char *why)
{
    fprintf(stderr, "gasket: verify: %s: INVALID — %s\n", path, why);
    return GASKET_EXIT_INVALID;
}

int gasket_receipt_verify(const char *path)
{
    unsigned char *raw = NULL;
    size_t n = 0;
    if (read_file(path, &raw, &n, 1 << 20) != 0)
        return invalid(path, strerror(errno));
    const char *doc = (const char *)raw;
    if (strlen(doc) != n) {
        free(raw);
        return invalid(path, "contains NUL bytes");
    }

    const char *marker = "  \"payload\": ";
    const char *ps = strstr(doc, marker);
    if (!ps) {
        free(raw);
        return invalid(path, "no payload");
    }
    ps += strlen(marker);
    size_t plen = *ps == '{' ? object_len(ps, n - (size_t)(ps - doc)) : 0;
    if (!plen) {
        free(raw);
        return invalid(path, "malformed payload");
    }

    char phash[65] = "", kid[17] = "", pub_b64[256] = "", sig_b64[256] = "";
    size_t pos = (size_t)(ps - doc) + plen;
    if (field(doc, n, &pos, "payload_sha256", phash, sizeof(phash)) ||
        field(doc, n, &pos, "key_id", kid, sizeof(kid)) ||
        field(doc, n, &pos, "public_key", pub_b64, sizeof(pub_b64)) ||
        field(doc, n, &pos, "value", sig_b64, sizeof(sig_b64))) {
        free(raw);
        return invalid(path, "missing signature fields");
    }

    /* 1. The file must be exactly the canonical rendering of its parts. */
    char *canon = render_receipt(ps, plen, phash, kid, pub_b64, sig_b64);
    int same = canon && strlen(canon) == n && memcmp(canon, doc, n) == 0;
    free(canon);
    if (!same) {
        free(raw);
        return invalid(path, "receipt layout altered");
    }

    /* 2. Payload hash. */
    char actual[65];
    gasket_sha256_hex(ps, plen, actual);
    if (strcmp(actual, phash) != 0) {
        free(raw);
        return invalid(path, "payload hash mismatch (payload was modified)");
    }

    /* 3. Public key and key id. */
    unsigned char pub[PUB_LEN + 4], sig[128];
    long publen = b64_decode(pub_b64, strlen(pub_b64), pub, sizeof(pub));
    long siglen = b64_decode(sig_b64, strlen(sig_b64), sig, sizeof(sig));
    if (publen != PUB_LEN || pub[0] != 0x04 || siglen <= 0) {
        free(raw);
        return invalid(path, "malformed public key or signature encoding");
    }
    char expect_kid[17];
    key_id_hex(pub, PUB_LEN, expect_kid);
    if (strcmp(expect_kid, kid) != 0) {
        free(raw);
        return invalid(path, "key_id does not match public key");
    }

    /* 4. ECDSA P-256 signature over the exact payload bytes. */
    SecKeyRef key = key_from_bytes(pub, PUB_LEN, kSecAttrKeyClassPublic);
    if (!key) {
        free(raw);
        return invalid(path, "public key is not a valid P-256 point");
    }
    CFDataRef msg = CFDataCreate(NULL, (const UInt8 *)ps, (CFIndex)plen);
    CFDataRef sd = CFDataCreate(NULL, sig, siglen);
    Boolean ok = SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msg, sd, NULL);
    CFRelease(msg);
    CFRelease(sd);
    CFRelease(key);
    free(raw);
    if (!ok)
        return invalid(path, "ECDSA P-256 signature does not verify");

    /* Valid. Say whether it was signed by this machine's own key. */
    const char *trust = "signed by a key that is not this machine's Gasket key";
    char dir[PATH_MAX], pubpath[PATH_MAX];
    unsigned char *local = NULL;
    size_t llen = 0;
    if (gasket_keys_dir(dir) == 0) {
        snprintf(pubpath, sizeof(pubpath), "%s/signing.pub", dir);
        if (read_file(pubpath, &local, &llen, 4096) == 0) {
            if (llen == PUB_LEN && memcmp(local, pub, PUB_LEN) == 0)
                trust = "signed by this machine's Gasket key";
            free(local);
        }
    }
    printf("gasket: verify: %s: VALID — payload sha256 %s, " ALG_NAME " key %s (%s)\n", path, phash,
           kid, trust);
    return GASKET_EXIT_OK;
}
