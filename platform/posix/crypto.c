#include <stdint.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>

uint64_t ares_hash_start(void) {
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    if (h && EVP_DigestInit_ex2(h, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(h);
        return 0;
    }
    return (uintptr_t)h;
}

void ares_hash_free(uint64_t h) { EVP_MD_CTX_free((EVP_MD_CTX *)(uintptr_t)h); }

int32_t ares_hash_update(uint64_t h, const unsigned char *data, uint64_t n) {
    return EVP_DigestUpdate((EVP_MD_CTX *)(uintptr_t)h, data, n) == 1;
}

int32_t ares_hash_finish(uint64_t h, unsigned char *result, uint64_t len) {
    unsigned int n = 0;
    return len == 32 && EVP_DigestFinal_ex((EVP_MD_CTX *)(uintptr_t)h, result, &n) == 1 && n == len;
}

static EVP_PKEY *as_key(uint64_t key) { return (EVP_PKEY *)(uintptr_t)key; }

void ares_key_free(uint64_t key) { EVP_PKEY_free(as_key(key)); }

int32_t ares_public(uint64_t h, unsigned char *out, uint64_t n) {
    EVP_PKEY *key = as_key(h);
    size_t received = 0;
    if (n == 1952 && EVP_PKEY_is_a(key, "ML-DSA-65"))
        return EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out, n, &received) == 1 &&
               received == n;
    unsigned char point[65];
    if (n != 64 || !EVP_PKEY_is_a(key, "EC") ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point, &received) != 1 ||
        received != sizeof point || point[0] != 4) return 0;
    memcpy(out, point + 1, 64);
    return 1;
}

int32_t ares_sign(uint64_t h, const unsigned char *msg, uint64_t len, unsigned char *out, uint64_t n) {
    if (len > 16384) return 0;
    EVP_PKEY *key = as_key(h);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!ctx) return 0;
    int ok = 0;
    if (n == 3309 && EVP_PKEY_is_a(key, "ML-DSA-65")) {
        EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
        size_t size = n;
        ok = alg && EVP_PKEY_sign_message_init(ctx, alg, NULL) == 1 &&
            EVP_PKEY_sign(ctx, out, &size, msg, len) == 1 && size == n;
        EVP_SIGNATURE_free(alg);
    } else if (len == 32 && n == 64 && EVP_PKEY_is_a(key, "EC")) {
        unsigned char der[80];
        size_t size = sizeof der;
        if (EVP_PKEY_sign_init(ctx) == 1 && EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1 &&
            EVP_PKEY_sign(ctx, der, &size, msg, len) == 1 && size <= sizeof der) {
            const unsigned char *p = der;
            ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)size);
            ok = sig && p == der + size && BN_bn2binpad(ECDSA_SIG_get0_r(sig), out, 32) == 32 &&
                BN_bn2binpad(ECDSA_SIG_get0_s(sig), out + 32, 32) == 32;
            ECDSA_SIG_free(sig);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int32_t ares_verify_ec(const unsigned char *pub, uint64_t npub, const unsigned char *hash,
                       uint64_t nhash, const unsigned char *raw, uint64_t nraw) {
    if (npub != 64 || nhash != 32 || nraw != 64) return 0;
    unsigned char point[65] = {4};
    memcpy(point + 1, pub, 64);
    char curve[] = "prime256v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, curve, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY_CTX *builder = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    ECDSA_SIG *sig = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(raw, 32, NULL), *s = BN_bin2bn(raw + 32, 32, NULL);
    unsigned char *der = NULL;
    int ok = 0;
    if (!sig || !r || !s || ECDSA_SIG_set0(sig, r, s) != 1) goto done;
    r = s = NULL;
    int len = i2d_ECDSA_SIG(sig, &der);
    ok = len > 0 && builder && EVP_PKEY_fromdata_init(builder) == 1 &&
        EVP_PKEY_fromdata(builder, &key, EVP_PKEY_PUBLIC_KEY, params) == 1 &&
        (ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL)) &&
        EVP_PKEY_public_check(ctx) == 1 && EVP_PKEY_verify_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1 &&
        EVP_PKEY_verify(ctx, der, (size_t)len, hash, nhash) == 1;
done:
    BN_free(r);
    BN_free(s);
    OPENSSL_free(der);
    ECDSA_SIG_free(sig);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(builder);
    return ok;
}
