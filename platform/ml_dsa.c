#include <stdint.h>
#include <openssl/opensslv.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error OpenSSL 3.5 or newer is required
#endif

int32_t ares_verify_pq(const unsigned char *pub, uint64_t npub, const unsigned char *msg,
                       uint64_t nmsg, const unsigned char *sig, uint64_t nsig) {
    if (npub != 1952 || nsig != 3309 || nmsg > 16384) return 0;
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return -1;
    int32_t result = -1;
    EVP_PKEY_CTX *builder = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX *verify = NULL;
    EVP_PKEY *key = NULL;
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, npub),
        OSSL_PARAM_construct_end()
    };
    if (builder && alg && EVP_PKEY_fromdata_init(builder) == 1 &&
        EVP_PKEY_fromdata(builder, &key, EVP_PKEY_PUBLIC_KEY, params) == 1 &&
        (verify = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL)) &&
        EVP_PKEY_verify_message_init(verify, alg, NULL) == 1)
        result = EVP_PKEY_verify(verify, sig, nsig, msg, nmsg) == 1;
    EVP_PKEY_CTX_free(verify);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(builder);
    return result;
}
