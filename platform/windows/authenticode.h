#include <io.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

static int trusted_publisher_chain(const CRYPT_PROVIDER_SGNR *signer,
                                   PCCERT_CONTEXT leaf) {
    if (!signer || signer->dwError || !signer->pChainContext || !leaf) return 0;
    PCCERT_CHAIN_CONTEXT chain = signer->pChainContext;
    if (chain->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR ||
        !chain->cChain || !chain->rgpChain) return 0;
    PCERT_SIMPLE_CHAIN first = chain->rgpChain[0];
    if (!first || !first->cElement || !first->rgpElement || !first->rgpElement[0]) return 0;
    PCCERT_CONTEXT actual = first->rgpElement[0]->pCertContext;
    return actual && actual->cbCertEncoded && actual->cbCertEncoded == leaf->cbCertEncoded &&
           !memcmp(actual->pbCertEncoded, leaf->pbCertEncoded, leaf->cbCertEncoded);
}

static int publisher_ok(FILE *file, const unsigned char *pin) {
    wchar_t path[32768];
    DWORD n = GetModuleFileNameW(NULL, path, 32768);
    if (!n || n >= 32768) return 0;
    WINTRUST_FILE_INFO info = {0};
    info.cbStruct = sizeof info;
    info.pcwszFilePath = path;
    info.hFile = (HANDLE)_get_osfhandle(_fileno(file));
    if (info.hFile == INVALID_HANDLE_VALUE) return 0;
    WINTRUST_DATA trust = {0};
    trust.cbStruct = sizeof trust;
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &info;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | 0x2000u;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG result = WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &trust);
    int ok = 0;
    if (result == ERROR_SUCCESS && trust.hWVTStateData) {
        CRYPT_PROVIDER_DATA *provider = WTHelperProvDataFromStateData(trust.hWVTStateData);
        CRYPT_PROVIDER_SGNR *signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : NULL;
        CRYPT_PROVIDER_CERT *leaf = signer ? WTHelperGetProvCertFromChain(signer, 0) : NULL;
        if (leaf && trusted_publisher_chain(signer, leaf->pCert)) {
            unsigned char sha[32];
            DWORD size = sizeof sha;
            ok = CryptHashCertificate2(L"SHA256", 0, NULL, leaf->pCert->pbCertEncoded,
                                        leaf->pCert->cbCertEncoded, sha, &size)
                 && size == sizeof sha && !memcmp(pin, sha, sizeof sha);
        }
    }
    if (trust.hWVTStateData) {
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &trust);
    }
    return ok;
}

static uint32_t little32(const unsigned char *p) {
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}

static int signed_layout(FILE *file, uint64_t content, uint64_t record_offset,
                         uint32_t *checksum, uint32_t *security) {
    unsigned char dos[64], header[176], cert[8];
    if ((content & 7) || fseek(file, 0, SEEK_SET) || fread(dos, 1, sizeof dos, file) != sizeof dos ||
        memcmp(dos, "MZ", 2)) return 0;
    uint32_t pe = little32(dos + 60);
    if (pe < 64 || pe > 65536 - sizeof header || pe + sizeof header > record_offset ||
        fseek(file, (long)pe, SEEK_SET) || fread(header, 1, sizeof header, file) != sizeof header ||
        memcmp(header, "PE\0\0\x64\x86", 6) || header[24] != 0x0b || header[25] != 2 ||
        little32(header + 132) < 5) return 0;
    *checksum = pe + 88;
    *security = pe + 168;
    uint32_t offset = little32(header + 168), length = little32(header + 172);
    if (offset != content || length < 8 || length > 16u * 1024 * 1024 || (length & 7) ||
        fseek(file, 0, SEEK_END) || ftell(file) != (long)(offset + length) ||
        fseek(file, (long)offset, SEEK_SET) || fread(cert, 1, sizeof cert, file) != sizeof cert) return 0;
    uint32_t used = little32(cert);
    if (used < 8 || used > length || length - used >= 8 || little32(cert+4) != 0x00020200u)
        return 0;
    if (length > used) {
        if (fseek(file, (long)(offset + used), SEEK_SET)) return 0;
        for (uint32_t i = used; i < length; ++i) if (fgetc(file) != 0) return 0;
    }
    return !fseek(file, 0, SEEK_SET);
}
