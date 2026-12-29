#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <share.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef ARES_GTK
#include <glib.h>
#else
#include <openssl/crypto.h>
#include <openssl/evp.h>
#endif

#ifdef ARES_AUTHENTICODE
#include "windows/authenticode.h"
static const volatile unsigned char record[96] = "ARES-AUTH-0001!!";
#else
static const volatile unsigned char record[64] = "ARES-IMAGE-0001!";
#endif
static const uint64_t image_limit = 256ull * 1024 * 1024;

static FILE *image_file(void) {
#ifdef _WIN32
    wchar_t path[32768];
    DWORD n = GetModuleFileNameW(NULL, path, 32768);
    if (!n || n >= 32768) return NULL;
    return _wfsopen(path, L"rb", _SH_DENYWR);
#else
    FILE *file = fopen("/proc/self/exe", "rb");
    struct stat st;
    if (file && (fstat(fileno(file), &st) || !S_ISREG(st.st_mode) || (st.st_mode & 06022))) {
        fclose(file);
        return NULL;
    }
    return file;
#endif
}

int32_t ares_image_ok(void) {
    unsigned char expected[sizeof record], actual[32];
    for (unsigned i = 0; i < sizeof expected; ++i) expected[i] = record[i];
    uint64_t offset, size;
    memcpy(&offset, expected + 16, 8);
    memcpy(&size, expected + 24, 8);
    if (size < sizeof expected || size > image_limit || offset > size - sizeof expected) return 0;
#ifndef ARES_GTK
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return 0;
#endif
    FILE *file = image_file();
    if (!file) return 0;
#ifdef ARES_AUTHENTICODE
    uint32_t checksum = 0, security = 0;
    if (!publisher_ok(file, expected + 64) || !signed_layout(file, size, offset, &checksum, &security)) {
        fclose(file);
        return 0;
    }
#endif
    int32_t ok = 0;
    unsigned char buf[65536];
#ifdef ARES_GTK
    GChecksum *ctx = g_checksum_new(G_CHECKSUM_SHA256);
    if (!ctx) goto finish;
#else
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) goto finish;
#endif
    for (uint64_t at = 0; at < size;) {
        size_t n = size - at > sizeof buf ? sizeof buf : (size_t)(size - at);
        if (fread(buf, 1, n, file) != n) goto finish;
#ifdef ARES_AUTHENTICODE
        if (!at) {
            if (security + 8 > n) goto finish;
            memset(buf + checksum, 0, 4);
            memset(buf + security, 0, 8);
        }
#endif
        if (at < offset + sizeof expected && at + n > offset) {
            uint64_t first = at > offset ? at : offset;
            uint64_t last = at + n < offset + sizeof expected ? at + n : offset + sizeof expected;
            if (memcmp(buf + (first - at), expected + (first - offset), (size_t)(last - first))) goto finish;
            if (first < offset + 32) first = offset + 32;
            if (last > offset + 64) last = offset + 64;
            if (first < last) memset(buf + (first - at), 0, (size_t)(last - first));
        }
#ifdef ARES_GTK
        g_checksum_update(ctx, buf, (gssize)n);
#else
        if (EVP_DigestUpdate(ctx, buf, n) != 1) goto finish;
#endif
        at += n;
    }
#ifndef ARES_AUTHENTICODE
    if (fgetc(file) != EOF || ferror(file)) goto finish;
#endif
#ifdef ARES_GTK
    gsize n = sizeof actual;
    g_checksum_get_digest(ctx, actual, &n);
    if (n != sizeof actual) goto finish;
#else
    unsigned n = 0;
    if (EVP_DigestFinal_ex(ctx, actual, &n) != 1 || n != sizeof actual) goto finish;
#endif
    ok = !memcmp(actual, expected + 32, sizeof actual);
finish:
#ifdef ARES_GTK
    if (ctx) g_checksum_free(ctx);
#else
    EVP_MD_CTX_free(ctx);
#endif
    if (fclose(file)) return 0;
    return ok;
}
