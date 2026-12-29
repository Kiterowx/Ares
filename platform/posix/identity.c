#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>

enum { ITERATIONS = 600000, MAX_STORE = 32768, MAX_PASS = 512 };
extern int32_t ares_cancelled(void);

static int unlock(char *pass, int create, int use_stdin, const char *prompt, const char *again) {
    if (use_stdin) {
        if (isatty(STDIN_FILENO)) return 0;
        size_t len = 0;
        unsigned char ch;
        for (;;) {
            ssize_t n = read(STDIN_FILENO, &ch, 1);
            if (n < 0) return 0;
            if (!n || ch == '\n') break;
            if (ch == '\r') {
                if (read(STDIN_FILENO, &ch, 1) != 1 || ch != '\n') return 0;
                break;
            }
            if (!ch || len >= MAX_PASS - 1) return 0;
            pass[len++] = (char)ch;
        }
        pass[len] = '\0';
    } else {
        if (!isatty(STDIN_FILENO) || !prompt || !again ||
            EVP_read_pw_string(pass, MAX_PASS, prompt, 0) != 0)
            return 0;
        if (create) {
            char confirm[MAX_PASS] = {0};
            size_t n = strlen(pass);
            int ok = EVP_read_pw_string(confirm, MAX_PASS, again, 0) == 0 &&
                     strlen(confirm) == n && CRYPTO_memcmp(pass, confirm, n) == 0;
            OPENSSL_cleanse(confirm, sizeof confirm);
            if (!ok) return 0;
        }
    }
    size_t n = strlen(pass);
    return n >= 12 && n < MAX_PASS - 1;
}

static int private_dir(int create) {
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') { errno = EINVAL; return -1; }
    int base = open(home, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (base < 0) return -1;
    struct stat st;
    if (fstat(base, &st) || st.st_uid != geteuid() || (st.st_mode & 0022) ||
        (create && mkdirat(base, ".ares", 0700) && errno != EEXIST)) {
        close(base);
        errno = EACCES;
        return -1;
    }
    int fd = openat(base, ".ares", O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    int cause = errno;
    close(base);
    if (fd < 0) errno = cause;
    if (fd >= 0 && (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0077))) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

static int current_store(int dir, const char *name, int fd, const struct stat *before) {
    struct stat now, entry;
    return !fstat(fd, &now) && !fstatat(dir, name, &entry, AT_SYMLINK_NOFOLLOW) &&
        S_ISREG(now.st_mode) && now.st_uid == geteuid() && !(now.st_mode & 0077) &&
        now.st_nlink == 1 && now.st_dev == entry.st_dev && now.st_ino == entry.st_ino &&
        now.st_size == before->st_size && now.st_mtim.tv_sec == before->st_mtim.tv_sec &&
        now.st_mtim.tv_nsec == before->st_mtim.tv_nsec && now.st_ctim.tv_sec == before->st_ctim.tv_sec &&
        now.st_ctim.tv_nsec == before->st_ctim.tv_nsec;
}

static int read_store(int fd, unsigned char *buf, size_t size) {
    size_t pos = 0;
    while (pos < size && !ares_cancelled()) {
        ssize_t n = pread(fd, buf + pos, size - pos, (off_t)pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        pos += (size_t)n;
    }
    return pos == size;
}

static int save_store(int dir, const char *name, const unsigned char *bytes, size_t size) {
    unsigned char nonce[16];
    char tmp[48] = ".new-";
    if (RAND_bytes(nonce, sizeof nonce) != 1) return 0;
    for (size_t i = 0; i < sizeof nonce; i++)
        snprintf(tmp + 5 + 2 * i, 3, "%02x", nonce[i]);
    int fd = openat(dir, tmp, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    size_t pos = 0;
    while (pos < size) {
        ssize_t n = write(fd, bytes + pos, size - pos);
        if (n < 0 && errno == EINTR && !ares_cancelled()) continue;
        if (n <= 0) break;
        pos += (size_t)n;
    }
    struct stat st, entry;
    unsigned char *copy = OPENSSL_malloc(size);
    int ok = copy && pos == size && !fsync(fd) && !fstat(fd, &st) && st.st_size == (off_t)size &&
        read_store(fd, copy, size) && !memcmp(copy, bytes, size) && current_store(dir, tmp, fd, &st);
    OPENSSL_clear_free(copy, size);
    if (ok) ok = !ares_cancelled() && !linkat(dir, tmp, dir, name, 0);
    if (!fstat(fd, &st) && !fstatat(dir, tmp, &entry, AT_SYMLINK_NOFOLLOW) &&
        entry.st_dev == st.st_dev && entry.st_ino == st.st_ino) (void)unlinkat(dir, tmp, 0);
    close(fd);
    (void)fsync(dir);
    return ok;
}

static int encode_store(EVP_PKEY *ec, EVP_PKEY *pq, const char *pass, unsigned char **der) {
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
    STACK_OF(PKCS7) *safes = NULL;
    PKCS12 *p12 = NULL;
    int len = 0;
    if (PKCS12_add_key(&bags, ec, 0, ITERATIONS, NID_aes_256_cbc, pass) &&
        (!pq || PKCS12_add_key(&bags, pq, 0, ITERATIONS, NID_aes_256_cbc, pass)) &&
        PKCS12_add_safe(&safes, bags, -1, 0, NULL) &&
        (p12 = PKCS12_add_safes(safes, NID_pkcs7_data)) &&
        PKCS12_set_mac(p12, pass, -1, NULL, 16, ITERATIONS, EVP_sha256()))
        len = i2d_PKCS12(p12, der);
    PKCS12_free(p12);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    return len;
}

static EVP_PKEY *extract_key(const PKCS12_SAFEBAG *bag, const char *pass, int pq) {
    if (PKCS12_SAFEBAG_get_nid(bag) != NID_pkcs8ShroudedKeyBag) return NULL;
    PKCS8_PRIV_KEY_INFO *info = PKCS12_decrypt_skey(bag, pass, -1);
    if (!info) return NULL;
    EVP_PKEY *key = EVP_PKCS82PKEY(info);
    PKCS8_PRIV_KEY_INFO_free(info);
    if (!key) return NULL;
    char group[64];
    size_t size = 0;
    if (!EVP_PKEY_is_a(key, pq ? "ML-DSA-65" : "EC") ||
        (!pq && (EVP_PKEY_get_group_name(key, group, sizeof group, &size) != 1 ||
                 strcmp(group, "prime256v1")))) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

static int decode_store(const unsigned char *bytes, int len, const char *pass, int classic,
                        EVP_PKEY **ec, EVP_PKEY **pq) {
    const unsigned char *cursor = bytes;
    PKCS12 *p12 = d2i_PKCS12(NULL, &cursor, len);
    STACK_OF(PKCS7) *safes = NULL;
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
    const ASN1_INTEGER *iter = NULL;
    int ok = 0;
    if (!p12 || cursor != bytes + len || !PKCS12_mac_present(p12)) goto end;
    PKCS12_get0_mac(NULL, NULL, NULL, &iter, p12);
    if (!iter || ASN1_INTEGER_get(iter) != ITERATIONS || PKCS12_verify_mac(p12, pass, -1) != 1)
        goto end;
    safes = PKCS12_unpack_authsafes(p12);
    if (!safes || sk_PKCS7_num(safes) != 1) goto end;
    bags = PKCS12_unpack_p7data(sk_PKCS7_value(safes, 0));
    if (!bags || sk_PKCS12_SAFEBAG_num(bags) != (classic ? 1 : 2)) goto end;
    *ec = extract_key(sk_PKCS12_SAFEBAG_value(bags, 0), pass, 0);
    if (!classic) *pq = extract_key(sk_PKCS12_SAFEBAG_value(bags, 1), pass, 1);
    ok = *ec && (classic || *pq);
end:
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    PKCS12_free(p12);
    return ok;
}

int32_t ares_identity(int32_t create, int32_t classic, int32_t use_stdin,
                      const char *prompt, const char *again,
                      uint64_t *handle_ec, uint64_t *handle_pq) {
    *handle_ec = *handle_pq = 0;
    int dir = private_dir(create);
    if (dir < 0) return !create && errno == ENOENT ? -2 : 0;
    const char *name = classic ? "classic.p12" : "hybrid.p12";
    int fd = -1, status = 0;
    struct stat st;
    char pass[MAX_PASS] = {0};
    unsigned char *der = NULL;
    EVP_PKEY *ec = NULL, *pq = NULL;
    if (create) {
        if (!fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW)) { status = -1; goto end; }
        if (errno != ENOENT || !unlock(pass, 1, use_stdin, prompt, again)) goto end;
        ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
        if (!classic) pq = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
        if (!ec || (!classic && !pq)) goto end;
        int len = encode_store(ec, pq, pass, &der);
        if (len <= 0 || len > MAX_STORE) goto end;
        EVP_PKEY *check_ec = NULL, *check_pq = NULL;
        int valid = decode_store(der, len, pass, classic, &check_ec, &check_pq) &&
            EVP_PKEY_eq(ec, check_ec) == 1 && (classic || EVP_PKEY_eq(pq, check_pq) == 1);
        EVP_PKEY_free(check_ec);
        EVP_PKEY_free(check_pq);
        if (!valid || !save_store(dir, name, der, (size_t)len)) goto end;
    } else {
        fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        if (fd < 0 && errno == ENOENT) { status = -2; goto end; }
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
            st.st_uid != geteuid() || (st.st_mode & 0077) || st.st_size <= 0 || st.st_size > MAX_STORE)
            goto end;
        der = OPENSSL_malloc((size_t)st.st_size);
        if (!der || !read_store(fd, der, (size_t)st.st_size) ||
            !unlock(pass, 0, use_stdin, prompt, again) || !decode_store(der, (int)st.st_size, pass, classic, &ec, &pq) ||
            !current_store(dir, name, fd, &st))
            goto end;
    }
    *handle_ec = (uintptr_t)ec;
    *handle_pq = (uintptr_t)pq;
    status = 1;
end:
    OPENSSL_cleanse(pass, sizeof pass);
    if (status != 1) { EVP_PKEY_free(ec); EVP_PKEY_free(pq); }
    OPENSSL_free(der);
    if (fd >= 0) close(fd);
    close(dir);
    return status;
}
