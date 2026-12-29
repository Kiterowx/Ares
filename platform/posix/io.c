#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#if defined(__APPLE__) && !__has_include(<sys/xattr.h>)
extern ssize_t fgetxattr(int, const char *, void *, size_t, uint32_t, int);
extern int fsetxattr(int, const char *, const void *, size_t, uint32_t, int);
#else
#include <sys/xattr.h>
#endif
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

_Static_assert(sizeof(off_t) >= 8 && sizeof(uintptr_t) == 8, "Ares requires a 64-bit target");

typedef struct {
    int fd, dir, scratch;
    int sealed;
    uint64_t cursor;
    struct stat before;
    char stage[48];
    char *path;
    const char *destination;
} File;

static volatile sig_atomic_t cancelled;
static void stop(int sig) { (void)sig; cancelled = 1; }

int32_t ares_init(void) {
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return 0;
    struct rlimit core = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &core);
    umask(077);
    struct sigaction action = {0};
    action.sa_handler = stop;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGHUP, &action, NULL) || sigaction(SIGPIPE, &action, NULL)) return 0;
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGXFSZ, &action, NULL)) return 0;
    return 1;
}

int32_t ares_cancelled(void) { return cancelled != 0; }

static File *handle(uint64_t h) { return (File *)(uintptr_t)h; }
static File *allocate_file(void) {
    File *f = calloc(1, sizeof *f);
    if (f) f->fd = f->dir = f->scratch = -1;
    return f;
}

static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int same_entry(int dir, const char *name, int fd) {
    struct stat a, b;
    return !fstat(fd, &a) && !fstatat(dir, name, &b, AT_SYMLINK_NOFOLLOW) && same_inode(&a, &b);
}

static void release(File *f) {
    if (!f) return;
    if (f->scratch >= 0) {
        if (f->fd >= 0 && same_entry(f->scratch, "part", f->fd))
            (void)unlinkat(f->scratch, "part", 0);
        if (same_entry(f->dir, f->stage, f->scratch))
            (void)unlinkat(f->dir, f->stage, AT_REMOVEDIR);
        close(f->scratch);
    }
    if (f->fd >= 0) close(f->fd);
    if (f->dir >= 0) close(f->dir);
    free(f->path);
    free(f);
}

void ares_close(uint64_t h) { release(handle(h)); }

uint64_t ares_input(const char *name) {
    File *f = allocate_file();
    if (!f) return 0;
    f->path = strdup(name);
    if (!f->path) { release(f); return 0; }
    f->fd = open(name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY);
    if (f->fd < 0 || fstat(f->fd, &f->before) || !S_ISREG(f->before.st_mode) ||
        f->before.st_size < 0 || flock(f->fd, LOCK_SH | LOCK_NB)) {
        release(f);
        return 0;
    }
    return (uintptr_t)f;
}

uint64_t ares_reader(uint64_t h) {
    File *original = handle(h);
    File *f = allocate_file();
    if (!f) return 0;
    f->fd = fcntl(original->fd, F_DUPFD_CLOEXEC, 3);
    if (original->path) f->path = strdup(original->path);
    if (f->fd < 0 || !f->path) { release(f); return 0; }
    f->before = original->before;
    return (uintptr_t)f;
}

#ifdef __APPLE__
#define MT st_mtimespec
#define CT st_ctimespec
#else
#define MT st_mtim
#define CT st_ctim
#endif

static int unchanged(File *f) {
    struct stat now, *was = &f->before;
    return !fstat(f->fd, &now) && same_inode(&now, was) && now.st_size == was->st_size &&
        now.MT.tv_sec == was->MT.tv_sec && now.MT.tv_nsec == was->MT.tv_nsec &&
        now.CT.tv_sec == was->CT.tv_sec && now.CT.tv_nsec == was->CT.tv_nsec;
}

int32_t ares_stable(uint64_t h) {
    File *f = handle(h);
    return f->path && f->dir < 0 && same_entry(AT_FDCWD, f->path, f->fd) && unchanged(f);
}

uint64_t ares_size(uint64_t h) {
    struct stat st;
    return fstat(handle(h)->fd, &st) || st.st_size < 0 ? UINT64_MAX : (uint64_t)st.st_size;
}

int32_t ares_seek(uint64_t h, uint64_t off) {
    if (off > INT64_MAX) return 0;
    handle(h)->cursor = off;
    return 1;
}

static int capacity_error(void) {
    return errno == ENOSPC || errno == EDQUOT;
}

static int32_t transfer(File *f, unsigned char *dst, const unsigned char *src, uint64_t n) {
    if (n > INT64_MAX - f->cursor || (src && f->dir < 0)) return 0;
    while (n) {
        if (cancelled) return 0;
        size_t count = n > (1u << 22) ? 1u << 22 : (size_t)n;
        ssize_t done = src ? pwrite(f->fd, src, count, (off_t)f->cursor)
                           : pread(f->fd, dst, count, (off_t)f->cursor);
        if (done < 0 && errno == EINTR) continue;
        if (done < 0 && src && capacity_error()) return -1;
        if (done <= 0) return 0;
        if (src) src += done; else dst += done;
        f->cursor += (uint64_t)done;
        n -= (uint64_t)done;
    }
    return 1;
}

int32_t ares_read(uint64_t h, unsigned char *dst, uint64_t n) {
    return transfer(handle(h), dst, NULL, n);
}
int32_t ares_write(uint64_t h, const unsigned char *src, uint64_t n) {
    handle(h)->sealed = 0;
    return transfer(handle(h), NULL, src, n);
}

static int sync_fd(int fd) {
#ifdef __APPLE__
    if (!fcntl(fd, F_FULLFSYNC)) return 1;
#endif
    while (fsync(fd)) if (errno != EINTR) return 0;
    return 1;
}

int32_t ares_sync(uint64_t h) {
    File *f = handle(h);
    f->sealed = 0;
    if (f->dir < 0) return 0;
    if (!sync_fd(f->fd)) return capacity_error() ? -1 : 0;
    f->sealed = !fstat(f->fd, &f->before);
    return f->sealed;
}

static int attr_present(int fd, const char *name) {
#ifdef __APPLE__
    ssize_t n = fgetxattr(fd, name, NULL, 0, 0, 0);
    if (n < 0 && errno == ENOATTR) return 0;
#else
    ssize_t n = fgetxattr(fd, name, NULL, 0);
    if (n < 0 && errno == ENODATA) return 0;
#endif
    if (n >= 0) return 1;
    return errno == ENOTSUP ? 0 : -1;
}

int32_t ares_origin(uint64_t h) {
    int fd = handle(h)->fd;
#ifdef __APPLE__
    return attr_present(fd, "com.apple.quarantine");
#else
    int marker = attr_present(fd, "user.ares.downloaded");
    if (marker) return marker;
    return attr_present(fd, "user.xdg.origin.url");
#endif
}

static int mark_download(int fd) {
#ifdef __APPLE__
    char value[80];
    int n = snprintf(value, sizeof value, "0081;%llx;Ares;", (unsigned long long)time(NULL));
    return n > 0 && (size_t)n < sizeof value &&
        !fsetxattr(fd, "com.apple.quarantine", value, (size_t)n, 0, 0);
#else
    return !fsetxattr(fd, "user.ares.downloaded", "1", 1, 0);
#endif
}

static int open_parent(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char *dir = strndup(path, slash == path ? 1 : (size_t)(slash - path));
    if (!dir) return -1;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    free(dir);
    return fd;
}

int32_t ares_space(const char *path, uint64_t n) {
    int fd = open_parent(path);
    if (fd < 0) return -1;
    struct statvfs st;
    int ok = -1;
    if (!fstatvfs(fd, &st) && st.f_frsize)
        ok = st.f_bavail >= n / st.f_frsize + (n % st.f_frsize != 0);
    close(fd);
    return ok;
}

static int private_file(File *f, int32_t *status) {
#if defined(__linux__)
    f->fd = openat(f->dir, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (f->fd >= 0) return 1;
    if (capacity_error()) { *status = 3; return 0; }
#endif
    unsigned char nonce[16];
    if (RAND_bytes(nonce, sizeof nonce) != 1) return 0;
    memcpy(f->stage, ".ares-", 6);
    for (size_t i = 0; i < sizeof nonce; i++)
        snprintf(f->stage + 6 + 2 * i, 3, "%02x", nonce[i]);
    if (mkdirat(f->dir, f->stage, 0700)) {
        if (capacity_error()) *status = 3;
        return 0;
    }
    f->scratch = openat(f->dir, f->stage, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    struct stat st;
    if (f->scratch < 0 || fstat(f->scratch, &st) ||
        !same_entry(f->dir, f->stage, f->scratch)) return 0;
    if (st.st_uid != geteuid() || (st.st_mode & 077)) { *status = 4; return 0; }
    f->fd = openat(f->scratch, "part", O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600);
    if (f->fd < 0 && capacity_error()) *status = 3;
    return f->fd >= 0;
}

uint64_t ares_temporary(const char *path, uint32_t zone, int32_t *status) {
    *status = 0;
    File *f = allocate_file();
    if (!f) return 0;
    const char *name = strrchr(path, '/');
    name = name ? name + 1 : path;
    if (!*name || !strcmp(name, ".") || !strcmp(name, "..")) goto fail;
    f->dir = open_parent(path);
    if (f->dir < 0) goto fail;
    struct stat st;
    if (!fstatat(f->dir, name, &st, AT_SYMLINK_NOFOLLOW)) { *status = 1; goto fail; }
    if (errno != ENOENT) goto fail;
    f->path = strdup(path);
    if (!f->path || !private_file(f, status)) goto fail;
    f->destination = f->path + (name - path);
    if (zone && !mark_download(f->fd)) { *status = capacity_error() ? 3 : 2; goto fail; }
    return (uintptr_t)f;
fail:
    release(f);
    return 0;
}

int32_t ares_publish(uint64_t h, uint64_t size) {
    File *f = handle(h);
    if (f->dir < 0 || !f->destination || !f->sealed || ares_size(h) != size) return 0;
    if (!sync_fd(f->fd)) return capacity_error() ? -1 : 0;
    int parent = open_parent(f->path);
    if (parent < 0) return 0;
    struct stat a, b;
    int matches = !fstat(parent, &a) && !fstat(f->dir, &b) && same_inode(&a, &b);
    close(parent);
    if (!matches || !unchanged(f) || cancelled) return 0;
    if (f->scratch >= 0) {
        if (!same_entry(f->dir, f->stage, f->scratch) || !same_entry(f->scratch, "part", f->fd)) return 0;
#ifdef __APPLE__
        if (renameatx_np(f->scratch, "part", f->dir, f->destination, RENAME_EXCL)) return 0;
#else
        if (renameat2(f->scratch, "part", f->dir, f->destination, RENAME_NOREPLACE)) {
            if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) return 0;
            if (linkat(f->scratch, "part", f->dir, f->destination, 0)) return 0;
        }
#endif
    } else {
#ifdef __linux__
        if (linkat(f->fd, "", f->dir, f->destination, AT_EMPTY_PATH)) {
            char source[64];
            int n = snprintf(source, sizeof source, "/proc/self/fd/%d", f->fd);
            if (n < 0 || (size_t)n >= sizeof source ||
                linkat(AT_FDCWD, source, f->dir, f->destination, AT_SYMLINK_FOLLOW)) return 0;
        }
#else
        return 0;
#endif
    }
    (void)sync_fd(f->dir);
    release(f);
    return 1;
}

void ares_progress(uint32_t stage, uint64_t pos, uint64_t total) {
    static uint32_t last_stage = UINT32_MAX;
    static uint64_t last_ms;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return;
    uint64_t ms = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
    if (stage == last_stage && pos != total && ms - last_ms < 100) return;
    last_stage = stage;
    last_ms = ms;
    fprintf(stderr, "@progress %u %llu %llu\n", stage, (unsigned long long)pos, (unsigned long long)total);
}
