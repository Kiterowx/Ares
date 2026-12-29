#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "desktop.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int ui_language = 1;
const char *const language_names[6] = {"Español", "English", "日本語", "Português", "简体中文", "Русский"};
const char *const language_tags[6] = {"es", "en", "ja", "pt-BR", "zh-Hans", "ru"};

const char *tr(Message key) { return dictionary[ui_language][key]; }

bool use_locale(const char *name) {
    if (!name || !name[0] || !name[1] || (name[2] && !strchr("-_.@", name[2]))) return false;
    for (int i = 0; i < 6; i++)
        if (!strncasecmp(name, language_tags[i], 2)) { ui_language = i; return true; }
    return false;
}

void clear_secret(void *buf, size_t n) {
    volatile unsigned char *p = buf;
    while (n--) *p++ = 0;
}

static bool ext(const char *name, const char *suffix) {
    const char *dot = strrchr(name, '.');
    return dot && !strcasecmp(dot, suffix);
}

bool valid_suffix(const char *name, bool raw) {
    if (!name) return false;
    return raw ? ext(name, ".xdelta") || ext(name, ".vcdiff") || ext(name, ".xdelta3") ||
                 ext(name, ".vcd") : ext(name, ".ares");
}

bool raw_path(const char *path) {
    if (!path || !*path || valid_suffix(path, false)) return false;
    if (valid_suffix(path, true)) return true;
    struct stat st;
    if (lstat(path, &st) || !S_ISREG(st.st_mode)) return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return false;
    unsigned char magic[4];
    bool raw = !fstat(fd, &st) && S_ISREG(st.st_mode) && read(fd, magic, 4) == 4 &&
               !memcmp(magic, "\xd6\xc3\xc4\0", 4);
    close(fd);
    return raw;
}

bool needs_key(const Request *r) {
    return (r->op == CREATE && !r->raw) || r->op == IMPORT || r->op == KEYGEN || r->op == SHOW_ID;
}

static bool blank(const char *s) { return !s || !*s; }

Message validate(const Request *r) {
    if (r->op == KEYGEN || r->op == SHOW_ID) return MSG_Empty;
    if (r->op == CREATE) {
        if (blank(r->base) || blank(r->final) || blank(r->output)) return MSG_NeedPair;
        if (!valid_suffix(r->output, r->raw)) return r->raw ? MSG_RawExtension : MSG_AresExtension;
        return MSG_Empty;
    }
    if (blank(r->patch)) return MSG_NeedPatch;
    if (r->op == IMPORT) {
        if (blank(r->base)) return MSG_NeedBase;
        if (blank(r->final)) return MSG_Reference;
        return valid_suffix(r->output, false) ? MSG_Empty : MSG_AresExtension;
    }
    if (!r->raw && blank(r->trust)) return MSG_NeedId;
    if (r->op == EXPORT) return valid_suffix(r->output, true) ? MSG_Empty : MSG_RawExtension;
    if (r->op == VERIFY && r->raw && blank(r->base)) return MSG_NeedBase;
    if (r->op == APPLY && (blank(r->base) || blank(r->output))) return MSG_NeedOutput;
    if (r->op == APPLY && r->raw && blank(r->trust) && !r->unsigned_ok) return MSG_HashRequired;
    return MSG_Empty;
}

static int pinned_engine(char *name, size_t cap) {
    struct stat a, b;
    unsigned char digest[32];
    if (!platform_engine(name, cap) || name[0] != '/') return -1;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) return -1;
    if (fd < 3 || fstat(fd, &a) || !S_ISREG(a.st_mode) || (a.st_mode & 0022) ||
        (a.st_uid != 0 && a.st_uid != geteuid()) || a.st_size != ENGINE_SIZE ||
        !platform_hash(fd, digest) || memcmp(digest, engine_hash, sizeof digest) ||
        lstat(name, &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev) {
        close(fd);
        return -1;
    }
#ifdef __linux__
    int n = snprintf(name, cap, "/proc/self/fd/%d", fd);
    if (n <= 0 || (size_t)n >= cap) { close(fd); return -1; }
#endif
    return fd;
}

static bool channel(int fds[2]) {
#ifdef __linux__
    if (pipe2(fds, O_CLOEXEC)) return false;
#else
    if (pipe(fds)) return false;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) || fcntl(fds[1], F_SETFD, FD_CLOEXEC)) {
        close(fds[0]); close(fds[1]);
        fds[0] = fds[1] = -1;
        return false;
    }
#endif
    return fds[0] >= 3 && fds[1] >= 3;
}

static void close_pair(int fds[2]) {
    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
}

static bool launch(Worker *w, const char *exe, char **args, const char *pass) {
    char home[PATH_MAX + 6];
    const char *dir = getenv("HOME");
    if (!dir || *dir != '/' || strlen(dir) >= PATH_MAX) return false;
    snprintf(home, sizeof home, "HOME=%s", dir);
    char *env[] = { home, "LC_ALL=C", NULL };
    int in[2] = {-1, -1}, out[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return false;
    bool ok = false;
    if (!channel(in) || !channel(out) || fcntl(out[0], F_SETFL, O_NONBLOCK) ||
        posix_spawn_file_actions_adddup2(&actions, in[0], STDIN_FILENO) ||
        posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO) ||
        posix_spawn_file_actions_adddup2(&actions, out[1], STDERR_FILENO)) goto end;
    if (pass) {
        size_t n = strlen(pass);
        if (n < 12 || n > 510 || strpbrk(pass, "\n\r") || write(in[1], pass, n) != (ssize_t)n)
            goto end;
    }
    close(in[1]);
    in[1] = -1;
    pid_t pid = -1;
    if (!posix_spawn(&pid, exe, &actions, NULL, args, env) && pid > 0) {
        w->pid = pid;
        w->result_fd = out[0];
        out[0] = -1;
        ok = true;
    }
end:
    close_pair(in);
    close_pair(out);
    posix_spawn_file_actions_destroy(&actions);
    return ok;
}

Message worker_start(Worker *w, const Request *r, const char *secret) {
    if (w->pid > 0) return MSG_WorkerError;
    Message invalid = validate(r);
    if (invalid != MSG_Empty) return invalid;
    memset(w, 0, sizeof *w);
    w->stage = MSG_Starting;
    w->op = r->op;
    w->notice = MSG_WorkerError;
    w->value_kind = MSG_HashLabel;
    char exe[PATH_MAX];
    int fd = pinned_engine(exe, sizeof exe);
    if (fd < 0) return MSG_EngineMismatch;
    char *args[24] = { "ares" };
    int n = 1;
    switch (r->op) {
    case APPLY:
    case VERIFY:
        if (r->op == VERIFY && blank(r->base)) {
            args[n++] = "verify-patch";
        } else {
            args[n++] = r->op == APPLY ? "apply" : "verify";
            args[n++] = (char *)r->base;
        }
        args[n++] = (char *)r->patch;
        if (r->op == APPLY) args[n++] = (char *)r->output;
        if (!blank(r->trust)) {
            args[n++] = r->raw ? "--sha256" : "--id";
            args[n++] = (char *)r->trust;
        } else if (r->op == APPLY && r->raw && r->unsigned_ok) {
            args[n++] = "--allow-unsigned";
        }
        if (r->raw && blank(r->trust)) w->warning = true;
        break;
    case CREATE:
        args[n++] = "create";
        args[n++] = (char *)r->base;
        args[n++] = (char *)r->final;
        args[n++] = (char *)r->output;
        break;
    case EXPORT:
        args[n++] = "export";
        args[n++] = (char *)r->patch;
        args[n++] = (char *)r->output;
        args[n++] = "--id";
        args[n++] = (char *)r->trust;
        w->value_kind = MSG_PatchDigest;
        break;
    case IMPORT:
        args[n++] = "import";
        args[n++] = (char *)r->base;
        args[n++] = (char *)r->patch;
        args[n++] = (char *)r->final;
        args[n++] = (char *)r->output;
        if (!blank(r->trust)) {
            args[n++] = "--sha256";
            args[n++] = (char *)r->trust;
        }
        break;
    case KEYGEN:
    case SHOW_ID:
        args[n++] = r->op == KEYGEN ? "keygen" : "id";
        w->value_kind = MSG_MyId;
        break;
    }
    if (r->active && (r->op == APPLY || r->op == CREATE || r->op == IMPORT)) args[n++] = "--allow-active";
    if ((r->op == APPLY || r->op == IMPORT || r->op == EXPORT) && !blank(r->verified_patch)) {
        args[n++] = "--patch-sha256";
        args[n++] = (char *)r->verified_patch;
        if (r->op != EXPORT && !blank(r->verified_base)) {
            args[n++] = "--base-sha256";
            args[n++] = (char *)r->verified_base;
        }
    }
    if (needs_key(r)) {
        args[n++] = "--passphrase-stdin";
        if (r->classic) args[n++] = "--classic";
    }
    args[n++] = "--lang";
    args[n++] = (char *)language_tags[ui_language];
    args[n++] = "--progress";
    args[n] = NULL;
    bool ok = launch(w, exe, args, needs_key(r) ? secret : NULL);
    close(fd);
    return ok ? MSG_Empty : MSG_WorkerError;
}

void worker_cancel(Worker *w) {
    if (w->pid > 0 && !w->cancelling) {
        w->cancelling = true;
        w->stage = MSG_Stopping;
        (void)kill(w->pid, SIGTERM);
    }
}

static bool is_hash(const char *p) {
    return strlen(p) == 64 && strspn(p, "0123456789abcdef") == 64;
}

static void receive_line(Worker *w) {
    const char *s = w->line;
    static const Message stages[] = { MSG_Starting, MSG_CheckingPatch, MSG_CheckingBase,
        MSG_CheckingOutput, MSG_Applying, MSG_CheckingDisk, MSG_ReadingBase, MSG_Matching,
        MSG_Signing, MSG_Importing, MSG_Exporting, MSG_CheckingTarget, MSG_SavingPatch,
        MSG_CheckingExport, MSG_SavingResult };
    if (!strncmp(s, "@progress ", 10)) {
        unsigned idx;
        unsigned long long a, b;
        if (sscanf(s + 10, "%u %llu %llu", &idx, &a, &b) == 3 && !w->cancelling &&
            idx < sizeof stages / sizeof stages[0]) {
            w->stage = stages[idx];
            w->progress = b && a <= b ? (double)a / b : 0;
        }
        return;
    }
    if (!strncmp(s, "id=ares1-", 9) && strlen(s + 3) == 49 &&
        strspn(s + 9, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == 43) {
        memcpy(w->id, s + 3, sizeof w->id);
        w->got_id = true;
    } else if (!strncmp(s, "result_sha256=", 14) && is_hash(s + 14)) {
        memcpy(w->result, s + 14, sizeof w->result);
    } else if (!strncmp(s, "patch_sha256=", 13) && is_hash(s + 13)) {
        memcpy(w->sha, s + 13, sizeof w->sha);
    } else if (!strncmp(s, "base_sha256=", 12) && is_hash(s + 12)) {
        memcpy(w->base_sha, s + 12, sizeof w->base_sha);
    } else if (!strcmp(s, "status=applied")) w->notice = MSG_Saved;
    else if (!strcmp(s, "status=verified-patch")) w->notice = MSG_PatchOnly;
    else if (!strcmp(s, "status=verified")) w->notice = MSG_Verified;
    else if (!strcmp(s, "signature=none")) {
        if (w->op == CREATE) w->notice = MSG_RawCreated;
        else if (w->op == VERIFY) w->notice = w->warning ? MSG_CompareHash : MSG_MatchedHash;
    } else if (!strcmp(s, "status=created")) {
        w->notice = w->op == CREATE ? MSG_SignedCreated : MSG_Imported;
    } else if (!strcmp(s, "status=exported")) w->notice = MSG_Exported;
    else if (!strncmp(s, "profile=", 8)) w->notice = w->op == KEYGEN ? MSG_IdReady : MSG_PublishId;
    else {
        for (int i = 1; i < MSG_COUNT; i++) {
            if (!strcmp(s, tr((Message)i))) { w->notice = (Message)i; return; }
        }
    }
}

static bool drain(Worker *w) {
    char data[4096];
    for (;;) {
        ssize_t n = read(w->result_fd, data, sizeof data);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return false;
        if (n <= 0) return true;
        for (ssize_t i = 0; i < n; i++) {
            if (data[i] == '\n') {
                w->line[w->used] = 0;
                if (w->used && !w->overflow) receive_line(w);
                w->used = 0;
            } else if (data[i] != '\r') {
                if (w->used == sizeof w->line - 1 || !data[i]) w->overflow = true;
                else w->line[w->used++] = data[i];
            }
        }
    }
}

bool worker_poll(Worker *w) {
    if (w->pid <= 0) return true;
    (void)drain(w);
    int status;
    pid_t done = waitpid(w->pid, &status, WNOHANG);
    if (!done || (done < 0 && errno == EINTR)) return false;
    (void)drain(w);
    close(w->result_fd);
    w->pid = 0;
    w->result_fd = -1;
    w->exit_code = done > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (w->exit_code == 0 && !w->overflow) {
        const char *value = w->value_kind == MSG_MyId ? w->id :
                           w->value_kind == MSG_PatchDigest ? w->sha : w->result;
        bool pins = (w->op != VERIFY && w->op != CREATE && w->op != IMPORT) ||
                    (is_hash(w->sha) && is_hash(w->base_sha));
        if (pins && *value && w->notice != MSG_WorkerError) {
            snprintf(w->value, sizeof w->value, "%s", value);
            w->succeeded = true;
            if (w->warning && w->op == APPLY) w->notice = MSG_CompareHash;
        } else w->notice = MSG_WorkerError;
    } else if (w->cancelling || w->exit_code == 130) {
        w->notice = MSG_Cancelled;
    } else if (w->exit_code < 0 || w->overflow) w->notice = MSG_WorkerError;
    return true;
}
