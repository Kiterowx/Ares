#ifndef ARES_DESKTOP_H
#define ARES_DESKTOP_H
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include "dictionary.h"

enum { UI_APPLY, UI_CREATE, UI_ID, UI_GUIDE, PAGES };
enum { FIELD_ONE, FIELD_TWO, FIELD_OUTPUT, FIELD_TRUST, FIELDS };
typedef enum { APPLY, VERIFY, CREATE, IMPORT, EXPORT, KEYGEN, SHOW_ID } Operation;
typedef struct {
    Operation op;
    bool raw, classic, active, unsigned_ok;
    const char *base, *patch, *final, *output, *trust;
    const char *verified_patch, *verified_base;
} Request;

typedef struct {
    pid_t pid;
    int result_fd, exit_code;
    bool cancelling, overflow, warning;
    Operation op;
    double progress;
    Message stage, notice, value_kind;
    char line[2048], value[68];
    size_t used;
    bool succeeded, got_id;
    char result[65], sha[65], base_sha[65], id[50];
} Worker;

extern int ui_language;
extern const char *const language_names[6];
extern const char *const language_tags[6];
extern const char *const dictionary[6][MSG_COUNT];
extern const unsigned char shield_png[];
extern const size_t shield_size;
extern const unsigned char *const art_png[];
extern const size_t art_size[];
const char *tr(Message key);
bool use_locale(const char *name);
void clear_secret(void *buffer, size_t n);
bool raw_path(const char *path);
bool valid_suffix(const char *name, bool raw);
bool needs_key(const Request *req);
Message validate(const Request *req);
Message worker_start(Worker *worker, const Request *req, const char *secret);
void worker_cancel(Worker *worker);
bool worker_poll(Worker *worker);
bool platform_engine(char *path, size_t capacity);
bool platform_hash(int fd, unsigned char sha[32]);
#endif
