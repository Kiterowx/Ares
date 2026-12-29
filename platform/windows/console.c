#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

static volatile LONG cancelled;

static BOOL WINAPI stop(DWORD kind) {
    if (kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT) return FALSE;
    InterlockedExchange(&cancelled, 1);
    return TRUE;
}

int32_t ares_console_init(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    return !GetConsoleCP() || SetConsoleCtrlHandler(stop, TRUE);
}

int32_t ares_console_text(int32_t error, const uint16_t *text, uint32_t len) {
    HANDLE h = GetStdHandle(error ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    DWORD mode, n;
    if (!GetConsoleMode(h, &mode)) return 0;
    while (len) {
        if (!WriteConsoleW(h, text, len, &n, NULL) || !n || n > len) return -1;
        text += n;
        len -= n;
    }
    return 1;
}

int32_t ares_cancelled(void) { return InterlockedCompareExchange(&cancelled, 0, 0) != 0; }

void ares_progress(uint32_t stage, uint64_t at, uint64_t total) {
    static DWORD prior = UINT32_MAX;
    static ULONGLONG last;
    ULONGLONG now = GetTickCount64();
    if (stage == prior && at != total && now - last < 100) return;
    last = now;
    prior = stage;
    fprintf(stderr, "@progress %u %llu %llu\n", stage, (unsigned long long)at, (unsigned long long)total);
    fflush(stderr);
}

#include <shellapi.h>
#include <string.h>
#include <wchar.h>

int32_t ares_arguments(uint16_t *dest, uint32_t cap) {
    _Static_assert(sizeof(wchar_t) == sizeof(uint16_t), "Windows UTF-16 required");
    int count = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!argv) return -1;
    int32_t result = -1;
    uint32_t pos = 0;
    for (int i = 1; i < count; ++i) {
        size_t n = wcslen(argv[i]) + 1;
        if (n > cap - pos || n > 32768 ||
            !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], (int)n, NULL, 0, NULL, NULL))
            goto finish;
        memcpy(dest+pos, argv[i], n * sizeof(wchar_t));
        pos += (uint32_t)n;
    }
    result = (int32_t)pos;
finish:
    LocalFree(argv);
    return result;
}
