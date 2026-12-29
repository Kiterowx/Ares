#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int match_ascii(const unsigned char *s, size_t n, const char *word) {
    if (n != strlen(word)) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = s[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (unsigned char)word[i]) return 0;
    }
    return 1;
}

static int blank(unsigned char c) { return c == ' ' || c == '\t'; }

uint32_t ares_download_zone(unsigned char *data, uint64_t bytes) {
    if (!data || !bytes || bytes > 65536) return 4;
    size_t n = (size_t)bytes;
    if (n >= 2 && data[0] == 0xff && data[1] == 0xfe) {
        if (n % 2) return 4;
        size_t w = 0;
        for (size_t i = 2; i < n; i += 2)
            data[w++] = data[i + 1] ? 0xff : data[i];
        n = w;
    } else if (n >= 3 && !memcmp(data, "\xef\xbb\xbf", 3)) {
        data += 3;
        n -= 3;
    }
    if (memchr(data, 0, n)) return 4;
    int section = 0, seen_section = 0, zone = -1;
    for (size_t pos = 0; pos < n;) {
        size_t first = pos;
        while (pos < n && data[pos] != '\r' && data[pos] != '\n') ++pos;
        size_t end = pos;
        if (pos < n) ++pos;
        while (first < end && blank(data[first])) ++first;
        while (first < end && blank(data[end-1])) --end;
        if (first == end || data[first] == ';' || data[first] == '#') continue;
        if (data[first] == '[') {
            if (data[end-1] != ']') return 4;
            section = match_ascii(data + first, end - first, "[zonetransfer]");
            if (section && seen_section++) return 4;
            continue;
        }
        if (!section) continue;
        size_t eq = first;
        while (eq < end && data[eq] != '=') ++eq;
        if (eq == end) return 4;
        size_t key = eq;
        while (first < key && blank(data[key-1])) --key;
        if (!match_ascii(data + first, key - first, "zoneid")) continue;
        size_t val = eq + 1;
        while (val < end && blank(data[val])) ++val;
        if (zone != -1 || end - val != 1 || data[val] < '0' || data[val] > '4') return 4;
        zone = data[val] - '0';
    }
    if (zone < 0) return 4;
    return zone < 3 ? 0u : (uint32_t)zone;
}
