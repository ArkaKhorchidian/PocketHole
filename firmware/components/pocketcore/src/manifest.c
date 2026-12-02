#include "manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_sha(const char *hex, uint8_t out[32])
{
    if (strlen(hex) != 64) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool parse_u32(const char *s, uint32_t *out)
{
    char *end;
    if (!*s || *s == '-') {
        return false;
    }
    unsigned long v = strtoul(s, &end, 10);
    if (*end || v > 0xFFFFFFFFul) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

// "<id> <size> <sha> <url>" where id is a serial or (firmware) a version.
static bool parse_artifact(char *rest, manifest_artifact_t *a, bool is_firmware)
{
    char *id = strtok(rest, " ");
    char *size = strtok(NULL, " ");
    char *sha = strtok(NULL, " ");
    char *url = strtok(NULL, " ");
    if (!id || !size || !sha || !url || strtok(NULL, " ")) {
        return false;
    }
    if (is_firmware) {
        if (strlen(id) >= sizeof(a->version)) {
            return false;
        }
        strcpy(a->version, id);
    } else if (!parse_u32(id, &a->serial)) {
        return false;
    }
    if (!parse_u32(size, &a->size) || a->size == 0 || !parse_sha(sha, a->sha256) ||
        strlen(url) >= sizeof(a->url)) {
        return false;
    }
    strcpy(a->url, url);
    a->present = true;
    return true;
}

bool manifest_parse(const char *text, size_t len, manifest_t *out)
{
    memset(out, 0, sizeof(*out));
    if (len > 8192) {
        return false;
    }
    char *buf = malloc(len + 1);
    if (!buf) {
        return false;
    }
    memcpy(buf, text, len);
    buf[len] = '\0';

    bool ok = false, header = false, have_seq = false;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r') {
            line[--l] = '\0';
        }
        if (!header) {
            if (strcmp(line, "pockethole-manifest 1") != 0) {
                goto done;
            }
            header = true;
            continue;
        }
        char *sp = strchr(line, ' ');
        if (!sp) {
            continue;
        }
        *sp = '\0';
        char *key = line, *rest = sp + 1;
        if (strcmp(key, "seq") == 0) {
            if (!parse_u32(rest, &out->seq)) goto done;
            have_seq = true;
        } else if (strcmp(key, "issued") == 0) {
            if (!parse_u32(rest, &out->issued)) goto done;
        } else if (strcmp(key, "blocklist") == 0) {
            if (!parse_artifact(rest, &out->blocklist, false)) goto done;
        } else if (strcmp(key, "model") == 0) {
            if (!parse_artifact(rest, &out->model, false)) goto done;
        } else if (strcmp(key, "firmware") == 0) {
            if (!parse_artifact(rest, &out->firmware, true)) goto done;
        }
        // anything else: newer format feature, ignore
    }
    ok = header && have_seq;
done:
    free(buf);
    if (!ok) {
        memset(out, 0, sizeof(*out));
    }
    return ok;
}

bool manifest_split_signature(const char *text, size_t len, size_t *body_len,
                              uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    while (len && (text[len - 1] == '\n' || text[len - 1] == '\r')) {
        len--;
    }
    size_t start = len;
    while (start && text[start - 1] != '\n') {
        start--;
    }
    if (len - start < 5 || memcmp(text + start, "sig ", 4) != 0) {
        return false;
    }
    const char *hex = text + start + 4;
    size_t hex_len = len - start - 4;
    if (hex_len == 0 || hex_len % 2 || hex_len / 2 > sig_cap) {
        return false;
    }
    for (size_t i = 0; i < hex_len / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        sig[i] = (uint8_t)((hi << 4) | lo);
    }
    *body_len = start;
    *sig_len = hex_len / 2;
    return true;
}

int manifest_version_compare(const char *a, const char *b)
{
    if (*a == 'v') a++;
    if (*b == 'v') b++;
    while (*a || *b) {
        unsigned long x = strtoul(a, (char **)&a, 10);
        unsigned long y = strtoul(b, (char **)&b, 10);
        if (x != y) {
            return x < y ? -1 : 1;
        }
        if (*a == '.') a++;
        if (*b == '.') b++;
        if ((*a && (*a < '0' || *a > '9')) || (*b && (*b < '0' || *b > '9'))) {
            break;  // suffixes like "-dev" are not ordered
        }
    }
    return 0;
}
