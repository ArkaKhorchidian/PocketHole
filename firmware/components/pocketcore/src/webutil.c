#include "webutil.h"

#include <stdio.h>
#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool url_decode(const char *in, size_t len, char *out, size_t out_sz)
{
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            if (i + 2 >= len) return false;  // need two hex digits
            int hi = hexval(in[i + 1]);
            int lo = hexval(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            c = (char)((hi << 4) | lo);
            if (c == '\0') return false;
            i += 2;
        }
        if (o + 1 >= out_sz) return false;
        out[o++] = c;
    }
    out[o] = '\0';
    return true;
}

bool form_get_field(const char *body, const char *key, char *out, size_t out_sz)
{
    if (!body || !key || !out || out_sz == 0) {
        return false;
    }
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = body;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t plen = amp ? (size_t)(amp - p) : strlen(p);
        if (plen > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            return url_decode(p + klen + 1, plen - klen - 1, out, out_sz);
        }
        if (plen == klen && strncmp(p, key, klen) == 0) {
            return true;  // "key" with no '=' -> empty value
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

bool json_escape(const char *in, size_t len, char *out, size_t out_sz)
{
    if (out_sz == 0) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        char esc[7];
        const char *rep = NULL;
        switch (c) {
        case '"':  rep = "\\\""; break;
        case '\\': rep = "\\\\"; break;
        case '\n': rep = "\\n"; break;
        case '\r': rep = "\\r"; break;
        case '\t': rep = "\\t"; break;
        default:
            if (c < 0x20 || c == 0x7F) {
                snprintf(esc, sizeof(esc), "\\u%04x", c);
                rep = esc;
            }
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (o + rl >= out_sz) { out[o] = '\0'; return false; }
            memcpy(out + o, rep, rl);
            o += rl;
        } else {
            if (o + 1 >= out_sz) { out[o] = '\0'; return false; }
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return true;
}

bool domain_normalize(const char *in, char *out, size_t out_sz)
{
    if (!in || !out || out_sz == 0) {
        return false;
    }
    while (*in == ' ' || *in == '\t') {
        in++;
    }
    const char *scheme = strstr(in, "://");
    if (scheme) {
        in = scheme + 3;
    }
    if (in[0] == '*' && in[1] == '.') {
        in += 2;
    }
    size_t o = 0, label = 0, labels = 0;
    for (; *in && !strchr("/:?# \t\r\n", *in); in++) {
        char c = *in;
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c == '.') {
            if (label == 0) {
                return false;  // empty label ("a..b", leading dot)
            }
            labels++;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            if (++label > 63) {
                return false;
            }
        } else {
            return false;
        }
        if (o + 1 >= out_sz) {
            return false;
        }
        out[o++] = c;
    }
    if (o && out[o - 1] == '.') {
        o--;  // trailing dot (FQDN form)
    } else if (label) {
        labels++;
    }
    out[o] = '\0';
    return labels >= 2 && o <= 253;
}
