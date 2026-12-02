#include "auth_core.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"

bool auth_pin_valid(const char *pin)
{
    size_t n = pin ? strlen(pin) : 0;
    if (n < AUTH_PIN_MIN || n > AUTH_PIN_MAX) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (pin[i] < '0' || pin[i] > '9') {
            return false;
        }
    }
    return true;
}

bool auth_hash_pin(const char *pin, const uint8_t salt[AUTH_SALT_LEN], uint32_t iters,
                   uint8_t out[AUTH_HASH_LEN])
{
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)pin,
                                         strlen(pin), salt, AUTH_SALT_LEN, iters,
                                         AUTH_HASH_LEN, out) == 0;
}

bool auth_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

bool auth_cookie_get(const char *header, const char *name, char *out, size_t out_sz)
{
    if (!header || !name || !out || out_sz == 0) {
        return false;
    }
    size_t nlen = strlen(name);
    const char *p = header;
    while (*p) {
        while (*p == ' ' || *p == ';') {
            p++;
        }
        const char *end = strchr(p, ';');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len > nlen && strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
            size_t vlen = len - nlen - 1;
            if (vlen >= out_sz) {
                return false;
            }
            memcpy(out, p + nlen + 1, vlen);
            out[vlen] = '\0';
            return true;
        }
        if (!end) {
            break;
        }
        p = end + 1;
    }
    return false;
}

static uint32_t lock_for(uint8_t fails)
{
    switch (fails) {
    case 0: case 1: case 2: case 3: case 4:
        return 0;  // typos happen
    case 5:  return 30;
    case 6:  return 60;
    case 7:  return 300;
    default: return 900;
    }
}

static auth_slot_t *find(auth_limiter_t *l, uint32_t ip)
{
    for (int i = 0; i < AUTH_LIMIT_SLOTS; i++) {
        if (l->s[i].used && l->s[i].ip == ip) {
            return &l->s[i];
        }
    }
    return NULL;
}

uint32_t auth_limiter_wait(const auth_limiter_t *l, uint32_t ip, uint32_t now_s)
{
    const auth_slot_t *s = find((auth_limiter_t *)l, ip);
    return s && s->locked_until_s > now_s ? s->locked_until_s - now_s : 0;
}

void auth_limiter_fail(auth_limiter_t *l, uint32_t ip, uint32_t now_s)
{
    auth_slot_t *s = find(l, ip);
    if (!s) {
        // A free slot, else the one least recently used. A slot under an
        // active lockout is only reused when every slot is locked.
        s = &l->s[0];
        for (int i = 0; i < AUTH_LIMIT_SLOTS; i++) {
            auth_slot_t *c = &l->s[i];
            if (!c->used) {
                s = c;
                break;
            }
            bool c_locked = c->locked_until_s > now_s, s_locked = s->locked_until_s > now_s;
            if ((!c_locked && s_locked) || (c_locked == s_locked && c->last_s < s->last_s)) {
                s = c;
            }
        }
        memset(s, 0, sizeof(*s));
        s->used = true;
        s->ip = ip;
    }
    if (s->fails < 255) {
        s->fails++;
    }
    s->last_s = now_s;
    uint32_t lock = lock_for(s->fails);
    if (lock) {
        s->locked_until_s = now_s + lock;
    }
}

void auth_limiter_success(auth_limiter_t *l, uint32_t ip)
{
    auth_slot_t *s = find(l, ip);
    if (s) {
        memset(s, 0, sizeof(*s));
    }
}
