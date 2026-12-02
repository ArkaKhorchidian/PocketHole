// Dashboard PIN building blocks: PIN rules, PIN hashing (PBKDF2-HMAC-SHA256),
// constant-time compare, cookie parsing and a per-client rate limiter.
// Plain C + mbedTLS, host-testable; main/auth.c adds NVS and sessions.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AUTH_PIN_MIN       4
#define AUTH_PIN_MAX       8
#define AUTH_SALT_LEN      16
#define AUTH_HASH_LEN      32
#define AUTH_PBKDF2_ITERS  2000   // ~0.1 s on the ESP32-S3; slows offline guessing of an NVS dump
#define AUTH_LIMIT_SLOTS   8

// 4-8 ASCII digits.
bool auth_pin_valid(const char *pin);

// PBKDF2-HMAC-SHA256(pin, salt, iters) -> out. Returns false on error.
bool auth_hash_pin(const char *pin, const uint8_t salt[AUTH_SALT_LEN], uint32_t iters,
                   uint8_t out[AUTH_HASH_LEN]);

// Compare without leaking where the first difference is.
bool auth_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

// Value of cookie `name` from a Cookie request header ("a=1; ph_session=xyz").
bool auth_cookie_get(const char *header, const char *name, char *out, size_t out_sz);

// Wrong-PIN rate limiting, per client address. The first few mistakes are
// free; after that each one locks that client out for longer:
//   5th: 30 s, 6th: 60 s, 7th: 5 min, 8th and later: 15 min.
typedef struct {
    bool used;
    uint32_t ip;
    uint8_t fails;
    uint32_t locked_until_s;
    uint32_t last_s;
} auth_slot_t;

typedef struct {
    auth_slot_t s[AUTH_LIMIT_SLOTS];
} auth_limiter_t;

// Seconds this client must still wait before trying again (0 = may try).
uint32_t auth_limiter_wait(const auth_limiter_t *l, uint32_t ip, uint32_t now_s);
void auth_limiter_fail(auth_limiter_t *l, uint32_t ip, uint32_t now_s);
void auth_limiter_success(auth_limiter_t *l, uint32_t ip);

#ifdef __cplusplus
}
#endif
