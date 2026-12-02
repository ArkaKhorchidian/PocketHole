// Optional dashboard PIN. With no PIN set the dashboard is open to anyone on
// the PocketHole Wi-Fi (as before); with one, its API needs a session cookie
// from POST /api/login. The PIN is stored as a salted PBKDF2 hash, sessions
// as SHA-256 hashes of random tokens, both in NVS (so reboots and updates
// don't sign anyone out). Forgot the PIN? The screen's Controls page resets
// it: holding the device counts as owning it.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define AUTH_COOKIE      "ph_session"
#define AUTH_TOKEN_HEX   32    // 128-bit token, hex
#define AUTH_MAX_SESSIONS 8

typedef enum {
    AUTH_OK = 0,
    AUTH_WRONG_PIN,
    AUTH_LOCKED,     // too many wrong PINs from this client; see *wait_s
    AUTH_NO_PIN,     // nothing to log in to
    AUTH_ERROR,
} auth_result_t;

esp_err_t auth_init(void);

bool auth_pin_set(void);

// True if `cookie_header` (the request's Cookie header, may be NULL) carries
// a valid session. Always true while no PIN is set.
bool auth_session_ok(const char *cookie_header);

// Check `pin` for client `ip`; on success write a new session token
// (AUTH_TOKEN_HEX + 1 bytes) for the Set-Cookie header.
auth_result_t auth_login(uint32_t ip, const char *pin, char *token_out, uint32_t *wait_s);

// Set or change the PIN (caller has already checked the session). Signs out
// every other session; `token_out` gets a fresh one for the caller.
esp_err_t auth_set_pin(const char *pin, char *token_out);

// Remove the PIN and all sessions (dashboard, or the screen's reset button).
esp_err_t auth_clear_pin(void);

// End one session (sign out) or all of them.
void auth_logout(const char *cookie_header);
void auth_logout_all(void);
