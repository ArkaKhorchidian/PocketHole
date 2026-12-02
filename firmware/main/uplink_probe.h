// Checks what the upstream Wi-Fi actually gives us: real internet, a login
// page (hotel / campus "captive portal"), or nothing. PocketHole uses this to
// step out of the way while someone signs in.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    UPLINK_UNKNOWN = 0,    // no uplink yet / not checked
    UPLINK_ONLINE,         // the connectivity check passed
    UPLINK_LOGIN_REQUIRED, // the network intercepted it: someone must sign in
    UPLINK_NO_INTERNET,    // connected to Wi-Fi, but nothing gets out
} uplink_state_t;

esp_err_t uplink_probe_start(void);

uplink_state_t uplink_probe_state(void);

// Where the network's login page is (from its redirect), or "" if unknown.
// Opening any plain http:// site from a connected device also shows it.
void uplink_probe_portal_url(char *out, size_t out_sz);

// Re-check now (e.g. after a sign-in, from the dashboard).
void uplink_probe_recheck(void);

const char *uplink_state_name(uplink_state_t s);
