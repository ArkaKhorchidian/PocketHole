// Upstream Wi-Fi credentials persisted in NVS: a password network, or a
// WPA2/WPA3-Enterprise (802.1X) one with a username and password.
#pragma once

#include <stdbool.h>
#include "esp_err.h"

#define CREDS_SSID_MAX 32  // bytes, excluding NUL
#define CREDS_PASS_MAX 64
#define CREDS_EAP_MAX  64  // username / anonymous identity / server domain

typedef struct {
    char ssid[CREDS_SSID_MAX + 1];
    char pass[CREDS_PASS_MAX + 1];       // Wi-Fi password, or the 802.1X password
    bool enterprise;
    char eap_user[CREDS_EAP_MAX + 1];
    char eap_identity[CREDS_EAP_MAX + 1];  // outer/anonymous identity; "" = username
    char eap_domain[CREDS_EAP_MAX + 1];    // expected RADIUS server name; "" = any
    bool eap_no_verify;                    // skip the server certificate check (insecure)
} wifi_creds_t;

// Returns true and fills `c` if credentials are saved.
bool creds_load(wifi_creds_t *c);

esp_err_t creds_save(const wifi_creds_t *c);

esp_err_t creds_erase(void);
