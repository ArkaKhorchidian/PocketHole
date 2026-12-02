// Upstream Wi-Fi credentials persisted in NVS.
#pragma once

#include <stdbool.h>
#include "esp_err.h"

#define CREDS_SSID_MAX 32  // bytes, excluding NUL
#define CREDS_PASS_MAX 64

// Returns true and fills ssid/pass if credentials are saved.
bool creds_load(char ssid[CREDS_SSID_MAX + 1], char pass[CREDS_PASS_MAX + 1]);

esp_err_t creds_save(const char *ssid, const char *pass);

esp_err_t creds_erase(void);
