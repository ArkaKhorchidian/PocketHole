// User controls shared by the web dashboard and the screen: the editable
// allow-list (saved in NVS), pausing blocking, and device nicknames.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define CONTROLS_ALLOW_MAX      200
#define CONTROLS_DOMAIN_LEN     64
#define CONTROLS_DEVICE_NAME_LEN 32

// Load the saved allow-list and hand it to the DNS proxy. Call after
// dns_proxy_start().
esp_err_t controls_init(void);

// Allow-list. `normalized` (optional, CONTROLS_DOMAIN_LEN bytes) receives the
// cleaned-up domain. Errors: ESP_ERR_INVALID_ARG (not a domain),
// ESP_ERR_NO_MEM (list full), ESP_ERR_NOT_FOUND (remove of unknown).
esp_err_t controls_allow_add(const char *domain, char *normalized);
esp_err_t controls_allow_remove(const char *domain);
// Copy up to `max` entries, sorted. Returns the number copied.
int controls_allow_list(char (*out)[CONTROLS_DOMAIN_LEN], int max);

// Pause blocking for `minutes` (0 resumes).
void controls_pause(uint32_t minutes);
bool controls_paused(void);
uint32_t controls_pause_remaining_s(void);

// Device nicknames, keyed by MAC, saved in NVS. An empty name clears it.
esp_err_t controls_set_device_name(const uint8_t mac[6], const char *name);
bool controls_get_device_name(const uint8_t mac[6], char *out, size_t out_sz);
