// Cloud updates: fetches the signed manifest (manifest.txt) published by the GitHub Actions
// workflow and installs newer firmware, blocklist and model images. Nothing
// is ever uploaded. See README "Cloud updates".
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct {
    bool enabled;
    bool checking;
    uint32_t last_check_s;     // uptime seconds; 0 = never
    char result[96];           // human-readable outcome of the last check
    uint32_t seq;              // last accepted manifest sequence number
    char fw_running[24];
    char fw_available[24];     // "" if unknown
    uint32_t list_available;   // serials offered by the manifest (0 = unknown)
    uint32_t model_available;
} updater_status_t;

// Start the update task; also confirms a freshly OTA-updated firmware as good
// after it has run for a minute (otherwise the bootloader rolls back).
esp_err_t updater_start(void);

// Ask for a check now (from the dashboard).
void updater_check_now(void);

void updater_get_status(updater_status_t *out);
