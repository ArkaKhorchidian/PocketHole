// Loads the blocklist: the image in the "blocklist" flash partition when it
// is valid, otherwise the small built-in seed list.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "hashset.h"

typedef struct {
    bool from_flash;
    uint32_t count;
    uint32_t built_at;     // unix seconds, 0 for the built-in list
    uint32_t serial;
    uint32_t bloom_bytes;  // 0 = no Bloom filter
    uint8_t bloom_k;
    const char *flash_status;  // why flash wasn't used, or "ok"
} blocklist_info_t;

// Map and validate the partition (or build the seed list) into `set`.
esp_err_t blocklist_load(hashset_t *set);

// Build a RAM Bloom filter in front of `set`, sized to CONFIG_POCKETHOLE_BLOOM_KB
// but shrunk (or skipped) if the heap can't spare it. Call after Wi-Fi is up so
// the driver has already taken its memory.
void blocklist_attach_bloom(hashset_t *set);

void blocklist_get_info(blocklist_info_t *out);
