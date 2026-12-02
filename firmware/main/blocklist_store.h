// The active blocklist. Two flash slots ("blocklist", "blocklist_b") hold
// images; the newest valid one is used, the other receives cloud updates.
// The small built-in seed list is the fallback when neither is valid.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_partition.h"
#include "hashset.h"

typedef struct {
    bool from_flash;
    const char *slot;          // partition label, or "built-in"
    uint32_t count;
    uint32_t built_at;         // unix seconds, 0 for the built-in list
    uint32_t serial;
    uint32_t bloom_bytes;      // 0 = no Bloom filter
    uint8_t bloom_k;
    const char *flash_status;  // why flash wasn't used, or "ok"
} blocklist_info_t;

// Pick the newest valid flash slot (or the seed list).
esp_err_t blocklist_load(void);

// The active set, for the DNS proxy's initial configuration.
const hashset_t *blocklist_set(void);

// Build the RAM Bloom filter for the active list, sized to
// CONFIG_POCKETHOLE_BLOOM_KB (shrunk or skipped if memory is short). Call
// after Wi-Fi is up so the driver has taken its memory.
void blocklist_attach_bloom(void);

// The flash slot an update should be written to (the one not in use).
const esp_partition_t *blocklist_update_target(void);

// Validate the image in `part`, build its Bloom filter and swap it into the
// DNS proxy without a reboot. The previous list stays active on failure.
esp_err_t blocklist_activate(const esp_partition_t *part);

void blocklist_get_info(blocklist_info_t *out);
