#pragma once

#include <stdint.h>
#include "esp_err.h"
#include "hashset.h"

typedef struct {
    uint32_t queries;
    uint32_t blocked;
    uint32_t forwarded;
    uint32_t upstream_timeouts;
    uint32_t dropped;      // malformed or table full
} dns_proxy_stats_t;

// Start the UDP/53 proxy task. `blocklist` and `allowlist` must stay valid.
esp_err_t dns_proxy_start(const hashset_t *blocklist, const hashset_t *allowlist);

void dns_proxy_get_stats(dns_proxy_stats_t *out);
