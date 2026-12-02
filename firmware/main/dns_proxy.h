#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "hashset.h"

typedef struct {
    uint32_t queries;
    uint32_t blocked;
    uint32_t forwarded;
    uint32_t captive;      // answered with the portal address
    uint32_t upstream_timeouts;
    uint32_t dropped;      // malformed or table full
    uint32_t canary;       // opt-out signals answered NXDOMAIN
    uint32_t doh_names;    // DoH resolver hostnames sinkholed (also in `blocked`)
    uint32_t ai_blocked;   // blocked by the classifier (also in `blocked`)
    uint32_t ai_flagged;   // classifier suspicious but still resolved
} dns_proxy_stats_t;

typedef struct {
    const hashset_t *blocklist;  // must stay valid
    const hashset_t *allowlist;  // must stay valid
    const hashset_t *canary;     // NXDOMAIN answers; may be NULL
    const hashset_t *doh_names;  // DoH hostnames to sinkhole; may be NULL
    // While this returns true every A query is answered with portal_ip.
    bool (*captive_active)(void);
    uint32_t portal_ip;          // network byte order
} dns_proxy_config_t;

esp_err_t dns_proxy_start(const dns_proxy_config_t *cfg);

void dns_proxy_get_stats(dns_proxy_stats_t *out);

#define DNS_RECENT_MAX      8
#define DNS_RECENT_NAME_LEN 64  // longer names are truncated with "..."

typedef enum {
    DNS_RECENT_LIST = 0,   // on a blocklist (or a DoH resolver)
    DNS_RECENT_AI_BLOCK,   // blocked by the classifier
    DNS_RECENT_AI_FLAG,    // classifier suspicious, still resolved
} dns_recent_kind_t;

// Most recently blocked or flagged distinct names, newest first, with why.
// Returns how many were written (at most `max`, at most DNS_RECENT_MAX).
int dns_proxy_recent_blocked(char out[][DNS_RECENT_NAME_LEN], uint8_t *kinds, int max);
