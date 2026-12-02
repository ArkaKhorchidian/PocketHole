#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "devstats.h"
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
    uint32_t paused;       // would have been blocked, let through while paused
    uint32_t tcp_queries;  // queries that came in over TCP (also in `queries`)
} dns_proxy_stats_t;

typedef struct {
    const hashset_t *blocklist;  // initial blocklist; see dns_proxy_set_blocklist()
    const hashset_t *allowlist;  // initial allow-list; see dns_proxy_set_allowlist()
    const hashset_t *canary;     // NXDOMAIN answers; may be NULL
    const hashset_t *doh_names;  // DoH hostnames to sinkhole; may be NULL
    // While this returns true every A query is answered with portal_ip.
    bool (*captive_active)(void);
    // While this returns true nothing is blocked (opt-out canaries still apply).
    bool (*paused)(void);
    // While this returns true (upstream sign-in page pending), nothing is
    // blocked and queries go to the network's own DNS.
    bool (*passthrough)(void);
    // The upstream network's DNS server from DHCP (network byte order), 0 if none.
    uint32_t (*network_dns)(void);
    uint32_t portal_ip;          // network byte order
} dns_proxy_config_t;

esp_err_t dns_proxy_start(const dns_proxy_config_t *cfg);

void dns_proxy_get_stats(dns_proxy_stats_t *out);

// Swap in a new allow-list (takes effect on the next query). Returns the
// previous one, which the caller may free once this returns.
const hashset_t *dns_proxy_set_allowlist(const hashset_t *allow);

// Swap in a new blocklist (cloud update); returns the previous one, which
// is no longer in use once this returns.
const hashset_t *dns_proxy_set_blocklist(const hashset_t *block);

typedef enum {
    DNS_UPSTREAM_PRIMARY = 0,  // CONFIG_POCKETHOLE_UPSTREAM_DNS
    DNS_UPSTREAM_SIGNIN,       // network's DNS while its sign-in page is pending
    DNS_UPSTREAM_FALLBACK,     // network's DNS because the primary wasn't answering
    DNS_UPSTREAM_ENCRYPTED,    // the primary over DNS-over-TLS (see dot_client.h)
} dns_upstream_reason_t;

// Resolver currently in use, and why.
void dns_proxy_upstream(uint32_t *addr, dns_upstream_reason_t *reason);

// Copy of the per-device statistics.
void dns_proxy_devstats_snapshot(devstats_t *out);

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
