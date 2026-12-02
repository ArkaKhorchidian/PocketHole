// Bypass protection for PocketHole's Wi-Fi clients: hard-coded DNS is
// redirected to the local filter; DNS-over-TLS and DNS-over-HTTPS to known
// resolvers are refused. Rules live in pocketcore/bypass.c; this is the lwIP
// glue (IPv4 input hook + AP interface output wrapper).
#pragma once

#include <stdint.h>
#include "esp_err.h"
#include "esp_netif.h"

typedef struct {
    uint32_t dns_redirected;   // UDP/53 queries to other resolvers answered locally
    uint32_t dns_tcp_rejected;
    uint32_t dot_rejected;     // TCP/UDP 853
    uint32_t doh_rejected;     // HTTPS to known DoH resolver addresses
} bypass_stats_t;

// Install the hooks for traffic arriving on `ap` (whose address is `ap_ip`,
// network byte order). Rules come from Kconfig (PocketHole -> Bypass protection).
esp_err_t bypass_guard_start(esp_netif_t *ap, uint32_t ap_ip);

void bypass_guard_get_stats(bypass_stats_t *out);
