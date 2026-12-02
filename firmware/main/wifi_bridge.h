#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "creds_store.h"
#include "esp_err.h"
#include "esp_netif.h"
#include "esp_wifi_types.h"

typedef enum {
    ATTEMPT_NONE = 0,  // no network change requested since boot
    ATTEMPT_PENDING,   // trying credentials submitted from the portal
    ATTEMPT_OK,        // they worked and were saved
    ATTEMPT_FAILED,    // they did not; `error` says why
} wifi_attempt_t;

typedef struct {
    bool configured;            // we have upstream credentials to use
    bool connected;             // station has an IP
    char ssid[CREDS_SSID_MAX + 1];
    bool enterprise;            // 802.1X network
    esp_ip4_addr_t ip;
    int8_t rssi;
    bool captive;               // DNS is answering with the portal address
    int clients;                // devices associated with the PocketHole AP
    wifi_attempt_t attempt;
    char attempt_ssid[CREDS_SSID_MAX + 1];
    char error[64];
} wifi_bridge_status_t;

// Start SoftAP + station, enable NAPT on the AP, and make DHCP hand out the
// ESP32 itself as the clients' DNS server. Pass ssid = NULL (or "") to start
// unconfigured (NULL or empty SSID), in which case the setup portal takes over.
esp_err_t wifi_bridge_start(const wifi_creds_t *creds);

// Try new upstream credentials. They are saved to NVS only once the station
// gets an IP; on failure the previous network (if any) is restored.
esp_err_t wifi_bridge_try_connect(const wifi_creds_t *creds);

// Blocking scan. Returns the number of unique SSIDs written to `out`,
// strongest first, or -1 on error.
int wifi_bridge_scan(wifi_ap_record_t *out, int max);

void wifi_bridge_get_status(wifi_bridge_status_t *st);

// True while clients should be sent to the setup portal: no network is
// configured, or the uplink has been down longer than a short grace period.
bool wifi_bridge_captive_active(void);

bool wifi_bridge_uplink_ready(void);

// AP address in network byte order.
uint32_t wifi_bridge_ap_ip(void);

esp_netif_t *wifi_bridge_ap_netif(void);

// DNS server the upstream network handed out by DHCP (network byte order), or 0.
uint32_t wifi_bridge_network_dns(void);
