#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "esp_netif.h"

// Start SoftAP + station, enable NAPT on the AP, and make DHCP hand out the
// ESP32 itself as the clients' DNS server.
esp_err_t wifi_bridge_start(void);

bool wifi_bridge_uplink_ready(void);

esp_netif_t *wifi_bridge_ap_netif(void);
