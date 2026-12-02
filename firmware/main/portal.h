#pragma once

#include "esp_err.h"

// Start the HTTP setup portal on port 80:
//   GET  /             setup / status page
//   GET  /api/status   uplink + DNS stats (JSON)
//   GET  /api/scan     nearby networks (JSON)
//   POST /api/connect  ssid=..&password=..  (form-encoded)
//   POST /api/forget   erase saved network and reboot
// Any other path redirects to the page, which is what triggers the phone's
// "sign in to network" sheet while DNS is in captive mode.
esp_err_t portal_start(void);
