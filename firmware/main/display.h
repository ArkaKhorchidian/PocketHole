// AMOLED status screen: brings up the panel and touch through the Waveshare
// BSP, builds the UI, and refreshes it from live stats once a second.
#pragma once

#include "esp_err.h"

// Returns an error (and the rest of PocketHole keeps running) if the panel
// can't be started.
esp_err_t display_start(void);
