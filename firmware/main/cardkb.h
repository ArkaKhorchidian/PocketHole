// M5Stack Unit CardKB: a small I2C keyboard (address 0x5F). It shares the
// board's I2C bus (GPIO 15 SDA, GPIO 14 SCL) with the touch controller, power
// chip and IO expander, and can be plugged in or out at any time.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define CARDKB_ADDR 0x5F

// CardKB key codes besides printable ASCII
#define CARDKB_BACKSPACE 0x08
#define CARDKB_TAB       0x09
#define CARDKB_ENTER     0x0D
#define CARDKB_ESC       0x1B
#define CARDKB_DEL       0x7F
#define CARDKB_LEFT      0xB4
#define CARDKB_UP        0xB5
#define CARDKB_DOWN      0xB6
#define CARDKB_RIGHT     0xB7

// Start watching for the keyboard (needs the BSP's I2C bus, i.e. after the
// display has started).
esp_err_t cardkb_start(void);

bool cardkb_present(void);

// Next key pressed, if any. Never blocks.
bool cardkb_get_key(uint8_t *code);
