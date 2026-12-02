// Shared between the pocketui source files; not part of the public API.
#pragma once

#include "ui.h"

const ui_actions_t *ui_actions_get(void);

// Keyboard Wi-Fi picker (ui_wifi.c)
void ui_wifi_build(lv_obj_t *screen);
void ui_wifi_update(const ui_model_t *m);
