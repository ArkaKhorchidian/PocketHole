// PocketHole on-device UI (LVGL 9). Pure LVGL: no ESP-IDF calls, so it also
// builds on a laptop (tests/ui renders it to PNGs).
//
// Four swipeable pages:
//   0 Home      blocked counter + ring, uplink, devices
//   1 Recent    most recently blocked domains, live
//   2 Controls  pause / resume blocking
//   3 Join      QR code for the PocketHole Wi-Fi + portal address
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "lvgl.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UI_RECENT_MAX 8

typedef enum {
    UI_RECENT_LIST = 0,  // on a blocklist
    UI_RECENT_AI_BLOCK,  // blocked by the on-device classifier
    UI_RECENT_AI_FLAG,   // classifier suspicious, still allowed
} ui_recent_kind_t;
#define UI_NAME_LEN   64

enum { UI_PAGE_HOME = 0, UI_PAGE_RECENT, UI_PAGE_CONTROLS, UI_PAGE_JOIN, UI_PAGE_COUNT };

typedef enum {
    UI_UPLINK_SETUP = 0,  // no upstream network saved yet
    UI_UPLINK_CONNECTING, // trying credentials from the portal
    UI_UPLINK_ONLINE,
    UI_UPLINK_OFFLINE,    // saved network unreachable
} ui_uplink_t;

typedef struct {
    ui_uplink_t uplink;
    char ssid[33];          // upstream (or the one being tried)
    int rssi;               // dBm, 0 if unknown
    uint32_t queries;
    uint32_t blocked;
    uint32_t clients;       // devices on the PocketHole AP
    uint32_t list_count;    // domains on the blocklist
    char ap_ssid[33];       // for the join QR code
    char ap_pass[65];
    char portal_url[40];
    int recent_count;
    char recent[UI_RECENT_MAX][UI_NAME_LEN];  // newest first
    uint8_t recent_kind[UI_RECENT_MAX];       // ui_recent_kind_t
    bool ai_ready;                            // classifier loaded
    uint32_t ai_blocked;
    uint32_t ai_flagged;
    uint32_t paused_s;      // seconds of pause left, 0 = blocking
    bool signin_needed;     // upstream Wi-Fi shows a login page (blocking paused)
    bool pin_set;           // dashboard PIN set (Controls offers a reset)
} ui_model_t;

// What the screen's buttons do; set by the firmware (NULL members are ignored).
typedef struct {
    void (*pause)(uint32_t minutes);  // 0 = resume
    void (*reset_pin)(void);          // forgot the dashboard PIN: holding the device is enough
} ui_actions_t;

void ui_set_actions(const ui_actions_t *actions);

// Build all pages on the display's active screen. Call with the LVGL lock held.
void ui_create(lv_display_t *disp);

// Refresh from a model snapshot. Cheap to call every second; the QR code is
// only regenerated when the AP credentials change. Call with the LVGL lock held.
void ui_update(const ui_model_t *m);

void ui_show_page(int page, bool animate);

// Format n with thousands separators ("12,345"), or "1.2M" past a million.
void ui_format_count(uint32_t n, char *out, size_t out_sz);

#ifdef __cplusplus
}
#endif
