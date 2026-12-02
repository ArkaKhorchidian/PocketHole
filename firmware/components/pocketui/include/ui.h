// PocketHole on-device UI (LVGL 9). Pure LVGL: no ESP-IDF calls, so it also
// builds on a laptop (tests/ui renders it to PNGs).
//
// Four swipeable pages:
//   0 Home      blocked counter + ring, uplink, devices
//   1 Recent    most recently blocked domains, live
//   2 Controls  pause / resume blocking
//   3 Join      QR code for the PocketHole Wi-Fi + portal address
//
// With a keyboard plugged in (M5Stack CardKB), a full-screen Wi-Fi picker
// opens on top: choose a network, type its password, watch it connect.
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
#define UI_NETS_MAX   12

typedef struct {
    char ssid[33];
    int8_t rssi;
    bool secure;            // needs a password
    bool enterprise;        // work / school (802.1X): username + password
} ui_net_t;

typedef enum {
    UI_SCAN_IDLE = 0,
    UI_SCAN_RUNNING,
    UI_SCAN_DONE,
    UI_SCAN_FAILED,
} ui_scan_state_t;

typedef enum {
    UI_ATTEMPT_NONE = 0,
    UI_ATTEMPT_PENDING,     // trying the new network
    UI_ATTEMPT_OK,          // it worked and was saved
    UI_ATTEMPT_FAILED,      // it didn't; attempt_error says why
} ui_attempt_t;

// A network chosen on the keyboard picker.
typedef struct {
    char ssid[33];
    char pass[65];
    bool enterprise;
    char user[65];
} ui_wifi_creds_t;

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

    // Keyboard Wi-Fi picker
    bool keyboard;              // a keyboard is plugged in
    ui_scan_state_t scan_state;
    uint32_t scan_gen;          // goes up each time a scan finishes
    int net_count;
    ui_net_t nets[UI_NETS_MAX]; // strongest first
    uint32_t connect_seq;       // connect requests the firmware has handled
    ui_attempt_t attempt;       // state of the latest network change
    char attempt_error[64];
} ui_model_t;

// What the screen's buttons do; set by the firmware (NULL members are ignored).
typedef struct {
    void (*pause)(uint32_t minutes);  // 0 = resume
    void (*reset_pin)(void);          // forgot the dashboard PIN: holding the device is enough
    void (*scan)(void);               // start a Wi-Fi scan (results arrive in the model)
    void (*connect)(const ui_wifi_creds_t *c);  // try a network (never blocks)
} ui_actions_t;

void ui_set_actions(const ui_actions_t *actions);

// Build all pages on the display's active screen. Call with the LVGL lock held.
void ui_create(lv_display_t *disp);

// Refresh from a model snapshot. Cheap to call every second; the QR code is
// only regenerated when the AP credentials change. Call with the LVGL lock held.
void ui_update(const ui_model_t *m);

void ui_show_page(int page, bool animate);

// A key from the keyboard: printable ASCII, or LV_KEY_UP / DOWN / LEFT /
// RIGHT / ENTER / ESC / BACKSPACE / NEXT (Tab). Call with the LVGL lock held.
void ui_key(uint32_t key);

// True while the keyboard Wi-Fi picker is on screen.
bool ui_wifi_open(void);

// Format n with thousands separators ("12,345"), or "1.2M" past a million.
void ui_format_count(uint32_t n, char *out, size_t out_sz);

#ifdef __cplusplus
}
#endif
