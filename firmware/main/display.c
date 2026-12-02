#include "display.h"

#include <stdio.h>
#include <string.h>

#include "blocklist_store.h"
#include "classifier.h"
#include "auth.h"
#include "controls.h"
#include "uplink_probe.h"
#include "bsp/esp-bsp.h"
#include "dns_proxy.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "lvgl.h"
#include "sdkconfig.h"
#include "ui.h"
#include "wifi_bridge.h"

static const char *TAG = "display";

#define REFRESH_MS       1000
#define BRIGHT_PERCENT   CONFIG_POCKETHOLE_DISPLAY_BRIGHTNESS
#define DIM_PERCENT      8
#define DIM_AFTER_MS     (CONFIG_POCKETHOLE_DISPLAY_DIM_S * 1000)

static ui_model_t s_model;
static int s_brightness = -1;

static void set_brightness(int percent)
{
    if (percent != s_brightness) {
        bsp_display_brightness_set(percent);
        s_brightness = percent;
    }
}

static void reset_pin(void)
{
    auth_clear_pin();
}

static void fill_model(ui_model_t *m)
{
    wifi_bridge_status_t st;
    dns_proxy_stats_t ds;
    blocklist_info_t bl;
    wifi_bridge_get_status(&st);
    dns_proxy_get_stats(&ds);
    blocklist_get_info(&bl);

    if (st.attempt == ATTEMPT_PENDING) {
        m->uplink = UI_UPLINK_CONNECTING;
        strlcpy(m->ssid, st.attempt_ssid, sizeof(m->ssid));
    } else if (st.connected) {
        m->uplink = UI_UPLINK_ONLINE;
        strlcpy(m->ssid, st.ssid, sizeof(m->ssid));
    } else if (st.configured) {
        m->uplink = UI_UPLINK_OFFLINE;
        strlcpy(m->ssid, st.ssid, sizeof(m->ssid));
    } else {
        m->uplink = UI_UPLINK_SETUP;
        m->ssid[0] = '\0';
    }
    m->rssi = st.connected ? st.rssi : 0;
    m->queries = ds.queries;
    m->blocked = ds.blocked;
    m->clients = (uint32_t)st.clients;
    m->list_count = bl.count;

    strlcpy(m->ap_ssid, CONFIG_POCKETHOLE_AP_SSID, sizeof(m->ap_ssid));
    strlcpy(m->ap_pass, CONFIG_POCKETHOLE_AP_PASS, sizeof(m->ap_pass));
    uint32_t ip = wifi_bridge_ap_ip();
    const uint8_t *b = (const uint8_t *)&ip;
    snprintf(m->portal_url, sizeof(m->portal_url), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);

    static char recent[DNS_RECENT_MAX][DNS_RECENT_NAME_LEN];
    uint8_t kinds[DNS_RECENT_MAX];
    int n = dns_proxy_recent_blocked(recent, kinds, UI_RECENT_MAX);
    for (int i = 0; i < n; i++) {
        strlcpy(m->recent[i], recent[i], sizeof(m->recent[i]));
        // dns_recent_kind_t and ui_recent_kind_t share values.
        m->recent_kind[i] = kinds[i];
    }
    m->recent_count = n;
    m->ai_ready = classifier_ready();
    m->ai_blocked = ds.ai_blocked;
    m->ai_flagged = ds.ai_flagged;
    m->paused_s = controls_pause_remaining_s();
    m->signin_needed = st.connected && uplink_probe_state() == UPLINK_LOGIN_REQUIRED;
    m->pin_set = auth_pin_set();
}

// Runs in the LVGL task with the display lock held.
static void on_refresh(lv_timer_t *t)
{
    fill_model(&s_model);
    ui_update(&s_model);

    // AMOLED pixels age with on-time: dim when nobody is touching the screen,
    // but stay bright while the portal needs attention.
    uint32_t idle = lv_display_get_inactive_time(NULL);
    bool needs_attention = s_model.uplink == UI_UPLINK_SETUP;
    set_brightness(idle > DIM_AFTER_MS && !needs_attention ? DIM_PERCENT : BRIGHT_PERCENT);
}

esp_err_t display_start(void)
{
    lv_display_t *disp = bsp_display_start();
    if (!disp) {
        ESP_LOGE(TAG, "display start failed; continuing headless");
        return ESP_FAIL;
    }
    if (!bsp_display_lock(1000)) {
        return ESP_ERR_TIMEOUT;
    }
    ui_create(disp);
    // The BSP's LVGL draw buffer ends up in PSRAM, which the SPI DMA can't
    // read: every flush then needs an equally big bounce buffer from internal
    // RAM, and once Wi-Fi, TLS and friends have taken theirs, that fails
    // ("Failed to allocate priv TX buffer"). Use one small buffer in internal
    // DMA memory instead, allocated once.
    const size_t lines = 10;
    const size_t bytes = BSP_LCD_H_RES * lines * sizeof(uint16_t);
    void *dma_buf = heap_caps_aligned_alloc(4, bytes, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    if (dma_buf) {
        lv_display_set_buffers(disp, dma_buf, NULL, bytes, LV_DISPLAY_RENDER_MODE_PARTIAL);
        ESP_LOGI(TAG, "draw buffer: %u lines (%u B) in internal DMA RAM", (unsigned)lines, (unsigned)bytes);
    } else {
        ESP_LOGW(TAG, "no internal DMA RAM for the draw buffer; the screen may not update");
    }
    static const ui_actions_t actions = {.pause = controls_pause, .reset_pin = reset_pin};
    ui_set_actions(&actions);
    fill_model(&s_model);
    ui_update(&s_model);
    lv_timer_create(on_refresh, REFRESH_MS, NULL);
    bsp_display_unlock();

    set_brightness(BRIGHT_PERCENT);
    ESP_LOGI(TAG, "status screen up");
    return ESP_OK;
}
