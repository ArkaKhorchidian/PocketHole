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
#include "esp_timer.h"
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

#if CONFIG_POCKETHOLE_DISPLAY_BENCH
// Swipe animations on a timer; log how many frames LVGL managed and how long
// each took (render + send to the panel).
static int64_t s_render_t0, s_busy_us, s_max_us, s_bench_t0;
static uint32_t s_frames;

static int64_t s_wait_t0, s_wait_us, s_flush_t0, s_flush_us;
static uint32_t s_flushes;

static void on_flush(lv_event_t *e)
{
    int64_t now = esp_timer_get_time();
    if (lv_event_get_code(e) == LV_EVENT_FLUSH_START) {
        s_flush_t0 = now;
    } else {
        s_flush_us += now - s_flush_t0;
        s_flushes++;
    }
}

static void on_flush_wait(lv_event_t *e)
{
    int64_t now = esp_timer_get_time();
    if (lv_event_get_code(e) == LV_EVENT_FLUSH_WAIT_START) {
        s_wait_t0 = now;
    } else {
        s_wait_us += now - s_wait_t0;
    }
}

// Full-screen redraw of each page, no animation: where does a frame go?
static void bench_pages(lv_timer_t *t)
{
    lv_display_t *disp = lv_timer_get_user_data(t);
    for (int p = 0; p < UI_PAGE_COUNT; p++) {
        ui_show_page(p, false);
        lv_refr_now(disp);
        s_wait_us = s_flush_us = 0;
        s_flushes = 0;
        int64_t t0 = esp_timer_get_time();
        for (int i = 0; i < 5; i++) {
            lv_obj_invalidate(lv_screen_active());
            lv_refr_now(disp);
        }
        int64_t el = esp_timer_get_time() - t0;
        ESP_LOGI(TAG, "bench: page %d full redraw %.1f ms (in flush_cb %.1f ms over %lu calls, waiting %.1f ms)", p,
                 el / 5000.0, s_flush_us / 5000.0, (unsigned long)s_flushes / 5, s_wait_us / 5000.0);
    }
    ui_show_page(0, false);
}

static void on_render(lv_event_t *e)
{
    int64_t now = esp_timer_get_time();
    if (lv_event_get_code(e) == LV_EVENT_RENDER_START) {
        s_render_t0 = now;
        return;
    }
    int64_t d = now - s_render_t0;
    s_frames++;
    s_busy_us += d;
    s_max_us = d > s_max_us ? d : s_max_us;
}

static void bench_step(lv_timer_t *t)
{
    static uint32_t step;
    if (lv_tick_get() < 8000) {
        return;  // let bench_pages run first
    }
    if (step % 8 == 0) {
        if (step) {
            int64_t el = esp_timer_get_time() - s_bench_t0;
            ESP_LOGI(TAG, "bench: %.1f fps, render avg %.1f ms (panel wait %.1f), max %.1f ms, busy %d%%, internal free %u",
                     s_frames * 1e6 / el, s_frames ? s_busy_us / 1000.0 / s_frames : 0.0,
                     s_frames ? s_wait_us / 1000.0 / s_frames : 0.0,
                     s_max_us / 1000.0, (int)(100 * s_busy_us / el),
                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
        }
        s_frames = 0;
        s_busy_us = s_max_us = s_wait_us = 0;
        s_bench_t0 = esp_timer_get_time();
    }
    static const int order[] = {0, 1, 2, 3, 2, 1};
    ui_show_page(order[step % 6], true);
    step++;
}
#endif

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
    // ("Failed to allocate priv TX buffer"). Use our own buffers in internal
    // DMA memory, allocated once: two of them, so LVGL draws the next strip
    // while DMA sends the last, and tall ones, because each strip re-walks
    // every widget (with 10-line strips that overhead was most of a frame).
    // LVGL's heap lives in PSRAM (lv_mem_psram.c) to leave room for these.
    static const struct { uint8_t lines, count; } tries[] = {{32, 2}, {20, 2}, {10, 2}, {10, 1}};
    bool have_buf = false;
    for (size_t i = 0; i < sizeof(tries) / sizeof(tries[0]) && !have_buf; i++) {
        const size_t bytes = BSP_LCD_H_RES * tries[i].lines * sizeof(uint16_t);
        void *a = heap_caps_aligned_alloc(4, bytes, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        void *b = tries[i].count == 2 ? heap_caps_aligned_alloc(4, bytes, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL) : NULL;
        if (a && (b || tries[i].count == 1)) {
            lv_display_set_buffers(disp, a, b, bytes, LV_DISPLAY_RENDER_MODE_PARTIAL);
            ESP_LOGI(TAG, "draw buffers: %u x %u lines (%u B each) in internal DMA RAM",
                     (unsigned)tries[i].count, (unsigned)tries[i].lines, (unsigned)bytes);
            have_buf = true;
        } else {
            heap_caps_free(a);
            heap_caps_free(b);
        }
    }
    if (!have_buf) {
        ESP_LOGW(TAG, "no internal DMA RAM for the draw buffer; the screen may not update");
    }
    static const ui_actions_t actions = {.pause = controls_pause, .reset_pin = reset_pin};
    ui_set_actions(&actions);
    fill_model(&s_model);
    ui_update(&s_model);
    lv_timer_create(on_refresh, REFRESH_MS, NULL);
#if CONFIG_POCKETHOLE_DISPLAY_BENCH
    lv_display_add_event_cb(disp, on_render, LV_EVENT_RENDER_START, NULL);
    lv_display_add_event_cb(disp, on_render, LV_EVENT_RENDER_READY, NULL);
    lv_display_add_event_cb(disp, on_flush_wait, LV_EVENT_FLUSH_WAIT_START, NULL);
    lv_display_add_event_cb(disp, on_flush, LV_EVENT_FLUSH_START, NULL);
    lv_display_add_event_cb(disp, on_flush, LV_EVENT_FLUSH_FINISH, NULL);
    lv_display_add_event_cb(disp, on_flush_wait, LV_EVENT_FLUSH_WAIT_FINISH, NULL);
    lv_timer_set_repeat_count(lv_timer_create(bench_pages, 1500, disp), 1);
    lv_timer_create(bench_step, 700, NULL);
    ESP_LOGW(TAG, "screen benchmark on: pages flip by themselves");
#endif
    // Brightness is a panel command on the same SPI link LVGL streams pixels
    // over, and esp_lcd's SPI IO isn't thread-safe: send it under the lock
    // (on_refresh runs in the LVGL task, so it's covered too).
    set_brightness(BRIGHT_PERCENT);
    bsp_display_unlock();
    ESP_LOGI(TAG, "status screen up");
    return ESP_OK;
}
