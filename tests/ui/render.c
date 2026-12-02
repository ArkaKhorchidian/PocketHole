// Renders the PocketHole UI on the host into PNGs (via PPM + sips), so layout
// changes can be reviewed without flashing the board.
// Run: make -C tests/ui   (needs `idf.py build` once to fetch LVGL)

#include <stdio.h>
#include <string.h>

#include "lvgl.h"
#include "ui.h"

#define W 368
#define H 448

static uint16_t s_fb[W * H];
static uint16_t s_draw[W * H];

static void flush_cb(lv_display_t *d, const lv_area_t *a, uint8_t *px)
{
    const uint16_t *src = (const uint16_t *)px;
    int w = lv_area_get_width(a);
    for (int y = a->y1; y <= a->y2; y++) {
        memcpy(&s_fb[y * W + a->x1], src, (size_t)w * 2);
        src += w;
    }
    lv_display_flush_ready(d);
}

static void write_ppm(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        return;
    }
    fprintf(f, "P6\n%d %d\n255\n", W, H);
    for (int i = 0; i < W * H; i++) {
        uint16_t c = s_fb[i];
        uint8_t rgb[3] = {(uint8_t)((c >> 11) << 3), (uint8_t)(((c >> 5) & 0x3F) << 2),
                          (uint8_t)((c & 0x1F) << 3)};
        fwrite(rgb, 1, 3, f);
    }
    fclose(f);
}

static void shot(lv_display_t *disp, const ui_model_t *m, int page, const char *name)
{
    ui_update(m);
    ui_show_page(page, false);
    lv_obj_invalidate(lv_display_get_screen_active(disp));
    lv_refr_now(disp);
    char path[128];
    snprintf(path, sizeof(path), "out/%s.ppm", name);
    write_ppm(path);
    printf("rendered %s\n", name);
}

int main(void)
{
    lv_init();
    lv_display_t *disp = lv_display_create(W, H);
    lv_display_set_color_format(disp, LV_COLOR_FORMAT_RGB565);
    lv_display_set_buffers(disp, s_draw, NULL, sizeof(s_draw), LV_DISPLAY_RENDER_MODE_FULL);
    lv_display_set_flush_cb(disp, flush_cb);
    ui_create(disp);

    ui_model_t m = {0};
    strcpy(m.ap_ssid, "PocketHole");
    strcpy(m.ap_pass, "pockethole");
    strcpy(m.portal_url, "192.168.44.1");
    m.list_count = 277935;

    // First boot: nothing configured -> UI jumps to the Join page.
    m.uplink = UI_UPLINK_SETUP;
    shot(disp, &m, UI_PAGE_JOIN, "1_setup_join");
    shot(disp, &m, UI_PAGE_HOME, "2_setup_home");

    m.uplink = UI_UPLINK_CONNECTING;
    strcpy(m.ssid, "Columbia University");
    shot(disp, &m, UI_PAGE_HOME, "3_connecting_home");

    m.uplink = UI_UPLINK_ONLINE;
    m.rssi = -52;
    m.queries = 96120;
    m.blocked = 18432;
    m.clients = 3;
    const char *recent[] = {
        "securepubads.g.doubleclick.net", "app-measurement.com", "graph.instagram.com",
        // As the DNS proxy shortens names over 63 chars: "..." + 60-char tail.
        "...y-long-tracking-subdomain.metrics.example-adtech-network.com",
        "ads.yahoo.com", "pixel.wp.com", "googleads.g.doubleclick.net", "bat.bing.com"};
    for (int i = 0; i < UI_RECENT_MAX; i++) {
        snprintf(m.recent[i], sizeof(m.recent[i]), "%s", recent[i]);
    }
    m.recent_count = UI_RECENT_MAX;
    m.ai_ready = true;
    m.recent_kind[1] = UI_RECENT_AI_BLOCK;
    m.recent_kind[5] = UI_RECENT_AI_FLAG;
    m.ai_blocked = 37;
    m.ai_flagged = 112;
    shot(disp, &m, UI_PAGE_HOME, "4_online_home");
    shot(disp, &m, UI_PAGE_RECENT, "5_online_recent");
    shot(disp, &m, UI_PAGE_JOIN, "6_online_join");

    m.uplink = UI_UPLINK_OFFLINE;
    m.recent_count = 0;
    m.queries = 1234567;
    m.blocked = 234567;
    m.clients = 1;
    shot(disp, &m, UI_PAGE_HOME, "7_offline_home");
    shot(disp, &m, UI_PAGE_RECENT, "8_empty_recent");
    return 0;
}
