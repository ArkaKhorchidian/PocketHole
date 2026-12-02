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

// Simulated touch: a pointer device the test can press/release.
static lv_point_t s_touch_pt;
static bool s_touch_down;
static int s_pause_calls = -1;

static void touch_read(lv_indev_t *indev, lv_indev_data_t *data)
{
    data->point = s_touch_pt;
    data->state = s_touch_down ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
}

static void fake_pause(uint32_t minutes)
{
    s_pause_calls = (int)minutes;
}

static int s_reset_calls;
static void fake_reset_pin(void)
{
    s_reset_calls++;
}

static int s_scan_calls;
static ui_wifi_creds_t s_last_conn;
static int s_conn_calls;
static void fake_scan(void)
{
    s_scan_calls++;
}
static void fake_connect(const ui_wifi_creds_t *c)
{
    s_last_conn = *c;
    s_conn_calls++;
}

static void type(const char *t)
{
    for (; *t; t++) {
        ui_key((uint8_t)*t);
    }
}

static int s_fails;
static void expect(bool ok, const char *what)
{
    printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    s_fails += ok ? 0 : 1;
}

static void tap(int x, int y)
{
    s_touch_pt.x = x;
    s_touch_pt.y = y;
    for (int phase = 0; phase < 2; phase++) {
        s_touch_down = phase == 0;
        for (int i = 0; i < 5; i++) {
            lv_tick_inc(20);
            lv_timer_handler();
        }
    }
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
    lv_indev_t *touch = lv_indev_create();
    lv_indev_set_type(touch, LV_INDEV_TYPE_POINTER);
    lv_indev_set_read_cb(touch, touch_read);
    static const ui_actions_t actions = {.pause = fake_pause, .reset_pin = fake_reset_pin,
                                         .scan = fake_scan, .connect = fake_connect};
    ui_set_actions(&actions);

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
    shot(disp, &m, UI_PAGE_CONTROLS, "6b_controls");
    tap(184, 226);  // "Pause 15 min"
    printf("tap Pause 15 min -> pause(%d)\n", s_pause_calls);
    if (s_pause_calls != 15) {
        fprintf(stderr, "FAIL: button did not call pause(15)\n");
        return 1;
    }
    m.paused_s = 14 * 60 + 52;
    shot(disp, &m, UI_PAGE_CONTROLS, "6c_controls_paused");
    m.pin_set = true;
    m.paused_s = 0;
    shot(disp, &m, UI_PAGE_CONTROLS, "6f_controls_pin");
    tap(184, 374);  // "Reset dashboard PIN": first tap only arms it
    printf("one tap on Reset PIN -> reset_pin called %d time(s)\n", s_reset_calls);
    if (s_reset_calls != 0) {
        fprintf(stderr, "FAIL: a single tap reset the PIN\n");
        return 1;
    }
    ui_update(&m);  // keep the armed label; render it
    lv_refr_now(disp);
    write_ppm("out/6g_controls_pin_armed.ppm");
    tap(184, 374);  // second tap within 5 s resets
    printf("second tap -> reset_pin called %d time(s)\n", s_reset_calls);
    if (s_reset_calls != 1) {
        fprintf(stderr, "FAIL: two taps didn't reset the PIN\n");
        return 1;
    }
    m.pin_set = false;
    m.paused_s = 14 * 60 + 52;
    shot(disp, &m, UI_PAGE_HOME, "6d_home_paused");
    m.paused_s = 0;
    m.signin_needed = true;
    strcpy(m.ssid, "Hotel Guest WiFi");
    shot(disp, &m, UI_PAGE_HOME, "6e_home_signin");
    m.signin_needed = false;
    strcpy(m.ssid, "Columbia University");

    m.uplink = UI_UPLINK_OFFLINE;
    m.recent_count = 0;
    m.queries = 1234567;
    m.blocked = 234567;
    m.clients = 1;
    shot(disp, &m, UI_PAGE_HOME, "7_offline_home");
    shot(disp, &m, UI_PAGE_RECENT, "8_empty_recent");

    // ---- keyboard Wi-Fi picker (M5Stack CardKB) ----
    printf("keyboard picker:\n");
    m.uplink = UI_UPLINK_ONLINE;
    strcpy(m.ssid, "Columbia University");
    expect(!ui_wifi_open(), "closed while no keyboard");
    m.keyboard = true;
    m.scan_state = UI_SCAN_RUNNING;
    shot(disp, &m, UI_PAGE_HOME, "9a_kb_scanning");
    expect(ui_wifi_open() && s_scan_calls == 1, "plugging the keyboard in opens the picker and scans");

    static const ui_net_t nets[] = {
        {"Columbia University", -48, false, false}, {"eduroam", -55, true, true},
        {"Arka's iPhone", -61, true, false},        {"Hotel Guest WiFi", -70, false, false},
        {"NETGEAR-Lab-2.4", -82, true, false},
    };
    memcpy(m.nets, nets, sizeof(nets));
    m.net_count = 5;
    m.scan_state = UI_SCAN_DONE;
    m.scan_gen = 1;
    shot(disp, &m, UI_PAGE_HOME, "9b_kb_list");

    type("a");  // jump to the first network starting with "a"
    ui_key(LV_KEY_ENTER);
    type("short");
    ui_key(LV_KEY_ENTER);
    shot(disp, &m, UI_PAGE_HOME, "9c_kb_short_password");
    expect(s_conn_calls == 0, "a 5-character password isn't sent");
    for (int i = 0; i < 5; i++) {
        ui_key(LV_KEY_BACKSPACE);
    }
    type("hunter22pass");
    ui_key(LV_KEY_NEXT);  // Tab: show the password
    shot(disp, &m, UI_PAGE_HOME, "9d_kb_password_shown");
    ui_key(LV_KEY_ENTER);
    expect(s_conn_calls == 1 && !strcmp(s_last_conn.ssid, "Arka's iPhone") &&
               !strcmp(s_last_conn.pass, "hunter22pass") && !s_last_conn.enterprise,
           "Enter connects to Arka's iPhone with the typed password");
    m.uplink = UI_UPLINK_CONNECTING;
    strcpy(m.ssid, "Arka's iPhone");
    shot(disp, &m, UI_PAGE_HOME, "9e_kb_connecting");
    m.connect_seq = 1;
    m.attempt = UI_ATTEMPT_FAILED;
    strcpy(m.attempt_error, "Wrong password");
    m.uplink = UI_UPLINK_ONLINE;
    strcpy(m.ssid, "Columbia University");
    shot(disp, &m, UI_PAGE_HOME, "9f_kb_failed");
    expect(ui_wifi_open(), "a failed attempt returns to the password, with the error");
    ui_key(LV_KEY_ENTER);  // try again
    expect(s_conn_calls == 2, "Enter retries");
    m.connect_seq = 2;
    m.attempt = UI_ATTEMPT_OK;
    strcpy(m.ssid, "Arka's iPhone");
    shot(disp, &m, UI_PAGE_HOME, "9g_kb_connected");
    for (int i = 0; i < 30; i++) {
        lv_tick_inc(100);
    }
    ui_update(&m);
    expect(!ui_wifi_open(), "the picker closes itself after Connected");

    ui_key('x');  // any key reopens it
    expect(ui_wifi_open() && s_scan_calls == 2, "a key reopens the picker and rescans");
    m.scan_gen = 2;
    type("e");
    ui_key(LV_KEY_ENTER);
    type("ak1234");
    ui_key(LV_KEY_ENTER);  // to the password field
    type("s3cret!");
    shot(disp, &m, UI_PAGE_HOME, "9h_kb_enterprise");
    ui_key(LV_KEY_ENTER);
    expect(s_conn_calls == 3 && s_last_conn.enterprise && !strcmp(s_last_conn.user, "ak1234") &&
               !strcmp(s_last_conn.pass, "s3cret!") && !strcmp(s_last_conn.ssid, "eduroam"),
           "eduroam: username + password sent as enterprise");
    ui_key(LV_KEY_ESC);
    expect(!ui_wifi_open(), "Esc while connecting closes the picker");

    ui_key(LV_KEY_ENTER);
    for (int i = 0; i < 6; i++) {
        ui_key(LV_KEY_DOWN);  // past the 5 networks to "Other network..."
    }
    ui_key(LV_KEY_UP);
    ui_key(LV_KEY_ENTER);
    type("HiddenLab");
    ui_key(LV_KEY_ENTER);
    shot(disp, &m, UI_PAGE_HOME, "9i_kb_other");
    ui_key(LV_KEY_ENTER);  // empty password = open network
    expect(s_conn_calls == 4 && !strcmp(s_last_conn.ssid, "HiddenLab") && !s_last_conn.pass[0],
           "Other network: typed name, empty password");

    m.keyboard = false;
    ui_update(&m);
    expect(!ui_wifi_open(), "unplugging the keyboard closes the picker");
    if (s_fails) {
        fprintf(stderr, "FAIL: %d keyboard check(s)\n", s_fails);
        return 1;
    }
    return 0;
}
