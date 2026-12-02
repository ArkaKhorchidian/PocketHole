#include "ui.h"
#include "ui_internal.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

// AMOLED: true black background costs no power and hides the panel edges.
#define C_BG      0x000000
#define C_TEXT    0xF2F4F3
#define C_MUTED   0x8A918D
#define C_FAINT   0x3A403D
#define C_TRACK   0x16201B
#define C_ACCENT  0x3DDC97
#define C_WARN    0xF5B942
#define C_BAD     0xFF6B6B
#define C_AI      0xB18CFF

#define W 368
#define H 448
#define NAME_W (W - 48 - 20)  // recent-domain label width

static lv_obj_t *s_tv;
static lv_obj_t *s_tiles[UI_PAGE_COUNT];
static lv_obj_t *s_dots[UI_PAGE_COUNT];

// Home
static lv_obj_t *s_pill_dot, *s_pill_text;
static lv_obj_t *s_arc, *s_big, *s_big_caption, *s_ratio, *s_uplink, *s_meta;
// Recent
static lv_obj_t *s_recent_rows[UI_RECENT_MAX];
static lv_obj_t *s_recent_empty;
static lv_obj_t *s_recent_sub;
static lv_obj_t *s_recent_legend;
// Controls
static lv_obj_t *s_ctl_state, *s_ctl_detail, *s_ctl_pause15, *s_ctl_pause60, *s_ctl_resume;
static lv_obj_t *s_ctl_hint, *s_ctl_reset, *s_ctl_reset_label;
static uint32_t s_reset_armed_at;  // lv_tick at the first tap; 0 = not armed
static ui_actions_t s_actions;
// Join
static lv_obj_t *s_join_title, *s_join_hint, *s_qr, *s_join_creds, *s_join_url;
static char s_qr_payload[256];  // "WIFI:T:WPA;S:<escaped>;P:<escaped>;;"

static bool s_have_prev;
static ui_uplink_t s_prev_uplink;

static lv_obj_t *label(lv_obj_t *parent, const lv_font_t *font, uint32_t color, const char *text)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_label_set_text(l, text);
    return l;
}

static lv_obj_t *dot(lv_obj_t *parent, int size, uint32_t color)
{
    lv_obj_t *d = lv_obj_create(parent);
    lv_obj_remove_style_all(d);
    lv_obj_set_size(d, size, size);
    lv_obj_set_style_radius(d, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_bg_opa(d, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(d, lv_color_hex(color), 0);
    return d;
}

void ui_format_count(uint32_t n, char *out, size_t out_sz)
{
    if (n >= 1000000) {
        snprintf(out, out_sz, "%lu.%luM", (unsigned long)(n / 1000000),
                 (unsigned long)(n % 1000000 / 100000));
        return;
    }
    if (n >= 1000) {
        snprintf(out, out_sz, "%lu,%03lu", (unsigned long)(n / 1000), (unsigned long)(n % 1000));
        return;
    }
    snprintf(out, out_sz, "%lu", (unsigned long)n);
}

static void set_page_dots(int active)
{
    for (int i = 0; i < UI_PAGE_COUNT; i++) {
        lv_obj_set_style_bg_color(s_dots[i], lv_color_hex(i == active ? C_TEXT : C_FAINT), 0);
    }
}

static void on_tile_changed(lv_event_t *e)
{
    lv_obj_t *active = lv_tileview_get_tile_active(s_tv);
    for (int i = 0; i < UI_PAGE_COUNT; i++) {
        if (s_tiles[i] == active) {
            set_page_dots(i);
        }
    }
}

static void build_home(lv_obj_t *t)
{
    lv_obj_t *title = label(t, &lv_font_montserrat_20, C_TEXT, "PocketHole");
    lv_obj_align(title, LV_ALIGN_TOP_LEFT, 24, 26);

    // Status pill: dot + word, top right.
    lv_obj_t *pill = lv_obj_create(t);
    lv_obj_remove_style_all(pill);
    lv_obj_set_size(pill, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(pill, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(pill, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(pill, 8, 0);
    lv_obj_align(pill, LV_ALIGN_TOP_RIGHT, -24, 29);
    s_pill_dot = dot(pill, 10, C_MUTED);
    s_pill_text = label(pill, &lv_font_montserrat_16, C_MUTED, "");

    // Ring: share of lookups blocked.
    s_arc = lv_arc_create(t);
    lv_obj_set_size(s_arc, 236, 236);
    lv_obj_align(s_arc, LV_ALIGN_TOP_MID, 0, 74);
    lv_arc_set_rotation(s_arc, 270);
    lv_arc_set_bg_angles(s_arc, 0, 360);
    lv_arc_set_range(s_arc, 0, 1000);
    lv_arc_set_value(s_arc, 0);
    lv_obj_remove_style(s_arc, NULL, LV_PART_KNOB);
    lv_obj_set_clickable(s_arc, false);
    lv_obj_set_style_arc_width(s_arc, 14, LV_PART_MAIN);
    lv_obj_set_style_arc_width(s_arc, 14, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_arc, lv_color_hex(C_TRACK), LV_PART_MAIN);
    lv_obj_set_style_arc_color(s_arc, lv_color_hex(C_ACCENT), LV_PART_INDICATOR);
    lv_obj_set_style_arc_rounded(s_arc, true, LV_PART_INDICATOR);

    s_big = label(t, &lv_font_montserrat_48, C_TEXT, "0");
    lv_obj_align_to(s_big, s_arc, LV_ALIGN_CENTER, 0, -12);
    s_big_caption = label(t, &lv_font_montserrat_16, C_MUTED, "ads & trackers blocked");
    lv_obj_align_to(s_big_caption, s_arc, LV_ALIGN_CENTER, 0, 30);

    s_ratio = label(t, &lv_font_montserrat_20, C_TEXT, "");
    lv_obj_align(s_ratio, LV_ALIGN_TOP_MID, 0, 330);

    s_uplink = label(t, &lv_font_montserrat_16, C_MUTED, "");
    lv_obj_set_size(s_uplink, W - 48, lv_font_get_line_height(&lv_font_montserrat_16));  // one line
    lv_obj_set_style_text_align(s_uplink, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(s_uplink, LV_LABEL_LONG_DOT);
    lv_obj_align(s_uplink, LV_ALIGN_TOP_MID, 0, 366);

    s_meta = label(t, &lv_font_montserrat_14, C_MUTED, "");
    lv_obj_align(s_meta, LV_ALIGN_TOP_MID, 0, 392);
}

static void build_recent(lv_obj_t *t)
{
    lv_obj_t *title = label(t, &lv_font_montserrat_20, C_TEXT, "Just blocked");
    lv_obj_align(title, LV_ALIGN_TOP_LEFT, 24, 26);
    s_recent_sub = label(t, &lv_font_montserrat_14, C_MUTED, "Live, newest first");
    lv_obj_align(s_recent_sub, LV_ALIGN_TOP_LEFT, 24, 54);

    for (int i = 0; i < UI_RECENT_MAX; i++) {
        lv_obj_t *row = lv_obj_create(t);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, W - 48, 34);
        lv_obj_align(row, LV_ALIGN_TOP_LEFT, 24, 84 + i * 36);
        lv_obj_set_style_border_side(row, LV_BORDER_SIDE_BOTTOM, 0);
        lv_obj_set_style_border_width(row, 1, 0);
        lv_obj_set_style_border_color(row, lv_color_hex(0x1A1F1C), 0);

        lv_obj_t *d = dot(row, 8, C_BAD);
        lv_obj_align(d, LV_ALIGN_LEFT_MID, 0, 0);
        // One line, clipped as a safety net; fit_tail() shortens from the front.
        lv_obj_t *name = label(row, &lv_font_montserrat_16, C_TEXT, "");
        lv_obj_set_size(name, NAME_W, lv_font_get_line_height(&lv_font_montserrat_16));
        lv_label_set_long_mode(name, LV_LABEL_LONG_CLIP);
        lv_obj_align(name, LV_ALIGN_LEFT_MID, 20, 0);
        // Older entries fade out.
        lv_obj_set_style_opa(row, (lv_opa_t)(255 - i * 22), 0);
        lv_obj_set_hidden(row, true);
        s_recent_rows[i] = row;
    }

    // Legend: why each name is here.
    s_recent_legend = lv_obj_create(t);
    lv_obj_remove_style_all(s_recent_legend);
    lv_obj_set_size(s_recent_legend, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(s_recent_legend, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(s_recent_legend, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(s_recent_legend, 6, 0);
    lv_obj_align(s_recent_legend, LV_ALIGN_BOTTOM_MID, 0, -40);
    static const struct { uint32_t color; const char *text; } keys[] = {
        {C_BAD, "list   "}, {C_AI, "AI blocked   "}, {C_WARN, "AI flagged"}};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        dot(s_recent_legend, 7, keys[i].color);
        label(s_recent_legend, &lv_font_montserrat_14, C_MUTED, keys[i].text);
    }

    s_recent_empty = label(t, &lv_font_montserrat_16, C_MUTED,
                           "Nothing blocked yet.\nBrowse on a connected device\nand ads show up here.");
    lv_obj_set_style_text_align(s_recent_empty, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(s_recent_empty, LV_ALIGN_CENTER, 0, 0);
}

const ui_actions_t *ui_actions_get(void)
{
    return &s_actions;
}

void ui_set_actions(const ui_actions_t *actions)
{
    if (actions) {
        s_actions = *actions;
    }
}

static void on_pause_click(lv_event_t *e)
{
    uint32_t minutes = (uint32_t)(uintptr_t)lv_event_get_user_data(e);
    if (s_actions.pause) {
        s_actions.pause(minutes);
    }
}

// Two taps: the first arms it for 5 s, so a stray touch can't wipe the PIN.
static void on_reset_click(lv_event_t *e)
{
    uint32_t now = lv_tick_get();
    if (s_reset_armed_at && now - s_reset_armed_at < 5000) {
        s_reset_armed_at = 0;
        if (s_actions.reset_pin) {
            s_actions.reset_pin();
        }
        lv_label_set_text(s_ctl_reset_label, "PIN removed");
        return;
    }
    s_reset_armed_at = now ? now : 1;
    lv_label_set_text(s_ctl_reset_label, "Tap again to reset the PIN");
}

static lv_obj_t *big_button(lv_obj_t *parent, const char *text, uint32_t bg, uint32_t fg,
                            uint32_t minutes)
{
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_remove_style_all(b);
    lv_obj_set_size(b, W - 48, 60);
    lv_obj_set_style_radius(b, 16, 0);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(b, lv_color_hex(bg), 0);
    lv_obj_set_style_bg_color(b, lv_color_hex(0x2A332E), LV_STATE_PRESSED);
    lv_obj_t *l = label(b, &lv_font_montserrat_20, fg, text);
    lv_obj_center(l);
    lv_obj_add_event_cb(b, on_pause_click, LV_EVENT_CLICKED, (void *)(uintptr_t)minutes);
    return b;
}

static void build_controls(lv_obj_t *t)
{
    lv_obj_t *title = label(t, &lv_font_montserrat_20, C_TEXT, "Controls");
    lv_obj_align(title, LV_ALIGN_TOP_LEFT, 24, 26);

    s_ctl_state = label(t, &lv_font_montserrat_48, C_ACCENT, "On");
    lv_obj_align(s_ctl_state, LV_ALIGN_TOP_LEFT, 24, 70);
    s_ctl_detail = label(t, &lv_font_montserrat_16, C_MUTED, "Blocking ads and trackers");
    lv_obj_set_width(s_ctl_detail, W - 48);
    lv_obj_align(s_ctl_detail, LV_ALIGN_TOP_LEFT, 24, 130);

    s_ctl_pause15 = big_button(t, "Pause 15 min", C_TRACK, C_TEXT, 15);
    lv_obj_align(s_ctl_pause15, LV_ALIGN_TOP_MID, 0, 196);
    s_ctl_pause60 = big_button(t, "Pause 1 hour", C_TRACK, C_TEXT, 60);
    lv_obj_align(s_ctl_pause60, LV_ALIGN_TOP_MID, 0, 270);
    s_ctl_resume = big_button(t, "Resume blocking", C_ACCENT, 0x0B1A13, 0);
    lv_obj_align(s_ctl_resume, LV_ALIGN_TOP_MID, 0, 196);
    lv_obj_set_hidden(s_ctl_resume, true);

    s_ctl_hint = label(t, &lv_font_montserrat_14, C_MUTED,
                       "Devices and allow-list: open the\nPocketHole page on a connected phone");
    lv_obj_set_style_text_align(s_ctl_hint, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(s_ctl_hint, LV_ALIGN_TOP_MID, 0, 356);

    // Shown instead of the hint while a dashboard PIN is set.
    s_ctl_reset = lv_button_create(t);
    lv_obj_remove_style_all(s_ctl_reset);
    lv_obj_set_size(s_ctl_reset, W - 48, 44);
    lv_obj_set_style_radius(s_ctl_reset, 12, 0);
    lv_obj_set_style_border_width(s_ctl_reset, 1, 0);
    lv_obj_set_style_border_color(s_ctl_reset, lv_color_hex(C_FAINT), 0);
    lv_obj_set_style_bg_color(s_ctl_reset, lv_color_hex(C_TRACK), LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(s_ctl_reset, LV_OPA_COVER, LV_STATE_PRESSED);
    s_ctl_reset_label = label(s_ctl_reset, &lv_font_montserrat_16, C_MUTED, "Reset dashboard PIN");
    lv_obj_center(s_ctl_reset_label);
    lv_obj_add_event_cb(s_ctl_reset, on_reset_click, LV_EVENT_CLICKED, NULL);
    lv_obj_align(s_ctl_reset, LV_ALIGN_TOP_MID, 0, 352);
    lv_obj_set_hidden(s_ctl_reset, true);
}

static void update_controls(const ui_model_t *m)
{
    char buf[64];
    bool paused = m->paused_s > 0;
    lv_obj_set_hidden(s_ctl_pause15, paused);
    lv_obj_set_hidden(s_ctl_pause60, paused);
    lv_obj_set_hidden(s_ctl_resume, !paused);
    lv_obj_set_hidden(s_ctl_reset, !m->pin_set);
    lv_obj_set_hidden(s_ctl_hint, m->pin_set);
    if (s_reset_armed_at && lv_tick_get() - s_reset_armed_at >= 5000) {
        s_reset_armed_at = 0;  // the arming ran out
    }
    if (!s_reset_armed_at && m->pin_set) {
        lv_label_set_text(s_ctl_reset_label, "Reset dashboard PIN");
    }
    if (paused) {
        snprintf(buf, sizeof(buf), "%lu:%02lu", (unsigned long)(m->paused_s / 60),
                 (unsigned long)(m->paused_s % 60));
        lv_label_set_text(s_ctl_state, buf);
        lv_obj_set_style_text_color(s_ctl_state, lv_color_hex(C_WARN), 0);
        lv_label_set_text(s_ctl_detail, "Paused: everything is let through");
    } else {
        lv_label_set_text(s_ctl_state, "On");
        lv_obj_set_style_text_color(s_ctl_state, lv_color_hex(C_ACCENT), 0);
        lv_label_set_text(s_ctl_detail, "Blocking ads and trackers");
    }
}

static void build_join(lv_obj_t *t)
{
    s_join_title = label(t, &lv_font_montserrat_20, C_TEXT, "Join PocketHole");
    lv_obj_align(s_join_title, LV_ALIGN_TOP_MID, 0, 26);
    // Hint has room for two lines (setup mode) above the QR code.
    s_join_hint = label(t, &lv_font_montserrat_14, C_MUTED, "Scan with your phone camera");
    lv_obj_set_style_text_align(s_join_hint, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(s_join_hint, LV_ALIGN_TOP_MID, 0, 54);

    // QR codes need a light quiet zone; the white border provides it. Square
    // corners: rounding the border lets dark canvas pixels show at the edges.
    s_qr = lv_qrcode_create(t);
    lv_qrcode_set_size(s_qr, 188);
    lv_qrcode_set_dark_color(s_qr, lv_color_hex(0x000000));
    lv_qrcode_set_light_color(s_qr, lv_color_hex(0xFFFFFF));
    lv_obj_set_style_border_color(s_qr, lv_color_hex(0xFFFFFF), 0);
    lv_obj_set_style_border_width(s_qr, 10, 0);
    lv_obj_align(s_qr, LV_ALIGN_TOP_MID, 0, 102);

    s_join_creds = label(t, &lv_font_montserrat_16, C_TEXT, "");
    lv_obj_set_style_text_align(s_join_creds, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_style_text_line_space(s_join_creds, 4, 0);
    lv_obj_align(s_join_creds, LV_ALIGN_TOP_MID, 0, 324);

    s_join_url = label(t, &lv_font_montserrat_14, C_MUTED, "");
    lv_obj_set_style_text_align(s_join_url, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(s_join_url, LV_ALIGN_TOP_MID, 0, 382);
}

void ui_create(lv_display_t *disp)
{
    lv_obj_t *scr = lv_display_get_screen_active(disp);
    lv_obj_set_style_bg_color(scr, lv_color_hex(C_BG), 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);

    s_tv = lv_tileview_create(scr);
    lv_obj_set_size(s_tv, W, H);
    lv_obj_set_style_bg_opa(s_tv, LV_OPA_TRANSP, 0);
    lv_obj_set_scrollbar_mode(s_tv, LV_SCROLLBAR_MODE_OFF);
    for (int i = 0; i < UI_PAGE_COUNT; i++) {
        lv_dir_t dir = (i == 0 ? 0 : LV_DIR_LEFT) | (i == UI_PAGE_COUNT - 1 ? 0 : LV_DIR_RIGHT);
        s_tiles[i] = lv_tileview_add_tile(s_tv, (uint8_t)i, 0, dir);
    }
    lv_obj_add_event_cb(s_tv, on_tile_changed, LV_EVENT_VALUE_CHANGED, NULL);

    build_home(s_tiles[UI_PAGE_HOME]);
    build_recent(s_tiles[UI_PAGE_RECENT]);
    build_controls(s_tiles[UI_PAGE_CONTROLS]);
    build_join(s_tiles[UI_PAGE_JOIN]);

    // Page dots sit on the screen, not in a tile, so they don't slide.
    lv_obj_t *dots = lv_obj_create(scr);
    lv_obj_remove_style_all(dots);
    lv_obj_set_size(dots, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(dots, LV_FLEX_FLOW_ROW);
    lv_obj_set_style_pad_column(dots, 8, 0);
    lv_obj_align(dots, LV_ALIGN_BOTTOM_MID, 0, -18);
    lv_obj_set_clickable(dots, false);
    for (int i = 0; i < UI_PAGE_COUNT; i++) {
        s_dots[i] = dot(dots, 7, C_FAINT);
    }
    set_page_dots(UI_PAGE_HOME);
    ui_wifi_build(scr);  // last, so it covers the pages
}

void ui_show_page(int page, bool animate)
{
    if (page < 0 || page >= UI_PAGE_COUNT) {
        return;
    }
    lv_tileview_set_tile_by_index(s_tv, (uint32_t)page, 0, animate ? LV_ANIM_ON : LV_ANIM_OFF);
    set_page_dots(page);
}

static void update_home(const ui_model_t *m)
{
    char n[24], q[24], buf[96];

    uint32_t color = C_MUTED;
    const char *word = "Setup";
    switch (m->uplink) {
    case UI_UPLINK_ONLINE:
        color = m->paused_s || m->signin_needed ? C_WARN : C_ACCENT;
        word = m->signin_needed ? "Sign in" : m->paused_s ? "Paused" : "Blocking";
        break;
    case UI_UPLINK_CONNECTING: color = C_WARN;   word = "Connecting"; break;
    case UI_UPLINK_OFFLINE:    color = C_BAD;    word = "Offline"; break;
    case UI_UPLINK_SETUP:      color = C_WARN;   word = "Setup"; break;
    }
    lv_obj_set_style_bg_color(s_pill_dot, lv_color_hex(color), 0);
    lv_obj_set_style_text_color(s_pill_text, lv_color_hex(color), 0);
    lv_label_set_text(s_pill_text, word);

    ui_format_count(m->blocked, n, sizeof(n));
    lv_label_set_text(s_big, n);
    lv_obj_align_to(s_big, s_arc, LV_ALIGN_CENTER, 0, -12);

    uint32_t permille = m->queries ? (uint32_t)((uint64_t)m->blocked * 1000 / m->queries) : 0;
    lv_arc_set_value(s_arc, (int32_t)permille);
    lv_obj_set_style_arc_color(s_arc, lv_color_hex(m->paused_s || m->signin_needed ? C_WARN : C_ACCENT),
                               LV_PART_INDICATOR);

    ui_format_count(m->queries, q, sizeof(q));
    if (m->queries) {
        snprintf(buf, sizeof(buf), "%lu%% of %s lookups", (unsigned long)((permille + 5) / 10), q);
    } else {
        snprintf(buf, sizeof(buf), "Waiting for lookups");
    }
    if (m->signin_needed) {
        snprintf(buf, sizeof(buf), "This Wi-Fi needs a sign-in");
    } else if (m->paused_s) {
        snprintf(buf, sizeof(buf), "Paused, %lu:%02lu left", (unsigned long)(m->paused_s / 60),
                 (unsigned long)(m->paused_s % 60));
    }
    lv_label_set_text(s_ratio, buf);

    switch (m->uplink) {
    case UI_UPLINK_ONLINE:
        if (m->signin_needed) {
            snprintf(buf, sizeof(buf), "Sign in from any connected phone");
        } else if (m->rssi) {
            snprintf(buf, sizeof(buf), "via %s  (%d dBm)", m->ssid, m->rssi);
        } else {
            snprintf(buf, sizeof(buf), "via %s", m->ssid);
        }
        break;
    case UI_UPLINK_CONNECTING:
        snprintf(buf, sizeof(buf), "Joining %s...", m->ssid);
        break;
    case UI_UPLINK_OFFLINE:
        snprintf(buf, sizeof(buf), "Can't reach %s", m->ssid);
        break;
    default:
        snprintf(buf, sizeof(buf), "Swipe to the last page to set me up");
        break;
    }
    lv_label_set_text(s_uplink, buf);

    char l[24];
    ui_format_count(m->list_count, l, sizeof(l));
    snprintf(buf, sizeof(buf), "%lu device%s  |  %s domains on list", (unsigned long)m->clients,
             m->clients == 1 ? "" : "s", l);
    lv_label_set_text(s_meta, buf);
}

static int32_t text_width(const char *s, const lv_font_t *font)
{
    lv_point_t size;
    lv_text_get_size(&size, s, font, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
    return size.x;
}

// Domains are read right to left ("...tracker.example.com" beats
// "ads.tracker.exa..."), so shorten from the front until the name fits.
static void fit_tail(lv_obj_t *lbl, const char *name, int32_t max_w)
{
    const lv_font_t *font = lv_obj_get_style_text_font(lbl, 0);
    if (strncmp(name, "...", 3) == 0) {
        name += 3;  // already shortened by the DNS proxy
    } else if (text_width(name, font) <= max_w) {
        lv_label_set_text(lbl, name);
        return;
    }
    char buf[UI_NAME_LEN + 4];
    size_t len = strlen(name);
    for (size_t skip = 0; skip < len; skip++) {
        snprintf(buf, sizeof(buf), "...%s", name + skip);
        if (text_width(buf, font) <= max_w) {
            break;
        }
    }
    lv_label_set_text(lbl, buf);
}

static void update_recent(const ui_model_t *m)
{
    static char shown[UI_RECENT_MAX][UI_NAME_LEN];
    int n = m->recent_count < UI_RECENT_MAX ? m->recent_count : UI_RECENT_MAX;
    for (int i = 0; i < UI_RECENT_MAX; i++) {
        lv_obj_t *row = s_recent_rows[i];
        if (i < n) {
            if (strcmp(shown[i], m->recent[i]) != 0) {  // measuring text isn't free
                snprintf(shown[i], sizeof(shown[i]), "%s", m->recent[i]);
                fit_tail(lv_obj_get_child(row, 1), m->recent[i], NAME_W);
            }
            static const uint32_t kind_color[] = {C_BAD, C_AI, C_WARN};
            uint8_t k = m->recent_kind[i] < 3 ? m->recent_kind[i] : 0;
            lv_obj_set_style_bg_color(lv_obj_get_child(row, 0), lv_color_hex(kind_color[k]), 0);
            lv_obj_set_hidden(row, false);
        } else {
            lv_obj_set_hidden(row, true);
        }
    }
    lv_obj_set_hidden(s_recent_legend, !m->ai_ready);
    if (m->ai_ready && (m->ai_blocked || m->ai_flagged)) {
        char sub[64], b[16], f[16];
        ui_format_count(m->ai_blocked, b, sizeof(b));
        ui_format_count(m->ai_flagged, f, sizeof(f));
        snprintf(sub, sizeof(sub), "AI caught %s new, flagged %s", b, f);
        lv_label_set_text(s_recent_sub, sub);
    } else {
        lv_label_set_text(s_recent_sub, m->ai_ready ? "Live, newest first  |  AI on" : "Live, newest first");
    }
    if (n) {
        lv_obj_set_hidden(s_recent_empty, true);
    } else {
        lv_obj_set_hidden(s_recent_empty, false);
    }
}

// Escape \ ; , : " for the WIFI: QR payload format.
static void qr_escape(const char *in, char *out, size_t out_sz)
{
    size_t o = 0;
    for (; *in && o + 2 < out_sz; in++) {
        if (strchr("\\;,:\"", *in)) {
            out[o++] = '\\';
        }
        out[o++] = *in;
    }
    out[o] = '\0';
}

static void update_join(const ui_model_t *m)
{
    char ssid[70], pass[132], payload[sizeof(s_qr_payload)];
    qr_escape(m->ap_ssid, ssid, sizeof(ssid));
    qr_escape(m->ap_pass, pass, sizeof(pass));
    if (m->ap_pass[0]) {
        snprintf(payload, sizeof(payload), "WIFI:T:WPA;S:%s;P:%s;;", ssid, pass);
    } else {
        snprintf(payload, sizeof(payload), "WIFI:T:nopass;S:%s;;", ssid);
    }
    if (strcmp(payload, s_qr_payload) != 0) {
        strcpy(s_qr_payload, payload);
        lv_qrcode_update(s_qr, s_qr_payload, (uint32_t)strlen(s_qr_payload));
    }

    char buf[160];
    if (m->ap_pass[0]) {
        snprintf(buf, sizeof(buf), "Wi-Fi  %s\nPassword  %s", m->ap_ssid, m->ap_pass);
    } else {
        snprintf(buf, sizeof(buf), "Wi-Fi  %s\n(open network)", m->ap_ssid);
    }
    lv_label_set_text(s_join_creds, buf);

    bool setup = m->uplink == UI_UPLINK_SETUP;
    lv_label_set_text(s_join_title, setup ? "Set me up" : "Join PocketHole");
    lv_label_set_text(s_join_hint, setup ? "Scan to join, then pick your Wi-Fi\non the sign-in page"
                                         : "Scan with your phone camera");
    snprintf(buf, sizeof(buf), setup ? "No sign-in page? Open %s" : "Settings: %s", m->portal_url);
    lv_label_set_text(s_join_url, buf);
}

void ui_update(const ui_model_t *m)
{
    update_home(m);
    update_recent(m);
    update_controls(m);
    update_join(m);

    // Jump to the page that matters when the state changes: the QR code
    // when there's nothing to connect to, home once we're online.
    if (!s_have_prev || m->uplink != s_prev_uplink) {
        if (m->uplink == UI_UPLINK_SETUP) {
            ui_show_page(UI_PAGE_JOIN, s_have_prev);
        } else if (m->uplink == UI_UPLINK_ONLINE && s_have_prev) {
            ui_show_page(UI_PAGE_HOME, true);
        }
    }
    s_prev_uplink = m->uplink;
    s_have_prev = true;
    ui_wifi_update(m);
}
