// Keyboard Wi-Fi picker: a full-screen layer over the pages, driven by
// ui_key() (M5Stack CardKB) and the model (scan results, connect progress).
//
//   list        Up/Down choose, Enter select, a letter jumps, Esc close
//   entry       type; Up/Down switch field, Tab show/hide, Enter next/connect, Esc back
//   connecting  progress from the model; Esc closes (the attempt carries on)
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "ui_internal.h"

#define C_BG      0x000000
#define C_TEXT    0xF2F4F3
#define C_MUTED   0x8A918D
#define C_FAINT   0x3A403D
#define C_TRACK   0x16201B
#define C_ACCENT  0x3DDC97
#define C_WARN    0xF5B942
#define C_BAD     0xFF6B6B

#define W       368
#define H       448
#define ROWS    7     // visible list rows
#define ROW_H   40
#define LIST_Y  92
#define DONE_MS 2500  // "Connected" stays up this long

typedef enum { V_CLOSED = 0, V_LIST, V_ENTRY, V_CONNECTING } view_t;
typedef enum { F_SSID = 0, F_USER, F_PASS } field_t;

static view_t s_view;
static bool s_keyboard;

// Snapshot of the model
static ui_net_t s_nets[UI_NETS_MAX];
static int s_net_count;
static uint32_t s_scan_gen;
static ui_scan_state_t s_scan_state;
static char s_cur_ssid[33];
static bool s_online;
static bool s_synced;
static uint32_t s_sent;  // connect requests sent (compared with model connect_seq)

// List
static int s_sel, s_top;

// Entry
static bool s_other;       // typing the name of a hidden network
static bool s_enterprise;
static field_t s_fields[2];
static int s_nfields, s_focus;
static char s_ssid[33], s_user[65], s_pass[65];
static bool s_show_pass;
static char s_err[80];

// Connecting
static ui_attempt_t s_shown_attempt;
static uint32_t s_done_at;

static lv_obj_t *s_root, *s_title, *s_sub, *s_footer;
static lv_obj_t *s_list, *s_rows[ROWS], *s_row_name[ROWS], *s_row_meta[ROWS], *s_row_sig[ROWS];
static lv_obj_t *s_entry, *s_cap[2], *s_box[2], *s_val[2], *s_err_lbl;
static lv_obj_t *s_conn, *s_conn_state, *s_conn_detail;

static void render(void);
static void choose(int item);

static lv_obj_t *label(lv_obj_t *parent, const lv_font_t *font, uint32_t color, const char *text)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_label_set_text(l, text);
    return l;
}

static lv_obj_t *box(lv_obj_t *parent)
{
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_set_scrollbar_mode(o, LV_SCROLLBAR_MODE_OFF);
    return o;
}

static int items(void)
{
    return s_net_count + 2;  // + "Other network..." + "Scan again"
}

static void on_row_click(lv_event_t *e)
{
    int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (s_top + i < items()) {
        s_sel = s_top + i;
        choose(s_sel);
        render();
    }
}

void ui_wifi_build(lv_obj_t *screen)
{
    s_root = box(screen);
    lv_obj_set_size(s_root, W, H);
    lv_obj_set_style_bg_color(s_root, lv_color_hex(C_BG), 0);
    lv_obj_set_style_bg_opa(s_root, LV_OPA_COVER, 0);
    lv_obj_set_clickable(s_root, true);  // swallow touches meant for the pages
    lv_obj_set_hidden(s_root, true);

    s_title = label(s_root, &lv_font_montserrat_20, C_TEXT, "");
    lv_label_set_long_mode(s_title, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_title, W - 48);
    lv_obj_align(s_title, LV_ALIGN_TOP_LEFT, 24, 34);
    s_sub = label(s_root, &lv_font_montserrat_14, C_MUTED, "");
    lv_obj_align(s_sub, LV_ALIGN_TOP_LEFT, 24, 62);
    s_footer = label(s_root, &lv_font_montserrat_14, C_MUTED, "");
    lv_obj_align(s_footer, LV_ALIGN_BOTTOM_MID, 0, -34);

    // List
    s_list = box(s_root);
    lv_obj_set_size(s_list, W - 32, ROWS * ROW_H);
    lv_obj_align(s_list, LV_ALIGN_TOP_MID, 0, LIST_Y);
    for (int i = 0; i < ROWS; i++) {
        lv_obj_t *r = box(s_list);
        lv_obj_set_size(r, W - 32, ROW_H - 4);
        lv_obj_set_pos(r, 0, i * ROW_H);
        lv_obj_set_style_radius(r, 10, 0);
        lv_obj_set_style_bg_color(r, lv_color_hex(C_TRACK), 0);
        lv_obj_set_clickable(r, true);
        lv_obj_add_event_cb(r, on_row_click, LV_EVENT_CLICKED, (void *)(intptr_t)i);
        s_row_name[i] = label(r, &lv_font_montserrat_16, C_TEXT, "");
        lv_label_set_long_mode(s_row_name[i], LV_LABEL_LONG_DOT);
        lv_obj_set_width(s_row_name[i], W - 32 - 24 - 90);
        lv_obj_align(s_row_name[i], LV_ALIGN_LEFT_MID, 12, 0);
        s_row_sig[i] = label(r, &lv_font_montserrat_16, C_MUTED, LV_SYMBOL_WIFI);
        lv_obj_align(s_row_sig[i], LV_ALIGN_RIGHT_MID, -12, 0);
        s_row_meta[i] = label(r, &lv_font_montserrat_14, C_MUTED, "");
        lv_obj_align(s_row_meta[i], LV_ALIGN_RIGHT_MID, -44, 0);
        s_rows[i] = r;
    }

    // Entry
    s_entry = box(s_root);
    lv_obj_set_size(s_entry, W - 48, 250);
    lv_obj_align(s_entry, LV_ALIGN_TOP_MID, 0, LIST_Y + 4);
    for (int i = 0; i < 2; i++) {
        s_cap[i] = label(s_entry, &lv_font_montserrat_14, C_MUTED, "");
        lv_obj_set_pos(s_cap[i], 0, i * 84);
        s_box[i] = box(s_entry);
        lv_obj_set_size(s_box[i], W - 48, 46);
        lv_obj_set_pos(s_box[i], 0, i * 84 + 22);
        lv_obj_set_style_radius(s_box[i], 10, 0);
        lv_obj_set_style_border_width(s_box[i], 2, 0);
        lv_obj_set_style_bg_color(s_box[i], lv_color_hex(C_TRACK), 0);
        lv_obj_set_style_bg_opa(s_box[i], LV_OPA_COVER, 0);
        s_val[i] = label(s_box[i], &lv_font_montserrat_16, C_TEXT, "");
        lv_label_set_long_mode(s_val[i], LV_LABEL_LONG_CLIP);
        lv_obj_set_width(s_val[i], W - 48 - 28);
        lv_obj_align(s_val[i], LV_ALIGN_LEFT_MID, 14, 0);
    }
    s_err_lbl = label(s_entry, &lv_font_montserrat_14, C_BAD, "");
    lv_label_set_long_mode(s_err_lbl, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(s_err_lbl, W - 48);

    // Connecting
    s_conn = box(s_root);
    lv_obj_set_size(s_conn, W - 48, 200);
    lv_obj_align(s_conn, LV_ALIGN_TOP_MID, 0, LIST_Y + 40);
    s_conn_state = label(s_conn, &lv_font_montserrat_20, C_WARN, "");
    lv_obj_align(s_conn_state, LV_ALIGN_TOP_MID, 0, 0);
    s_conn_detail = label(s_conn, &lv_font_montserrat_14, C_MUTED, "");
    lv_label_set_long_mode(s_conn_detail, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(s_conn_detail, W - 48);
    lv_obj_set_style_text_align(s_conn_detail, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(s_conn_detail, LV_ALIGN_TOP_MID, 0, 40);
}

bool ui_wifi_open(void)
{
    return s_view != V_CLOSED;
}

static void wipe_entry(void)
{
    memset(s_ssid, 0, sizeof(s_ssid));
    memset(s_user, 0, sizeof(s_user));
    memset(s_pass, 0, sizeof(s_pass));
    s_err[0] = '\0';
    s_show_pass = false;
}

static void request_scan(void)
{
    const ui_actions_t *a = ui_actions_get();
    if (a->scan && s_scan_state != UI_SCAN_RUNNING) {
        a->scan();
        s_scan_state = UI_SCAN_RUNNING;
    }
}

static void open_picker(void)
{
    s_view = V_LIST;
    s_sel = s_top = 0;
    wipe_entry();
    request_scan();
}

static void close_picker(void)
{
    s_view = V_CLOSED;
    wipe_entry();  // don't leave a typed password in memory
}

static void start_entry(const char *ssid, bool other, bool enterprise)
{
    wipe_entry();
    s_other = other;
    s_enterprise = enterprise;
    snprintf(s_ssid, sizeof(s_ssid), "%s", ssid);
    s_nfields = 0;
    if (other) {
        s_fields[s_nfields++] = F_SSID;
    } else if (enterprise) {
        s_fields[s_nfields++] = F_USER;
    }
    s_fields[s_nfields++] = F_PASS;
    s_focus = 0;
    s_view = V_ENTRY;
}

static void connect_now(void)
{
    const ui_actions_t *a = ui_actions_get();
    if (!a->connect) {
        snprintf(s_err, sizeof(s_err), "Connecting isn't available");
        return;
    }
    ui_wifi_creds_t c;
    memset(&c, 0, sizeof(c));
    snprintf(c.ssid, sizeof(c.ssid), "%s", s_ssid);
    snprintf(c.pass, sizeof(c.pass), "%s", s_pass);
    c.enterprise = s_enterprise;
    snprintf(c.user, sizeof(c.user), "%s", s_user);
    a->connect(&c);
    memset(&c, 0, sizeof(c));
    s_sent++;
    s_shown_attempt = UI_ATTEMPT_PENDING;
    s_done_at = 0;
    s_view = V_CONNECTING;
}

static void choose(int item)
{
    if (item < s_net_count) {
        const ui_net_t *n = &s_nets[item];
        if (!n->secure && !n->enterprise) {
            wipe_entry();
            snprintf(s_ssid, sizeof(s_ssid), "%s", n->ssid);
            s_enterprise = false;
            s_other = false;
            s_nfields = 0;
            connect_now();  // open network: nothing to type
        } else {
            start_entry(n->ssid, false, n->enterprise);
        }
    } else if (item == s_net_count) {
        start_entry("", true, false);
    } else {
        request_scan();
    }
}

static char *field_buf(field_t f, size_t *cap)
{
    switch (f) {
    case F_SSID: *cap = sizeof(s_ssid); return s_ssid;
    case F_USER: *cap = sizeof(s_user); return s_user;
    default:     *cap = sizeof(s_pass); return s_pass;
    }
}

static void submit(void)
{
    size_t plen = strlen(s_pass);
    bool known_secure = !s_other;  // a listed network that isn't open
    if (s_other && !s_ssid[0]) {
        snprintf(s_err, sizeof(s_err), "Type the network name");
        return;
    }
    if (s_enterprise) {
        if (!s_user[0]) {
            snprintf(s_err, sizeof(s_err), "Enter your username");
            return;
        }
        if (!plen) {
            snprintf(s_err, sizeof(s_err), "Enter your password");
            return;
        }
    } else if (known_secure && !plen) {
        snprintf(s_err, sizeof(s_err), "Enter the Wi-Fi password");
        return;
    } else if (plen && plen < 8) {
        snprintf(s_err, sizeof(s_err), "Wi-Fi passwords are at least 8 characters");
        return;
    }
    s_err[0] = '\0';
    connect_now();
}

static void jump_to_letter(char ch)
{
    ch = (char)tolower((unsigned char)ch);
    for (int k = 1; k <= s_net_count; k++) {
        int i = (s_sel + k) % s_net_count;
        if (tolower((unsigned char)s_nets[i].ssid[0]) == ch) {
            s_sel = i;
            return;
        }
    }
}

void ui_key(uint32_t key)
{
    switch (s_view) {
    case V_CLOSED:
        open_picker();  // any key brings the picker back
        break;
    case V_LIST:
        s_err[0] = '\0';
        if (key == LV_KEY_UP && s_sel > 0) {
            s_sel--;
        } else if (key == LV_KEY_DOWN && s_sel < items() - 1) {
            s_sel++;
        } else if (key == LV_KEY_ENTER || key == LV_KEY_RIGHT) {
            choose(s_sel);
        } else if (key == LV_KEY_ESC) {
            close_picker();
        } else if (key < 0x80 && isalnum((int)key) && s_net_count) {
            jump_to_letter((char)key);
        }
        break;
    case V_ENTRY: {
        size_t cap;
        char *buf = field_buf(s_fields[s_focus], &cap);
        size_t len = strlen(buf);
        if (key == LV_KEY_ESC) {
            wipe_entry();
            s_view = V_LIST;
        } else if (key == LV_KEY_UP && s_focus > 0) {
            s_focus--;
        } else if (key == LV_KEY_DOWN && s_focus < s_nfields - 1) {
            s_focus++;
        } else if (key == LV_KEY_NEXT) {
            s_show_pass = !s_show_pass;
        } else if (key == LV_KEY_BACKSPACE) {
            if (len) {
                buf[len - 1] = '\0';
            }
        } else if (key == LV_KEY_ENTER) {
            if (s_focus < s_nfields - 1) {
                s_focus++;
            } else {
                submit();
            }
        } else if (key >= 0x20 && key < 0x7F) {
            if (len + 1 < cap) {
                buf[len] = (char)key;
                buf[len + 1] = '\0';
                s_err[0] = '\0';
            }
        }
        break;
    }
    case V_CONNECTING:
        if (key == LV_KEY_ESC) {
            close_picker();
        }
        break;
    }
    render();
}

static void render_list(void)
{
    lv_label_set_text(s_title, "Choose Wi-Fi");
    char buf[48];
    switch (s_scan_state) {
    case UI_SCAN_RUNNING: lv_label_set_text(s_sub, "Scanning..."); break;
    case UI_SCAN_FAILED:  lv_label_set_text(s_sub, "Scan failed: choose Scan again"); break;
    case UI_SCAN_DONE:
        if (s_net_count) {
            snprintf(buf, sizeof(buf), "%d network%s", s_net_count, s_net_count == 1 ? "" : "s");
            lv_label_set_text(s_sub, buf);
        } else {
            lv_label_set_text(s_sub, "No networks found");
        }
        break;
    default: lv_label_set_text(s_sub, ""); break;
    }
    lv_obj_set_style_text_color(s_sub, lv_color_hex(s_err[0] ? C_BAD : C_MUTED), 0);
    if (s_err[0]) {
        lv_label_set_text(s_sub, s_err);  // e.g. an open network that failed
    }
    lv_label_set_text(s_footer, LV_SYMBOL_UP LV_SYMBOL_DOWN " choose    Enter select    Esc close");

    if (s_sel >= items()) {
        s_sel = items() - 1;
    }
    if (s_sel < s_top) {
        s_top = s_sel;
    } else if (s_sel >= s_top + ROWS) {
        s_top = s_sel - ROWS + 1;
    }
    for (int i = 0; i < ROWS; i++) {
        int it = s_top + i;
        lv_obj_set_hidden(s_rows[i], it >= items());
        if (it >= items()) {
            continue;
        }
        lv_obj_set_style_bg_opa(s_rows[i], it == s_sel ? LV_OPA_COVER : LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_side(s_rows[i], LV_BORDER_SIDE_LEFT, 0);
        lv_obj_set_style_border_width(s_rows[i], it == s_sel ? 3 : 0, 0);
        lv_obj_set_style_border_color(s_rows[i], lv_color_hex(C_ACCENT), 0);
        if (it < s_net_count) {
            const ui_net_t *n = &s_nets[it];
            bool current = s_online && strcmp(n->ssid, s_cur_ssid) == 0;
            char name[48];
            snprintf(name, sizeof(name), "%s%s", current ? LV_SYMBOL_OK " " : "", n->ssid);
            lv_label_set_text(s_row_name[i], name);
            lv_obj_set_style_text_color(s_row_name[i], lv_color_hex(current ? C_ACCENT : C_TEXT), 0);
            lv_label_set_text(s_row_meta[i], n->enterprise ? "work" : !n->secure ? "open" : "");
            lv_obj_set_hidden(s_row_sig[i], false);
            uint32_t sig = n->rssi > -60 ? C_TEXT : n->rssi > -75 ? C_MUTED : C_FAINT;
            lv_obj_set_style_text_color(s_row_sig[i], lv_color_hex(sig), 0);
        } else {
            lv_label_set_text(s_row_name[i], it == s_net_count ? "Other network..." : LV_SYMBOL_REFRESH "  Scan again");
            lv_obj_set_style_text_color(s_row_name[i], lv_color_hex(C_MUTED), 0);
            lv_label_set_text(s_row_meta[i], "");
            lv_obj_set_hidden(s_row_sig[i], true);
        }
    }
}

static void render_entry(void)
{
    lv_label_set_text(s_title, s_other ? "Other network" : s_ssid);
    lv_obj_set_style_text_color(s_sub, lv_color_hex(C_MUTED), 0);
    lv_label_set_text(s_sub, s_enterprise ? "Work or school network" : s_other ? "Hidden network" : "Enter the password");
    bool last = s_focus == s_nfields - 1;
    lv_label_set_text(s_footer, last ? "Enter connect    Tab show    Esc back"
                                     : "Enter next    Tab show    Esc back");
    for (int i = 0; i < 2; i++) {
        bool on = i < s_nfields;
        lv_obj_set_hidden(s_cap[i], !on);
        lv_obj_set_hidden(s_box[i], !on);
        if (!on) {
            continue;
        }
        field_t f = s_fields[i];
        lv_label_set_text(s_cap[i], f == F_SSID ? "Network name" : f == F_USER ? "Username" :
                                    s_other ? "Password (empty if open)" : "Password");
        size_t cap;
        const char *v = field_buf(f, &cap);
        char shown[64 * 3 + 4];
        size_t n = 0;
        if (f == F_PASS && !s_show_pass) {
            for (size_t k = 0; v[k] && n + 4 < sizeof(shown); k++) {
                memcpy(shown + n, LV_SYMBOL_BULLET, 3);
                n += 3;
            }
            shown[n] = '\0';
        } else {
            n = (size_t)snprintf(shown, sizeof(shown), "%s", v);
        }
        if (i == s_focus && n + 2 < sizeof(shown)) {
            strcat(shown, "_");
        }
        // Long text scrolls: keep the end (where the caret is) visible.
        lv_label_set_text(s_val[i], shown);
        lv_point_t sz;
        lv_text_get_size(&sz, shown, &lv_font_montserrat_16, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        int32_t tw = sz.x;
        lv_obj_align(s_val[i], LV_ALIGN_LEFT_MID, tw > W - 48 - 28 ? 14 - (tw - (W - 48 - 28)) : 14, 0);
        lv_obj_set_width(s_val[i], tw > W - 48 - 28 ? tw : W - 48 - 28);
        lv_obj_set_style_border_color(s_box[i], lv_color_hex(i == s_focus ? C_ACCENT : C_FAINT), 0);
    }
    lv_label_set_text(s_err_lbl, s_err);
    lv_obj_set_pos(s_err_lbl, 0, s_nfields * 84 + 4);
}

static void render_connecting(void)
{
    lv_label_set_text(s_title, s_ssid);
    lv_label_set_text(s_sub, "");
    lv_label_set_text(s_footer, s_shown_attempt == UI_ATTEMPT_OK ? "" : "Esc close");
    if (s_shown_attempt == UI_ATTEMPT_OK) {
        lv_label_set_text(s_conn_state, LV_SYMBOL_OK "  Connected");
        lv_obj_set_style_text_color(s_conn_state, lv_color_hex(C_ACCENT), 0);
        lv_label_set_text(s_conn_detail, "Saved. Ad blocking is on for this network.");
    } else {
        lv_label_set_text(s_conn_state, "Connecting...");
        lv_obj_set_style_text_color(s_conn_state, lv_color_hex(C_WARN), 0);
        lv_label_set_text(s_conn_detail, "Your devices stay on the PocketHole Wi-Fi.\n"
                                         "If this doesn't work, PocketHole goes back\nto the network it had.");
    }
}

static void render(void)
{
    lv_obj_set_hidden(s_root, s_view == V_CLOSED);
    lv_obj_set_hidden(s_list, s_view != V_LIST);
    lv_obj_set_hidden(s_entry, s_view != V_ENTRY);
    lv_obj_set_hidden(s_conn, s_view != V_CONNECTING);
    switch (s_view) {
    case V_LIST:       render_list(); break;
    case V_ENTRY:      render_entry(); break;
    case V_CONNECTING: render_connecting(); break;
    default: break;
    }
}

void ui_wifi_update(const ui_model_t *m)
{
    if (!s_synced) {
        s_sent = m->connect_seq;
        s_synced = true;
    }
    snprintf(s_cur_ssid, sizeof(s_cur_ssid), "%s", m->ssid);
    s_online = m->uplink == UI_UPLINK_ONLINE;

    if (m->scan_gen != s_scan_gen || m->scan_state != UI_SCAN_RUNNING) {
        if (m->scan_gen != s_scan_gen) {
            // Keep the cursor on the same network if it's still there.
            char sel[33] = "";
            if (s_sel < s_net_count) {
                snprintf(sel, sizeof(sel), "%s", s_nets[s_sel].ssid);
            }
            s_net_count = m->net_count < UI_NETS_MAX ? m->net_count : UI_NETS_MAX;
            memcpy(s_nets, m->nets, sizeof(s_nets));
            s_scan_gen = m->scan_gen;
            for (int i = 0; i < s_net_count; i++) {
                if (sel[0] && strcmp(sel, s_nets[i].ssid) == 0) {
                    s_sel = i;
                }
            }
        }
        s_scan_state = m->scan_state;
    }

    if (m->keyboard && !s_keyboard) {
        open_picker();
    } else if (!m->keyboard && s_keyboard) {
        close_picker();
    }
    s_keyboard = m->keyboard;

    if (s_view == V_CONNECTING && m->connect_seq >= s_sent) {
        if (m->attempt == UI_ATTEMPT_OK && s_shown_attempt != UI_ATTEMPT_OK) {
            s_shown_attempt = UI_ATTEMPT_OK;
            s_done_at = lv_tick_get();
            memset(s_pass, 0, sizeof(s_pass));
        } else if (m->attempt == UI_ATTEMPT_FAILED) {
            // Back to the form with what was typed, and why it failed.
            s_view = V_ENTRY;
            snprintf(s_err, sizeof(s_err), "%s", m->attempt_error[0] ? m->attempt_error : "Couldn't connect");
            if (s_nfields == 0) {  // open network: nothing to edit, show the list
                s_view = V_LIST;
            }
        }
    }
    if (s_view == V_CONNECTING && s_done_at && lv_tick_elaps(s_done_at) >= DONE_MS) {
        close_picker();
    }
    render();
}
