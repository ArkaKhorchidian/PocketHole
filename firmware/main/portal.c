#include "portal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "auth.h"
#include "auth_core.h"
#include "blocklist_store.h"
#include "bypass_guard.h"
#include "classifier.h"
#include "controls.h"
#include "updater.h"
#include "uplink_probe.h"
#include "dot_client.h"
#include "devstats.h"
#include "esp_heap_caps.h"
#include "creds_store.h"
#include "dns_proxy.h"
#include "esp_http_server.h"
#include "lwip/sockets.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "webutil.h"
#include "wifi_bridge.h"

static const char *TAG = "portal";

#ifdef CONFIG_POCKETHOLE_DOT_HOST
#define DOT_HOST CONFIG_POCKETHOLE_DOT_HOST
#else
#define DOT_HOST ""
#endif

#define SCAN_MAX      20
#define FORM_MAX      768  // enterprise sign-in: ssid + user + password + identity + domain
#define STATUS_JSON_MAX 3072  // worst case: 2 fully-escaped SSIDs + error + stats
#define SSID_JSON_MAX (CREDS_SSID_MAX * 6 + 1)  // worst case: every byte \uXXXX

extern const char portal_html_start[] asm("_binary_portal_html_start");
extern const char portal_html_end[] asm("_binary_portal_html_end");

static char s_portal_url[32];
static esp_timer_handle_t s_restart_timer;

static void set_no_cache(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
}

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    httpd_resp_set_type(req, "application/json");
    set_no_cache(req);
    return httpd_resp_sendstr(req, json);
}

static esp_err_t send_result(httpd_req_t *req, bool ok, const char *error)
{
    char esc[128];
    char body[160];
    json_escape(error ? error : "", error ? strlen(error) : 0, esc, sizeof(esc));
    snprintf(body, sizeof(body), "{\"ok\":%s,\"error\":\"%s\"}", ok ? "true" : "false", esc);
    if (!ok) {
        httpd_resp_set_status(req, "400 Bad Request");
    }
    return send_json(req, body);
}

static esp_err_t handle_index(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    set_no_cache(req);
    // EMBED_TXTFILES appends a NUL terminator; don't send it.
    return httpd_resp_send(req, portal_html_start, portal_html_end - portal_html_start - 1);
}

static const char *attempt_name(wifi_attempt_t a)
{
    switch (a) {
    case ATTEMPT_PENDING: return "pending";
    case ATTEMPT_OK:      return "ok";
    case ATTEMPT_FAILED:  return "failed";
    default:              return "none";
    }
}

static esp_err_t handle_status(httpd_req_t *req)
{
    wifi_bridge_status_t st;
    dns_proxy_stats_t ds;
    blocklist_info_t bl;
    blocklist_get_info(&bl);
    bypass_stats_t bs;
    bypass_guard_get_stats(&bs);
    classifier_info_t ai;
    classifier_get_info(&ai);
    updater_status_t up;
    updater_get_status(&up);
    char up_result[sizeof(up.result) * 2];
    json_escape(up.result, strlen(up.result), up_result, sizeof(up_result));
    char portal_url[200], portal_esc[400];
    uplink_probe_portal_url(portal_url, sizeof(portal_url));
    json_escape(portal_url, strlen(portal_url), portal_esc, sizeof(portal_esc));
    esp_ip4_addr_t dns_ip;
    dns_upstream_reason_t dns_reason;
    dns_proxy_upstream(&dns_ip.addr, &dns_reason);
    static const char *const dns_reasons[] = {"primary", "signin", "fallback", "encrypted"};
    dot_status_t dot;
    dot_client_get_status(&dot);
    wifi_bridge_get_status(&st);
    dns_proxy_get_stats(&ds);

    char ssid[SSID_JSON_MAX], try_ssid[SSID_JSON_MAX], err[128];
    json_escape(st.ssid, strlen(st.ssid), ssid, sizeof(ssid));
    json_escape(st.attempt_ssid, strlen(st.attempt_ssid), try_ssid, sizeof(try_ssid));
    json_escape(st.error, strlen(st.error), err, sizeof(err));

    char *body = malloc(STATUS_JSON_MAX);
    if (!body) {
        return httpd_resp_send_500(req);
    }
    snprintf(body, STATUS_JSON_MAX,
             "{\"configured\":%s,\"connected\":%s,\"ssid\":\"%s\",\"ip\":\"" IPSTR "\","
             "\"rssi\":%d,\"captive\":%s,\"attempt\":\"%s\",\"attempt_ssid\":\"%s\","
             "\"error\":\"%s\",\"queries\":%lu,\"blocked\":%lu,\"uptime\":%lld,"
             "\"list\":{\"count\":%lu,\"flash\":%s,\"built\":%lu,\"serial\":%lu,"
             "\"bloom_kb\":%lu},"
             "\"bypass\":{\"redirected\":%lu,\"dot\":%lu,\"doh_ip\":%lu,"
             "\"doh_name\":%lu,\"canary\":%lu},"
             "\"ai\":{\"ready\":%s,\"blocked\":%lu,\"flagged\":%lu,\"scored\":%lu,"
             "\"us\":%lu},\"paused_s\":%lu,\"clients\":%d,"
             "\"update\":{\"enabled\":%s,\"checking\":%s,\"ago\":%ld,\"result\":\"%s\","
             "\"fw\":\"%s\",\"fw_avail\":\"%s\",\"list\":%lu,\"list_avail\":%lu,"
             "\"model\":%lu,\"model_avail\":%lu},"
             "\"upstream\":{\"state\":\"%s\",\"portal\":\"%s\",\"dns\":\"" IPSTR "\","
             "\"dns_reason\":\"%s\",\"enterprise\":%s},"
             "\"dot\":{\"state\":\"%s\",\"host\":\"%s\",\"answers\":%lu,\"retry_in\":%lu}}",
             st.configured ? "true" : "false", st.connected ? "true" : "false", ssid,
             IP2STR(&st.ip), st.rssi, st.captive ? "true" : "false",
             attempt_name(st.attempt), try_ssid, err,
             (unsigned long)ds.queries, (unsigned long)ds.blocked,
             (long long)(esp_timer_get_time() / 1000000),
             (unsigned long)bl.count, bl.from_flash ? "true" : "false",
             (unsigned long)bl.built_at, (unsigned long)bl.serial,
             (unsigned long)(bl.bloom_bytes / 1024),
             (unsigned long)bs.dns_redirected, (unsigned long)(bs.dot_rejected + bs.dns_tcp_rejected),
             (unsigned long)bs.doh_rejected, (unsigned long)ds.doh_names,
             (unsigned long)ds.canary,
             ai.ready ? "true" : "false", (unsigned long)ds.ai_blocked,
             (unsigned long)ds.ai_flagged, (unsigned long)ai.scored, (unsigned long)ai.last_us,
             (unsigned long)controls_pause_remaining_s(), st.clients,
             up.enabled ? "true" : "false", up.checking ? "true" : "false",
             up.last_check_s ? (long)(esp_timer_get_time() / 1000000 - up.last_check_s) : -1L,
             up_result, up.fw_running, up.fw_available, (unsigned long)bl.serial,
             (unsigned long)up.list_available, (unsigned long)ai.serial,
             (unsigned long)up.model_available,
             uplink_state_name(uplink_probe_state()), portal_esc, IP2STR(&dns_ip),
             dns_reasons[dns_reason < 4 ? dns_reason : 0], st.enterprise ? "true" : "false",
             dot_state_name(dot.state), DOT_HOST, (unsigned long)dot.answers,
             (unsigned long)dot.retry_in_s);
    esp_err_t r = send_json(req, body);
    free(body);
    return r;
}

static esp_err_t handle_scan(httpd_req_t *req)
{
    wifi_ap_record_t *aps = calloc(SCAN_MAX, sizeof(*aps));
    // ~ per entry: SSID (escaped) + rssi/secure fields
    size_t cap = 32 + SCAN_MAX * (SSID_JSON_MAX + 48);
    char *body = malloc(cap);
    if (!aps || !body) {
        free(aps);
        free(body);
        return httpd_resp_send_500(req);
    }
    int n = wifi_bridge_scan(aps, SCAN_MAX);
    if (n < 0) {
        free(aps);
        free(body);
        return send_result(req, false, "Scan failed, try again");
    }

    size_t len = (size_t)snprintf(body, cap, "{\"ok\":true,\"networks\":[");
    for (int i = 0; i < n; i++) {
        char ssid[SSID_JSON_MAX];
        json_escape((const char *)aps[i].ssid, strnlen((const char *)aps[i].ssid, 32),
                    ssid, sizeof(ssid));
        bool enterprise = aps[i].authmode == WIFI_AUTH_WPA2_ENTERPRISE ||
                          aps[i].authmode == WIFI_AUTH_WPA3_ENTERPRISE ||
                          aps[i].authmode == WIFI_AUTH_WPA2_WPA3_ENTERPRISE;
        len += (size_t)snprintf(body + len, cap - len,
                                "%s{\"ssid\":\"%s\",\"rssi\":%d,\"secure\":%s,\"enterprise\":%s}",
                                i ? "," : "", ssid, aps[i].rssi,
                                aps[i].authmode == WIFI_AUTH_OPEN ? "false" : "true",
                                enterprise ? "true" : "false");
    }
    snprintf(body + len, cap - len, "]}");
    esp_err_t r = send_json(req, body);
    free(aps);
    free(body);
    return r;
}

static int read_body(httpd_req_t *req, char *buf, size_t sz)
{
    if (req->content_len >= sz) {
        return -1;
    }
    size_t got = 0;
    while (got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    buf[got] = '\0';
    return (int)got;
}

static esp_err_t handle_connect(httpd_req_t *req)
{
    char form[FORM_MAX];
    static wifi_creds_t cr;  // httpd runs one request at a time
    memset(&cr, 0, sizeof(cr));
    if (read_body(req, form, sizeof(form)) < 0) {
        return send_result(req, false, "Bad request");
    }
    if (!form_get_field(form, "ssid", cr.ssid, sizeof(cr.ssid)) || cr.ssid[0] == '\0') {
        return send_result(req, false, "Network name is missing or longer than 32 bytes");
    }
    if (!form_get_field(form, "password", cr.pass, sizeof(cr.pass))) {
        cr.pass[0] = '\0';
    }
    char flag[4] = "";
    form_get_field(form, "enterprise", flag, sizeof(flag));
    cr.enterprise = flag[0] == '1';
    if (cr.enterprise) {
        if (!form_get_field(form, "username", cr.eap_user, sizeof(cr.eap_user)) || !cr.eap_user[0]) {
            return send_result(req, false, "Enter your username");
        }
        if (!cr.pass[0]) {
            return send_result(req, false, "Enter your password");
        }
        form_get_field(form, "identity", cr.eap_identity, sizeof(cr.eap_identity));
        form_get_field(form, "domain", cr.eap_domain, sizeof(cr.eap_domain));
        flag[0] = '\0';
        form_get_field(form, "noverify", flag, sizeof(flag));
        cr.eap_no_verify = flag[0] == '1';
    } else {
        size_t plen = strlen(cr.pass);
        if (plen > 0 && plen < 8) {
            return send_result(req, false, "Wi-Fi passwords are at least 8 characters");
        }
    }
    esp_err_t err = wifi_bridge_try_connect(&cr);
    if (err == ESP_ERR_INVALID_STATE) {
        return send_result(req, false, "Already connecting, please wait");
    }
    if (err != ESP_OK) {
        return send_result(req, false, "Invalid network name or password");
    }
    return send_result(req, true, NULL);
}

static void do_restart(void *arg)
{
    esp_restart();
}

static esp_err_t handle_forget(httpd_req_t *req)
{
    creds_erase();
    send_result(req, true, NULL);
    // Give the response time to leave before rebooting into setup mode.
    esp_timer_start_once(s_restart_timer, 500 * 1000);
    return ESP_OK;
}

// ---- dashboard API ---------------------------------------------------------

// Streams JSON in chunks, so large lists need no big buffer.
typedef struct {
    httpd_req_t *req;
    size_t n;
    char buf[512];
} jw_t;

static void jw_flush(jw_t *w)
{
    if (w->n) {
        httpd_resp_send_chunk(w->req, w->buf, (ssize_t)w->n);
        w->n = 0;
    }
}

static void jw_raw(jw_t *w, const char *s)
{
    size_t len = strlen(s);
    if (w->n + len > sizeof(w->buf)) {
        jw_flush(w);
    }
    if (len > sizeof(w->buf)) {
        httpd_resp_send_chunk(w->req, s, (ssize_t)len);
        return;
    }
    memcpy(w->buf + w->n, s, len);
    w->n += len;
}

static void jw_fmt(jw_t *w, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void jw_fmt(jw_t *w, const char *fmt, ...)
{
    char tmp[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    jw_raw(w, tmp);
}

// "string" with JSON escaping.
static void jw_str(jw_t *w, const char *s)
{
    char esc[DEVSTATS_NAME_LEN * 6 + 3];
    esc[0] = '"';
    json_escape(s, strlen(s), esc + 1, sizeof(esc) - 2);
    strcat(esc, "\"");
    jw_raw(w, esc);
}

static void jw_begin(jw_t *w, httpd_req_t *req)
{
    w->req = req;
    w->n = 0;
    httpd_resp_set_type(req, "application/json");
    set_no_cache(req);
}

static esp_err_t jw_end(jw_t *w)
{
    jw_flush(w);
    return httpd_resp_send_chunk(w->req, NULL, 0);
}

static void jw_top(jw_t *w, devstats_top_t *top, int k)
{
    int n = devstats_sort_top(top, k);
    jw_raw(w, "[");
    for (int i = 0; i < n; i++) {
        jw_raw(w, i ? ",{\"d\":" : "{\"d\":");
        jw_str(w, top[i].name);
        jw_fmt(w, ",\"n\":%lu}", (unsigned long)top[i].count);
    }
    jw_raw(w, "]");
}

static void ip_str(uint32_t ip, char out[16])
{
    const uint8_t *b = (const uint8_t *)&ip;
    snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static devstats_t *snapshot(void)
{
    devstats_t *s = heap_caps_malloc(sizeof(*s), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s) {
        s = malloc(sizeof(*s));
    }
    if (s) {
        dns_proxy_devstats_snapshot(s);
    }
    return s;
}

// Devices seen by the DNS proxy, joined with the AP's station list (MACs)
// via the DHCP leases, and the nicknames saved in NVS.
static esp_err_t handle_devices(httpd_req_t *req)
{
    devstats_t *s = snapshot();
    if (!s) {
        return httpd_resp_send_500(req);
    }
    wifi_sta_list_t stas = {0};
    esp_wifi_ap_get_sta_list(&stas);
    esp_netif_pair_mac_ip_t pairs[ESP_WIFI_MAX_CONN_NUM];
    int np = stas.num < ESP_WIFI_MAX_CONN_NUM ? stas.num : ESP_WIFI_MAX_CONN_NUM;
    for (int i = 0; i < np; i++) {
        memcpy(pairs[i].mac, stas.sta[i].mac, 6);
        pairs[i].ip.addr = 0;
    }
    if (np) {
        esp_netif_dhcps_get_clients_by_mac(wifi_bridge_ap_netif(), np, pairs);
    }
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000000);

    jw_t w;
    jw_begin(&w, req);
    jw_raw(&w, "{\"now\":");
    jw_fmt(&w, "%lu,\"devices\":[", (unsigned long)now);
    bool first = true;
    bool listed[ESP_WIFI_MAX_CONN_NUM] = {0};
    for (int i = 0; i < DEVSTATS_MAX_DEVICES; i++) {
        devstats_device_t *d = &s->dev[i];
        if (!d->used) {
            continue;
        }
        const uint8_t *mac = NULL;
        int8_t rssi = 0;
        for (int j = 0; j < np; j++) {
            if (pairs[j].ip.addr == d->ip) {
                mac = pairs[j].mac;
                rssi = stas.sta[j].rssi;
                listed[j] = true;
            }
        }
        char ip[16], macs[18] = "", name[CONTROLS_DEVICE_NAME_LEN] = "";
        ip_str(d->ip, ip);
        if (mac) {
            snprintf(macs, sizeof(macs), MACSTR, MAC2STR(mac));
            controls_get_device_name(mac, name, sizeof(name));
        }
        jw_raw(&w, first ? "{\"ip\":\"" : ",{\"ip\":\"");
        first = false;
        jw_raw(&w, ip);
        jw_fmt(&w, "\",\"mac\":\"%s\",\"online\":%s,\"rssi\":%d,\"name\":", macs,
               mac ? "true" : "false", rssi);
        jw_str(&w, name);
        jw_fmt(&w, ",\"queries\":%lu,\"blocked\":%lu,\"first\":%lu,\"last\":%lu,\"top\":",
               (unsigned long)d->queries, (unsigned long)d->blocked,
               (unsigned long)d->first_seen_s, (unsigned long)d->last_seen_s);
        jw_top(&w, d->top, DEVSTATS_DEVICE_TOP);
        jw_raw(&w, "}");
    }
    // Connected devices that haven't looked anything up yet.
    for (int j = 0; j < np; j++) {
        if (listed[j]) {
            continue;
        }
        char ip[16], macs[18], name[CONTROLS_DEVICE_NAME_LEN] = "";
        ip_str(pairs[j].ip.addr, ip);
        snprintf(macs, sizeof(macs), MACSTR, MAC2STR(pairs[j].mac));
        controls_get_device_name(pairs[j].mac, name, sizeof(name));
        jw_fmt(&w, "%s{\"ip\":\"%s\",\"mac\":\"%s\",\"online\":true,\"rssi\":%d,\"name\":",
               first ? "" : ",", pairs[j].ip.addr ? ip : "", macs, stas.sta[j].rssi);
        first = false;
        jw_str(&w, name);
        jw_raw(&w, ",\"queries\":0,\"blocked\":0,\"first\":0,\"last\":0,\"top\":[]}");
    }
    jw_raw(&w, "]}");
    free(s);
    return jw_end(&w);
}

// Most-blocked domains overall plus the live "recently blocked" list.
static esp_err_t handle_top(httpd_req_t *req)
{
    devstats_t *s = snapshot();
    if (!s) {
        return httpd_resp_send_500(req);
    }
    static char recent[DNS_RECENT_MAX][DNS_RECENT_NAME_LEN];
    uint8_t kinds[DNS_RECENT_MAX];
    int nr = dns_proxy_recent_blocked(recent, kinds, DNS_RECENT_MAX);

    jw_t w;
    jw_begin(&w, req);
    jw_raw(&w, "{\"top\":");
    jw_top(&w, s->global, DEVSTATS_GLOBAL_TOP);
    jw_raw(&w, ",\"recent\":[");
    static const char *const kind_names[] = {"list", "ai_block", "ai_flag"};
    for (int i = 0; i < nr; i++) {
        jw_raw(&w, i ? ",{\"d\":" : "{\"d\":");
        jw_str(&w, recent[i]);
        jw_fmt(&w, ",\"kind\":\"%s\"}", kind_names[kinds[i] < 3 ? kinds[i] : 0]);
    }
    jw_raw(&w, "]}");
    free(s);
    return jw_end(&w);
}

static esp_err_t handle_allow_get(httpd_req_t *req)
{
    static char list[CONTROLS_ALLOW_MAX][CONTROLS_DOMAIN_LEN];
    int n = controls_allow_list(list, CONTROLS_ALLOW_MAX);
    jw_t w;
    jw_begin(&w, req);
    jw_fmt(&w, "{\"max\":%d,\"domains\":[", CONTROLS_ALLOW_MAX);
    for (int i = 0; i < n; i++) {
        if (i) {
            jw_raw(&w, ",");
        }
        jw_str(&w, list[i]);
    }
    jw_raw(&w, "]}");
    return jw_end(&w);
}

// POST action=add|remove&domain=...
static esp_err_t handle_allow_post(httpd_req_t *req)
{
    char form[FORM_MAX], action[8], domain[160], clean[CONTROLS_DOMAIN_LEN] = "";
    if (read_body(req, form, sizeof(form)) < 0 ||
        !form_get_field(form, "action", action, sizeof(action)) ||
        !form_get_field(form, "domain", domain, sizeof(domain))) {
        return send_result(req, false, "Bad request");
    }
    esp_err_t err;
    if (strcmp(action, "add") == 0) {
        err = controls_allow_add(domain, clean);
    } else if (strcmp(action, "remove") == 0) {
        err = controls_allow_remove(domain);
    } else {
        return send_result(req, false, "Unknown action");
    }
    if (err == ESP_ERR_INVALID_ARG) {
        return send_result(req, false, "That doesn't look like a domain");
    }
    if (err == ESP_ERR_NO_MEM) {
        return send_result(req, false, "Allow-list is full");
    }
    if (err == ESP_ERR_NOT_FOUND) {
        return send_result(req, false, "Not on the allow-list");
    }
    return send_result(req, err == ESP_OK, err == ESP_OK ? NULL : "Couldn't save");
}

static esp_err_t handle_recheck(httpd_req_t *req)
{
    uplink_probe_recheck();
    return send_result(req, true, NULL);
}

static esp_err_t handle_update(httpd_req_t *req)
{
    updater_check_now();
    return send_result(req, true, NULL);
}

// POST minutes=N (0 resumes)
static esp_err_t handle_pause(httpd_req_t *req)
{
    char form[FORM_MAX], minutes[8];
    if (read_body(req, form, sizeof(form)) < 0 ||
        !form_get_field(form, "minutes", minutes, sizeof(minutes))) {
        return send_result(req, false, "Bad request");
    }
    long m = strtol(minutes, NULL, 10);
    if (m < 0 || m > 24 * 60) {
        return send_result(req, false, "Pause for 0 to 1440 minutes");
    }
    controls_pause((uint32_t)m);
    return send_result(req, true, NULL);
}

static bool parse_mac(const char *s, uint8_t mac[6])
{
    unsigned v[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        mac[i] = (uint8_t)v[i];
    }
    return true;
}

// POST mac=aa:bb:..&name=...
static esp_err_t handle_device_name(httpd_req_t *req)
{
    char form[FORM_MAX], macs[24], name[CONTROLS_DEVICE_NAME_LEN];
    uint8_t mac[6];
    if (read_body(req, form, sizeof(form)) < 0 ||
        !form_get_field(form, "mac", macs, sizeof(macs)) || !parse_mac(macs, mac)) {
        return send_result(req, false, "Bad request");
    }
    if (!form_get_field(form, "name", name, sizeof(name))) {
        return send_result(req, false, "Name is too long");
    }
    esp_err_t err = controls_set_device_name(mac, name);
    return send_result(req, err == ESP_OK, err == ESP_OK ? NULL : "Couldn't save");
}

// ---- access control ----------------------------------------------------------

static uint32_t peer_ip(httpd_req_t *req)
{
    struct sockaddr_in6 a;  // lwIP may hand back an IPv4-mapped address
    socklen_t len = sizeof(a);
    int fd = httpd_req_to_sockfd(req);
    if (getpeername(fd, (struct sockaddr *)&a, &len) != 0) {
        return 0;
    }
    if (a.sin6_family == AF_INET) {
        return ((struct sockaddr_in *)&a)->sin_addr.s_addr;
    }
    return a.sin6_addr.un.u32_addr[3];
}

static bool header(httpd_req_t *req, const char *name, char *out, size_t sz)
{
    size_t n = httpd_req_get_hdr_value_len(req, name);
    if (n == 0 || n >= sz) {
        out[0] = '\0';
        return false;
    }
    return httpd_req_get_hdr_value_str(req, name, out, sz) == ESP_OK;
}

static esp_err_t refuse(httpd_req_t *req, const char *status, const char *body)
{
    httpd_resp_set_status(req, status);
    return send_json(req, body);
}

// Every API request: addressed to us by IP (a page on another site that
// re-points its own name at 192.168.44.1, "DNS rebinding", can't call us),
// POSTs carry X-PocketHole (a cross-site <form> can't add it), and once a PIN
// is set, a session cookie.
static bool gate(httpd_req_t *req, bool open)
{
    char host[48], ip[20];
    uint32_t ap = wifi_bridge_ap_ip();
    const uint8_t *b = (const uint8_t *)&ap;
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    size_t iplen = strlen(ip);
    if (!header(req, "Host", host, sizeof(host)) || strncmp(host, ip, iplen) != 0 ||
        (host[iplen] != '\0' && strcmp(host + iplen, ":80") != 0)) {
        refuse(req, "403 Forbidden", "{\"ok\":false,\"error\":\"Open the dashboard at its IP address\"}");
        return false;
    }
    char xph[8];
    if (req->method == HTTP_POST && !header(req, "X-PocketHole", xph, sizeof(xph))) {
        refuse(req, "403 Forbidden", "{\"ok\":false,\"error\":\"Missing X-PocketHole header\"}");
        return false;
    }
    if (!open) {
        char cookie[256];
        header(req, "Cookie", cookie, sizeof(cookie));
        if (!auth_session_ok(cookie)) {
            refuse(req, "401 Unauthorized", "{\"ok\":false,\"error\":\"locked\",\"locked\":true}");
            return false;
        }
    }
    return true;
}

typedef struct {
    esp_err_t (*fn)(httpd_req_t *req);
    bool open;  // reachable without a session (only the sign-in itself)
} api_route_t;

static esp_err_t gated(httpd_req_t *req)
{
    const api_route_t *r = req->user_ctx;
    return gate(req, r->open) ? r->fn(req) : ESP_OK;
}

static void set_session_cookie(httpd_req_t *req, const char *token)
{
    static char cookie[128];  // must outlive the response send
    snprintf(cookie, sizeof(cookie), AUTH_COOKIE "=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000",
             token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
}

static esp_err_t handle_auth_state(httpd_req_t *req)
{
    char cookie[256];
    header(req, "Cookie", cookie, sizeof(cookie));
    char body[64];
    snprintf(body, sizeof(body), "{\"pin\":%s,\"authed\":%s}", auth_pin_set() ? "true" : "false",
             auth_session_ok(cookie) ? "true" : "false");
    return send_json(req, body);
}

// POST pin=1234
static esp_err_t handle_login(httpd_req_t *req)
{
    char form[FORM_MAX], pin[16], token[AUTH_TOKEN_HEX + 1];
    if (read_body(req, form, sizeof(form)) < 0 || !form_get_field(form, "pin", pin, sizeof(pin))) {
        return send_result(req, false, "Enter the PIN");
    }
    uint32_t wait = 0;
    switch (auth_login(peer_ip(req), pin, token, &wait)) {
    case AUTH_OK:
        set_session_cookie(req, token);
        return send_result(req, true, NULL);
    case AUTH_LOCKED: {
        char body[120];
        snprintf(body, sizeof(body),
                 "{\"ok\":false,\"error\":\"Too many wrong PINs. Try again in %lu s.\",\"wait\":%lu}",
                 (unsigned long)wait, (unsigned long)wait);
        return refuse(req, "429 Too Many Requests", body);
    }
    case AUTH_NO_PIN:
        return send_result(req, true, NULL);
    default:
        return send_result(req, false, "Wrong PIN");
    }
}

// POST all=1 signs out every device
static esp_err_t handle_logout(httpd_req_t *req)
{
    char form[FORM_MAX], all[4] = "", cookie[256];
    if (read_body(req, form, sizeof(form)) >= 0) {
        form_get_field(form, "all", all, sizeof(all));
    }
    header(req, "Cookie", cookie, sizeof(cookie));
    if (all[0] == '1') {
        auth_logout_all();
    } else {
        auth_logout(cookie);
    }
    httpd_resp_set_hdr(req, "Set-Cookie", AUTH_COOKIE "=; Path=/; Max-Age=0");
    return send_result(req, true, NULL);
}

// POST action=set&pin=1234  |  action=remove   (needs a session once a PIN exists)
static esp_err_t handle_pin(httpd_req_t *req)
{
    char form[FORM_MAX], action[8], pin[16], token[AUTH_TOKEN_HEX + 1];
    if (read_body(req, form, sizeof(form)) < 0 || !form_get_field(form, "action", action, sizeof(action))) {
        return send_result(req, false, "Bad request");
    }
    if (strcmp(action, "remove") == 0) {
        auth_clear_pin();
        return send_result(req, true, NULL);
    }
    if (strcmp(action, "set") != 0 || !form_get_field(form, "pin", pin, sizeof(pin)) ||
        !auth_pin_valid(pin)) {
        return send_result(req, false, "A PIN is 4 to 8 digits");
    }
    if (auth_set_pin(pin, token) != ESP_OK) {
        return send_result(req, false, "Couldn't save the PIN");
    }
    set_session_cookie(req, token);  // this device stays signed in
    return send_result(req, true, NULL);
}

static esp_err_t handle_not_found(httpd_req_t *req, httpd_err_code_t code)
{
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", s_portal_url);
    set_no_cache(req);
    return httpd_resp_send(req, NULL, 0);
}

esp_err_t portal_start(void)
{
    uint32_t ip = wifi_bridge_ap_ip();
    const uint8_t *b = (const uint8_t *)&ip;
    snprintf(s_portal_url, sizeof(s_portal_url), "http://%u.%u.%u.%u/", b[0], b[1], b[2], b[3]);

    const esp_timer_create_args_t targs = {.callback = do_restart, .name = "restart"};
    ESP_ERROR_CHECK(esp_timer_create(&targs, &s_restart_timer));

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 8192;
    cfg.lru_purge_enable = true;   // captive checks open many short connections
    cfg.max_open_sockets = 6;
    cfg.max_uri_handlers = 24;

    httpd_handle_t server;
    esp_err_t err = httpd_start(&server, &cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed: %s", esp_err_to_name(err));
        return err;
    }

    httpd_uri_t index = {.uri = "/", .method = HTTP_GET, .handler = handle_index};
    httpd_register_uri_handler(server, &index);

    // Every API route goes through gate(); see above.
    static const struct {
        const char *uri;
        httpd_method_t method;
        api_route_t route;
    } api[] = {
        {"/api/auth", HTTP_GET, {handle_auth_state, true}},
        {"/api/login", HTTP_POST, {handle_login, true}},
        {"/api/logout", HTTP_POST, {handle_logout, false}},
        {"/api/pin", HTTP_POST, {handle_pin, false}},
        {"/api/status", HTTP_GET, {handle_status, false}},
        {"/api/scan", HTTP_GET, {handle_scan, false}},
        {"/api/connect", HTTP_POST, {handle_connect, false}},
        {"/api/forget", HTTP_POST, {handle_forget, false}},
        {"/api/devices", HTTP_GET, {handle_devices, false}},
        {"/api/top", HTTP_GET, {handle_top, false}},
        {"/api/allow", HTTP_GET, {handle_allow_get, false}},
        {"/api/allow", HTTP_POST, {handle_allow_post, false}},
        {"/api/pause", HTTP_POST, {handle_pause, false}},
        {"/api/device", HTTP_POST, {handle_device_name, false}},
        {"/api/update", HTTP_POST, {handle_update, false}},
        {"/api/recheck", HTTP_POST, {handle_recheck, false}},
    };
    for (size_t i = 0; i < sizeof(api) / sizeof(api[0]); i++) {
        httpd_uri_t u = {.uri = api[i].uri, .method = api[i].method, .handler = gated,
                         .user_ctx = (void *)&api[i].route};
        httpd_register_uri_handler(server, &u);
    }
    httpd_register_err_handler(server, HTTPD_404_NOT_FOUND, handle_not_found);

    ESP_LOGI(TAG, "setup portal at %s", s_portal_url);
    return ESP_OK;
}
