#include "portal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blocklist_store.h"
#include "bypass_guard.h"
#include "classifier.h"
#include "creds_store.h"
#include "dns_proxy.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "webutil.h"
#include "wifi_bridge.h"

static const char *TAG = "portal";

#define SCAN_MAX      20
#define FORM_MAX      256
#define STATUS_JSON_MAX 1536  // worst case: 2 fully-escaped SSIDs + error + stats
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
             "\"us\":%lu}}",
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
             (unsigned long)ds.ai_flagged, (unsigned long)ai.scored, (unsigned long)ai.last_us);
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
    char ssid[CREDS_SSID_MAX + 1];
    char pass[CREDS_PASS_MAX + 1];
    if (read_body(req, form, sizeof(form)) < 0) {
        return send_result(req, false, "Bad request");
    }
    if (!form_get_field(form, "ssid", ssid, sizeof(ssid)) || ssid[0] == '\0') {
        return send_result(req, false, "Network name is missing or longer than 32 bytes");
    }
    if (!form_get_field(form, "password", pass, sizeof(pass))) {
        pass[0] = '\0';
    }
    size_t plen = strlen(pass);
    if (plen > 0 && plen < 8) {
        return send_result(req, false, "Wi-Fi passwords are at least 8 characters");
    }
    esp_err_t err = wifi_bridge_try_connect(ssid, pass);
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
    cfg.max_uri_handlers = 8;

    httpd_handle_t server;
    esp_err_t err = httpd_start(&server, &cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed: %s", esp_err_to_name(err));
        return err;
    }

    const httpd_uri_t routes[] = {
        {.uri = "/", .method = HTTP_GET, .handler = handle_index},
        {.uri = "/api/status", .method = HTTP_GET, .handler = handle_status},
        {.uri = "/api/scan", .method = HTTP_GET, .handler = handle_scan},
        {.uri = "/api/connect", .method = HTTP_POST, .handler = handle_connect},
        {.uri = "/api/forget", .method = HTTP_POST, .handler = handle_forget},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        httpd_register_uri_handler(server, &routes[i]);
    }
    httpd_register_err_handler(server, HTTPD_404_NOT_FOUND, handle_not_found);

    ESP_LOGI(TAG, "setup portal at %s", s_portal_url);
    return ESP_OK;
}
