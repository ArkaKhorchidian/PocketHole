// SoftAP + station bridge with runtime-configurable upstream credentials.
//
// Station state is shared between the event loop task (Wi-Fi/IP events), the
// HTTP server task (portal requests) and the esp_timer task (attempt timeout),
// so it is guarded by s_lock. Wi-Fi driver calls are made outside the lock.

#include "wifi_bridge.h"

#include <stdlib.h>
#include <string.h>

#include "dhcpserver/dhcpserver.h"
#include "esp_eap_client.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/ip4_addr.h"
#include "lwip/lwip_napt.h"
#include "sdkconfig.h"

static const char *TAG = "bridge";

#define ATTEMPT_MAX_FAILURES 3
#define ATTEMPT_TIMEOUT_US   (30LL * 1000 * 1000)
#define CAPTIVE_GRACE_US     (20LL * 1000 * 1000)
#define SWITCH_SETTLE_MS     200

static esp_netif_t *s_ap;
static esp_netif_t *s_sta;
static uint32_t s_ap_ip;
static SemaphoreHandle_t s_lock;
static esp_timer_handle_t s_attempt_timer;

// Guarded by s_lock.
static bool s_configured;
static wifi_creds_t s_creds;    // the network in use / to fall back to
static bool s_connected;
static esp_ip4_addr_t s_ip;
static int64_t s_down_since;   // when the uplink was last lost (or boot)
static bool s_suppress;        // ignore disconnects we caused ourselves
static bool s_trial_cfg;       // station is configured with trial credentials
static wifi_attempt_t s_attempt;
static wifi_creds_t s_try;      // credentials being tried from the portal
static int s_try_failures;
static char s_error[64];

#define LOCK()   xSemaphoreTake(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_lock)

// 802.1X settings live in the supplicant, not in wifi_config_t.
static void apply_enterprise(const wifi_creds_t *cr)
{
    if (!cr->enterprise) {
        esp_wifi_sta_enterprise_disable();
        return;
    }
    const char *outer = cr->eap_identity[0] ? cr->eap_identity : cr->eap_user;
    esp_eap_client_set_identity((const unsigned char *)outer, (int)strlen(outer));
    esp_eap_client_set_username((const unsigned char *)cr->eap_user, (int)strlen(cr->eap_user));
    esp_eap_client_set_password((const unsigned char *)cr->pass, (int)strlen(cr->pass));
    // PEAP or TTLS with MSCHAPv2 inside, as eduroam and most campuses use.
    esp_eap_client_set_eap_methods(ESP_EAP_TYPE_PEAP | ESP_EAP_TYPE_TTLS);
    esp_eap_client_set_ttls_phase2_method(ESP_EAP_TTLS_PHASE2_MSCHAPV2);
    // Check the RADIUS server against the public CA bundle (and its name, if
    // given) so a fake access point can't collect the password. There is no
    // clock before we're online, so certificate dates can't be checked.
    esp_eap_client_use_default_cert_bundle(!cr->eap_no_verify);
    esp_eap_client_set_domain_name(!cr->eap_no_verify && cr->eap_domain[0] ? cr->eap_domain : NULL);
    esp_eap_client_set_disable_time_check(true);
    esp_wifi_sta_enterprise_enable();
}

static void apply_sta_config(const wifi_creds_t *cr)
{
    wifi_config_t c = {0};
    strlcpy((char *)c.sta.ssid, cr->ssid, sizeof(c.sta.ssid));
    if (!cr->enterprise) {
        strlcpy((char *)c.sta.password, cr->pass, sizeof(c.sta.password));
    }
    c.sta.threshold.authmode = cr->enterprise ? WIFI_AUTH_WPA2_ENTERPRISE
                               : cr->pass[0]  ? WIFI_AUTH_WPA_PSK
                                              : WIFI_AUTH_OPEN;
    apply_enterprise(cr);
    c.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    c.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    c.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &c);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "set STA config failed: %s", esp_err_to_name(err));
    }
}

// Disconnect (without our handler reconnecting), swap the station config and
// optionally start connecting with it.
static void switch_sta(const wifi_creds_t *cr, bool connect)
{
    LOCK();
    s_suppress = true;
    UNLOCK();
    esp_wifi_disconnect();
    vTaskDelay(pdMS_TO_TICKS(SWITCH_SETTLE_MS));  // let the disconnect event drain
    apply_sta_config(cr);
    LOCK();
    s_suppress = false;
    UNLOCK();
    if (connect) {
        esp_wifi_connect();
    }
}

static const char *describe_reason(uint8_t reason)
{
    switch (reason) {
    case WIFI_REASON_AUTH_FAIL:
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_MIC_FAILURE:
        return "Wrong password";
    case WIFI_REASON_NO_AP_FOUND:
        return "Network not found";
    case WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY:
    case WIFI_REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD:
        return "Unsupported security for this network";
    case WIFI_REASON_802_1X_AUTH_FAILED:
        return "Sign-in rejected: check username and password (or the server check)";
    case WIFI_REASON_NO_AP_FOUND_IN_RSSI_THRESHOLD:
        return "Signal too weak";
    default:
        return NULL;
    }
}

static void on_attempt_timeout(void *arg)
{
    bool revert = false;
    static wifi_creds_t prev;  // esp_timer task only
    LOCK();
    if (s_attempt == ATTEMPT_PENDING) {
        s_attempt = ATTEMPT_FAILED;
        strlcpy(s_error, "Timed out (no IP address from the network)", sizeof(s_error));
        s_trial_cfg = false;
        revert = true;
        prev = s_creds;
    }
    bool configured = s_configured;
    UNLOCK();
    if (revert) {
        ESP_LOGW(TAG, "attempt timed out; restoring previous network");
        switch_sta(&prev, configured);
    }
}

static void on_sta_disconnected(const wifi_event_sta_disconnected_t *e)
{
    bool reconnect;
    bool revert = false;
    static wifi_creds_t prev;  // event loop task only

    LOCK();
    if (s_connected) {
        s_down_since = esp_timer_get_time();
    }
    s_connected = false;
    if (s_suppress) {
        UNLOCK();
        return;
    }
    if (s_attempt == ATTEMPT_PENDING) {
        s_try_failures++;
        const char *why = describe_reason(e->reason);
        if (why) {
            strlcpy(s_error, why, sizeof(s_error));
        } else {
            snprintf(s_error, sizeof(s_error), "Could not connect (reason %d)", e->reason);
        }
        // A password the AP keeps rejecting won't start working; fail fast.
        bool hopeless = (e->reason == WIFI_REASON_AUTH_FAIL ||
                         e->reason == WIFI_REASON_802_1X_AUTH_FAILED) && s_try_failures >= 2;
        if (s_try_failures >= ATTEMPT_MAX_FAILURES || hopeless) {
            s_attempt = ATTEMPT_FAILED;
            esp_timer_stop(s_attempt_timer);
            ESP_LOGW(TAG, "giving up on '%s': %s", s_try.ssid, s_error);
        }
    }
    if (s_attempt != ATTEMPT_PENDING && s_trial_cfg) {
        // Station is idle right now, so the config can be swapped directly.
        s_trial_cfg = false;
        revert = true;
        prev = s_creds;
    }
    reconnect = s_attempt == ATTEMPT_PENDING || s_configured;
    UNLOCK();

    if (revert) {
        apply_sta_config(&prev);
    }
    if (reconnect) {
        ESP_LOGD(TAG, "uplink disconnected (reason %d), retrying", e->reason);
        esp_wifi_connect();
    }
}

static void on_got_ip(const ip_event_got_ip_t *e)
{
    bool save = false;
    static wifi_creds_t cur;  // event loop task only

    LOCK();
    s_connected = true;
    s_ip = e->ip_info.ip;
    s_down_since = 0;
    if (s_attempt == ATTEMPT_PENDING) {
        esp_timer_stop(s_attempt_timer);
        s_attempt = ATTEMPT_OK;
        s_error[0] = '\0';
        s_configured = true;
        s_trial_cfg = false;
        s_creds = s_try;
        save = true;
    }
    cur = s_creds;
    UNLOCK();

    ESP_LOGI(TAG, "uplink '%s' up, got " IPSTR " gw " IPSTR, cur.ssid,
             IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.gw));
    if (save) {
        creds_save(&cur);
    }
}

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        on_got_ip(data);
        return;
    }
    if (base != WIFI_EVENT) {
        return;
    }
    switch (id) {
    case WIFI_EVENT_STA_START: {
        LOCK();
        bool go = s_configured;
        UNLOCK();
        if (go) {
            esp_wifi_connect();
        }
        break;
    }
    case WIFI_EVENT_STA_DISCONNECTED:
        on_sta_disconnected(data);
        break;
    case WIFI_EVENT_AP_STACONNECTED: {
        wifi_event_ap_staconnected_t *e = data;
        ESP_LOGI(TAG, "client " MACSTR " joined (aid %d)", MAC2STR(e->mac), e->aid);
        break;
    }
    case WIFI_EVENT_AP_STADISCONNECTED: {
        wifi_event_ap_stadisconnected_t *e = data;
        ESP_LOGI(TAG, "client " MACSTR " left", MAC2STR(e->mac));
        break;
    }
    default:
        break;
    }
}

static esp_err_t configure_ap_ip_and_dhcp(void)
{
    esp_netif_ip_info_t ip = {0};
    ip.ip.addr = ipaddr_addr(CONFIG_POCKETHOLE_AP_IP);
    if (ip.ip.addr == IPADDR_NONE) {
        ESP_LOGE(TAG, "invalid AP IP '%s'", CONFIG_POCKETHOLE_AP_IP);
        return ESP_ERR_INVALID_ARG;
    }
    ip.gw.addr = ip.ip.addr;
    ip.netmask.addr = ipaddr_addr("255.255.255.0");
    s_ap_ip = ip.ip.addr;

    ESP_ERROR_CHECK(esp_netif_dhcps_stop(s_ap));
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_ap, &ip));

    // Advertise ourselves as the DNS server in DHCP offers.
    esp_netif_dns_info_t dns = {0};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = ip.ip.addr;
    ESP_ERROR_CHECK(esp_netif_set_dns_info(s_ap, ESP_NETIF_DNS_MAIN, &dns));
    dhcps_offer_t offer_dns = OFFER_DNS;
    ESP_ERROR_CHECK(esp_netif_dhcps_option(s_ap, ESP_NETIF_OP_SET,
                                           ESP_NETIF_DOMAIN_NAME_SERVER,
                                           &offer_dns, sizeof(offer_dns)));
    ESP_ERROR_CHECK(esp_netif_dhcps_start(s_ap));
    ESP_LOGI(TAG, "AP " IPSTR "/24, DHCP DNS -> " IPSTR, IP2STR(&ip.ip), IP2STR(&ip.ip));
    return ESP_OK;
}

esp_err_t wifi_bridge_start(const wifi_creds_t *creds)
{
    s_lock = xSemaphoreCreateMutex();
    const esp_timer_create_args_t targs = {.callback = on_attempt_timeout, .name = "wifi_try"};
    ESP_ERROR_CHECK(esp_timer_create(&targs, &s_attempt_timer));

    s_configured = creds && creds->ssid[0];
    if (s_configured) {
        s_creds = *creds;
    }
    s_down_since = esp_timer_get_time();

    s_ap = esp_netif_create_default_wifi_ap();
    s_sta = esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));  // we own persistence
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_wifi_event, NULL));

    wifi_config_t ap_cfg = {
        .ap = {
            .max_connection = CONFIG_POCKETHOLE_AP_MAX_CONN,
            .authmode = WIFI_AUTH_WPA2_PSK,
            .pmf_cfg = {.required = false},
        },
    };
    strlcpy((char *)ap_cfg.ap.ssid, CONFIG_POCKETHOLE_AP_SSID, sizeof(ap_cfg.ap.ssid));
    ap_cfg.ap.ssid_len = strlen(CONFIG_POCKETHOLE_AP_SSID);
    strlcpy((char *)ap_cfg.ap.password, CONFIG_POCKETHOLE_AP_PASS, sizeof(ap_cfg.ap.password));
    if (strlen(CONFIG_POCKETHOLE_AP_PASS) == 0) {
        ap_cfg.ap.authmode = WIFI_AUTH_OPEN;
    } else if (strlen(CONFIG_POCKETHOLE_AP_PASS) < 8) {
        ESP_LOGE(TAG, "AP password must be at least 8 characters");
        return ESP_ERR_INVALID_ARG;
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    apply_sta_config(&s_creds);  // empty when unconfigured

    esp_err_t err = configure_ap_ip_and_dhcp();
    if (err != ESP_OK) {
        return err;
    }

    ESP_ERROR_CHECK(esp_wifi_start());

    // Route AP clients' traffic out through the station interface.
    ESP_ERROR_CHECK(esp_netif_napt_enable(s_ap));

    if (s_configured) {
        ESP_LOGI(TAG, "AP '%s' up; joining upstream '%s'%s", CONFIG_POCKETHOLE_AP_SSID,
                 s_creds.ssid, s_creds.enterprise ? " (enterprise)" : "");
    } else {
        ESP_LOGW(TAG, "AP '%s' up; no upstream network yet, setup portal at http://%s/",
                 CONFIG_POCKETHOLE_AP_SSID, CONFIG_POCKETHOLE_AP_IP);
    }
    return ESP_OK;
}

esp_err_t wifi_bridge_try_connect(const wifi_creds_t *cr)
{
    if (!cr || !cr->ssid[0] || (cr->enterprise && !cr->eap_user[0])) {
        return ESP_ERR_INVALID_ARG;
    }
    LOCK();
    if (s_attempt == ATTEMPT_PENDING) {
        UNLOCK();
        return ESP_ERR_INVALID_STATE;
    }
    s_attempt = ATTEMPT_PENDING;
    s_trial_cfg = true;
    s_try_failures = 0;
    s_error[0] = '\0';
    s_try = *cr;
    UNLOCK();

    ESP_LOGI(TAG, "trying upstream network '%s'%s", cr->ssid, cr->enterprise ? " (enterprise)" : "");
    esp_timer_stop(s_attempt_timer);
    // 802.1X adds a TLS handshake with the RADIUS server; give it longer.
    esp_timer_start_once(s_attempt_timer, cr->enterprise ? 2 * ATTEMPT_TIMEOUT_US : ATTEMPT_TIMEOUT_US);
    switch_sta(cr, true);
    return ESP_OK;
}

static int cmp_rssi_desc(const void *a, const void *b)
{
    return ((const wifi_ap_record_t *)b)->rssi - ((const wifi_ap_record_t *)a)->rssi;
}

int wifi_bridge_scan(wifi_ap_record_t *out, int max)
{
    // A station that is busy retrying a dead network refuses to scan, so pause
    // it. A connected station can scan without dropping the uplink.
    LOCK();
    bool pause = !s_connected && s_attempt != ATTEMPT_PENDING;
    UNLOCK();
    if (pause) {
        LOCK();
        s_suppress = true;
        UNLOCK();
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(SWITCH_SETTLE_MS));
    }

    wifi_scan_config_t sc = {.show_hidden = false};
    esp_err_t err = esp_wifi_scan_start(&sc, true);
    uint16_t n = 0;
    wifi_ap_record_t *recs = NULL;
    if (err == ESP_OK) {
        esp_wifi_scan_get_ap_num(&n);
        recs = calloc(n ? n : 1, sizeof(*recs));
        if (recs) {
            esp_wifi_scan_get_ap_records(&n, recs);
        } else {
            esp_wifi_clear_ap_list();
            n = 0;
        }
    } else {
        ESP_LOGW(TAG, "scan failed: %s", esp_err_to_name(err));
    }

    if (pause) {
        LOCK();
        s_suppress = false;
        bool reconnect = s_configured;
        UNLOCK();
        if (reconnect) {
            esp_wifi_connect();
        }
    }
    if (err != ESP_OK) {
        free(recs);
        return -1;
    }

    // Strongest first, one entry per SSID, skip hidden networks.
    qsort(recs, n, sizeof(*recs), cmp_rssi_desc);
    int count = 0;
    for (int i = 0; i < n && count < max; i++) {
        if (recs[i].ssid[0] == '\0') {
            continue;
        }
        bool dup = false;
        for (int j = 0; j < count; j++) {
            if (strcmp((char *)out[j].ssid, (char *)recs[i].ssid) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            out[count++] = recs[i];
        }
    }
    free(recs);
    return count;
}

static bool captive_locked(void)
{
    if (s_connected) {
        return false;
    }
    if (!s_configured) {
        return true;
    }
    return esp_timer_get_time() - s_down_since > CAPTIVE_GRACE_US;
}

void wifi_bridge_get_status(wifi_bridge_status_t *st)
{
    memset(st, 0, sizeof(*st));
    LOCK();
    st->configured = s_configured;
    st->connected = s_connected;
    strlcpy(st->ssid, s_creds.ssid, sizeof(st->ssid));
    st->enterprise = s_creds.enterprise;
    st->ip = s_ip;
    st->captive = captive_locked();
    st->attempt = s_attempt;
    strlcpy(st->attempt_ssid, s_try.ssid, sizeof(st->attempt_ssid));
    strlcpy(st->error, s_error, sizeof(st->error));
    UNLOCK();

    wifi_ap_record_t ap;
    if (st->connected && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        st->rssi = ap.rssi;
    }
    wifi_sta_list_t stas;
    if (esp_wifi_ap_get_sta_list(&stas) == ESP_OK) {
        st->clients = stas.num;
    }
}

bool wifi_bridge_captive_active(void)
{
    LOCK();
    bool c = captive_locked();
    UNLOCK();
    return c;
}

bool wifi_bridge_uplink_ready(void)
{
    LOCK();
    bool c = s_connected;
    UNLOCK();
    return c;
}

uint32_t wifi_bridge_ap_ip(void)
{
    return s_ap_ip;
}

esp_netif_t *wifi_bridge_ap_netif(void)
{
    return s_ap;
}

uint32_t wifi_bridge_network_dns(void)
{
    esp_netif_dns_info_t d;
    if (!s_sta || !wifi_bridge_uplink_ready() ||
        esp_netif_get_dns_info(s_sta, ESP_NETIF_DNS_MAIN, &d) != ESP_OK ||
        d.ip.type != ESP_IPADDR_TYPE_V4) {
        return 0;
    }
    uint32_t ip = d.ip.u_addr.ip4.addr;
    return ip == s_ap_ip ? 0 : ip;  // never ourselves
}
