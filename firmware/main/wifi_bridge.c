#include "wifi_bridge.h"

#include <string.h>

#include "dhcpserver/dhcpserver.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "lwip/ip4_addr.h"
#include "lwip/lwip_napt.h"
#include "sdkconfig.h"

static const char *TAG = "bridge";

static esp_netif_t *s_ap;
static esp_netif_t *s_sta;
static volatile bool s_uplink_ready;

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            if (strlen(CONFIG_POCKETHOLE_UPSTREAM_SSID) > 0) {
                esp_wifi_connect();
            }
            break;
        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *e = data;
            s_uplink_ready = false;
            ESP_LOGW(TAG, "uplink lost (reason %d), reconnecting", e->reason);
            esp_wifi_connect();
            break;
        }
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
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "uplink up, got " IPSTR " gw " IPSTR,
                 IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.gw));
        s_uplink_ready = true;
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

esp_err_t wifi_bridge_start(void)
{
    s_ap = esp_netif_create_default_wifi_ap();
    s_sta = esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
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

    wifi_config_t sta_cfg = {0};
    strlcpy((char *)sta_cfg.sta.ssid, CONFIG_POCKETHOLE_UPSTREAM_SSID, sizeof(sta_cfg.sta.ssid));
    strlcpy((char *)sta_cfg.sta.password, CONFIG_POCKETHOLE_UPSTREAM_PASS, sizeof(sta_cfg.sta.password));
    sta_cfg.sta.threshold.authmode =
        strlen(CONFIG_POCKETHOLE_UPSTREAM_PASS) ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));

    esp_err_t err = configure_ap_ip_and_dhcp();
    if (err != ESP_OK) {
        return err;
    }

    ESP_ERROR_CHECK(esp_wifi_start());

    // Route AP clients' traffic out through the station interface.
    ESP_ERROR_CHECK(esp_netif_napt_enable(s_ap));

    if (strlen(CONFIG_POCKETHOLE_UPSTREAM_SSID) == 0) {
        ESP_LOGW(TAG, "no upstream SSID configured; run `idf.py menuconfig` -> PocketHole");
    }
    ESP_LOGI(TAG, "AP '%s' up; joining upstream '%s'",
             CONFIG_POCKETHOLE_AP_SSID, CONFIG_POCKETHOLE_UPSTREAM_SSID);
    return ESP_OK;
}

bool wifi_bridge_uplink_ready(void)
{
    return s_uplink_ready;
}

esp_netif_t *wifi_bridge_ap_netif(void)
{
    return s_ap;
}
