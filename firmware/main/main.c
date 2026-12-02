// PocketHole — plug-and-play ad-blocking Wi-Fi access point.
//
// Milestone 1: AP+STA bridge with NAPT, DHCP hands out the ESP32 as DNS,
// and a DNS proxy that sinkholes domains on a built-in blocklist.
// Milestone 2: captive setup portal; upstream credentials live in NVS.
// Milestone 3: 100k+ domain blocklist mmapped from flash, Bloom filter in RAM.
// Milestone 4: AMOLED status screen (LVGL) on the Waveshare ESP32-S3 board.
// Milestone 5: bypass protection (DNS redirect, DoT/DoH blocking, opt-out canaries).
// Milestone 6: TinyML classifier for ad/tracking domains on no list.
// Milestone 7: dashboard (per-device stats, editable allow-list, pause).
// Milestone 8: signed cloud updates (blocklist A/B, model, firmware OTA).
// Milestone 9: upstream sign-in pages, DNS fallback, WPA2/WPA3-Enterprise.
// Milestone 10: encrypted upstream DNS (DNS-over-TLS); 11: DNS over TCP.
// Milestone 12: optional dashboard PIN.

#include <string.h>

#include "esp_heap_caps.h"

#include "blocklist_store.h"
#include "bypass_domains.h"
#include "bypass_guard.h"
#include "classifier.h"
#include "auth.h"
#include "controls.h"
#include "updater.h"
#include "uplink_probe.h"
#include "creds_store.h"
#include "dns_proxy.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hashset.h"
#include "nvs_flash.h"
#include "portal.h"
#include "display.h"
#include "sdkconfig.h"
#include "wifi_bridge.h"

static const char *TAG = "pockethole";

static hashset_t s_allowlist;
static hashset_t s_canary;
static hashset_t s_doh_names;

static bool upstream_signin_pending(void)
{
    return uplink_probe_state() == UPLINK_LOGIN_REQUIRED;
}

static void init_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void stats_task(void *arg)
{
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(30 * 1000));
        dns_proxy_stats_t st;
        dns_proxy_get_stats(&st);
        unsigned pct = st.queries ? (unsigned)(100ULL * st.blocked / st.queries) : 0;
        ESP_LOGI(TAG, "uplink=%s%s queries=%lu blocked=%lu (%u%%) fwd=%lu captive=%lu "
                      "timeouts=%lu dropped=%lu heap=%lu internal=%u (min %u, largest %u) dma=%u",
                 wifi_bridge_uplink_ready() ? "up" : "down",
                 wifi_bridge_captive_active() ? " [portal]" : "",
                 (unsigned long)st.queries, (unsigned long)st.blocked, pct,
                 (unsigned long)st.forwarded, (unsigned long)st.captive,
                 (unsigned long)st.upstream_timeouts, (unsigned long)st.dropped,
                 (unsigned long)esp_get_free_heap_size(),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
    }
}

void app_main(void)
{
    init_nvs();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    ESP_ERROR_CHECK(blocklist_load());
    hashset_init_sorted(&s_allowlist, NULL, 0);  // user allow-list comes with the web UI

    // Saved network from the portal wins; the menuconfig value is a dev fallback.
    static wifi_creds_t creds;
    if (creds_load(&creds)) {
        ESP_LOGI(TAG, "using saved network '%s'", creds.ssid);
    } else if (strlen(CONFIG_POCKETHOLE_UPSTREAM_SSID) > 0) {
        strlcpy(creds.ssid, CONFIG_POCKETHOLE_UPSTREAM_SSID, sizeof(creds.ssid));
        strlcpy(creds.pass, CONFIG_POCKETHOLE_UPSTREAM_PASS, sizeof(creds.pass));
        ESP_LOGI(TAG, "using menuconfig network '%s'", creds.ssid);
    } else {
        ESP_LOGI(TAG, "no upstream network: starting in setup mode");
    }

    ESP_ERROR_CHECK(wifi_bridge_start(&creds));
    blocklist_attach_bloom();  // after Wi-Fi has taken its memory
    classifier_start();  // optional: without a model, the lists alone decide

#if CONFIG_POCKETHOLE_BYPASS_BLOCK_DOH
    ESP_ERROR_CHECK(hashset_init_from_strings(&s_canary, bypass_canary_domains,
                                              bypass_canary_domains_len) ? ESP_OK : ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(hashset_init_from_strings(&s_doh_names, bypass_doh_domains,
                                              bypass_doh_domains_len) ? ESP_OK : ESP_ERR_NO_MEM);
#endif
    const dns_proxy_config_t dns_cfg = {
        .blocklist = blocklist_set(),
        .allowlist = &s_allowlist,
        .canary = s_canary.count ? &s_canary : NULL,
        .doh_names = s_doh_names.count ? &s_doh_names : NULL,
        .captive_active = wifi_bridge_captive_active,
        .paused = controls_paused,
        .passthrough = upstream_signin_pending,
        .network_dns = wifi_bridge_network_dns,
        .portal_ip = wifi_bridge_ap_ip(),
    };
    ESP_ERROR_CHECK(dns_proxy_start(&dns_cfg));
    ESP_ERROR_CHECK(controls_init());  // saved allow-list replaces the empty one
    ESP_ERROR_CHECK(bypass_guard_start(wifi_bridge_ap_netif(), wifi_bridge_ap_ip()));
    ESP_ERROR_CHECK(auth_init());
    ESP_ERROR_CHECK(portal_start());
    display_start();  // optional: blocking keeps working if the panel fails
    uplink_probe_start();
    updater_start();
    xTaskCreate(stats_task, "stats", 3072, NULL, 2, NULL);
}
