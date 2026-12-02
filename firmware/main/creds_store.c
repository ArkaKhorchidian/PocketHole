#include "creds_store.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"

static const char *TAG = "creds";
static const char *NS = "pockethole";

static bool get_str(nvs_handle_t h, const char *key, char *out, size_t sz)
{
    size_t len = sz;
    if (nvs_get_str(h, key, out, &len) != ESP_OK) {
        out[0] = '\0';
        return false;
    }
    return true;
}

bool creds_load(wifi_creds_t *c)
{
    memset(c, 0, sizeof(*c));
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    bool ok = get_str(h, "sta_ssid", c->ssid, sizeof(c->ssid)) && c->ssid[0] &&
              get_str(h, "sta_pass", c->pass, sizeof(c->pass));
    uint8_t eap = 0;
    if (ok && nvs_get_u8(h, "sta_eap", &eap) == ESP_OK && eap) {
        c->enterprise = true;
        c->eap_no_verify = (eap & 2) != 0;
        ok = get_str(h, "eap_user", c->eap_user, sizeof(c->eap_user));
        get_str(h, "eap_id", c->eap_identity, sizeof(c->eap_identity));
        get_str(h, "eap_dom", c->eap_domain, sizeof(c->eap_domain));
    }
    nvs_close(h);
    if (!ok) {
        memset(c, 0, sizeof(*c));
    }
    return ok;
}

esp_err_t creds_save(const wifi_creds_t *c)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    uint8_t eap = c->enterprise ? (uint8_t)(1 | (c->eap_no_verify ? 2 : 0)) : 0;
    err = nvs_set_str(h, "sta_ssid", c->ssid);
    if (err == ESP_OK) err = nvs_set_str(h, "sta_pass", c->pass);
    if (err == ESP_OK) err = nvs_set_u8(h, "sta_eap", eap);
    if (err == ESP_OK) err = nvs_set_str(h, "eap_user", c->enterprise ? c->eap_user : "");
    if (err == ESP_OK) err = nvs_set_str(h, "eap_id", c->enterprise ? c->eap_identity : "");
    if (err == ESP_OK) err = nvs_set_str(h, "eap_dom", c->enterprise ? c->eap_domain : "");
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "saved upstream network '%s'%s", c->ssid, c->enterprise ? " (enterprise)" : "");
    } else {
        ESP_LOGE(TAG, "saving credentials failed: %s", esp_err_to_name(err));
    }
    return err;
}

esp_err_t creds_erase(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    static const char *keys[] = {"sta_ssid", "sta_pass", "sta_eap", "eap_user", "eap_id", "eap_dom"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        nvs_erase_key(h, keys[i]);
    }
    err = nvs_commit(h);
    nvs_close(h);
    ESP_LOGI(TAG, "forgot upstream network");
    return err;
}
