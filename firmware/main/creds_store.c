#include "creds_store.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"

static const char *TAG = "creds";
static const char *NS = "pockethole";

bool creds_load(char ssid[CREDS_SSID_MAX + 1], char pass[CREDS_PASS_MAX + 1])
{
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t ssid_len = CREDS_SSID_MAX + 1;
    size_t pass_len = CREDS_PASS_MAX + 1;
    bool ok = nvs_get_str(h, "sta_ssid", ssid, &ssid_len) == ESP_OK &&
              nvs_get_str(h, "sta_pass", pass, &pass_len) == ESP_OK &&
              ssid[0] != '\0';
    nvs_close(h);
    if (!ok) {
        ssid[0] = pass[0] = '\0';
    }
    return ok;
}

esp_err_t creds_save(const char *ssid, const char *pass)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_str(h, "sta_ssid", ssid);
    if (err == ESP_OK) {
        err = nvs_set_str(h, "sta_pass", pass);
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "saved upstream network '%s'", ssid);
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
    nvs_erase_key(h, "sta_ssid");
    nvs_erase_key(h, "sta_pass");
    err = nvs_commit(h);
    nvs_close(h);
    ESP_LOGI(TAG, "forgot upstream network");
    return err;
}
