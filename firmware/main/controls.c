#include "controls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_proxy.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "hashset.h"
#include "nvs.h"
#include "webutil.h"

static const char *TAG = "controls";
static const char *NS_ALLOW = "pockethole";
static const char *NS_NAMES = "devnames";

static char s_allow[CONTROLS_ALLOW_MAX][CONTROLS_DOMAIN_LEN];
static int s_allow_count;
static SemaphoreHandle_t s_lock;
static hashset_t *s_live;           // the set the DNS proxy is using
static volatile uint32_t s_pause_until_s;

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

// Rebuild the hash set from s_allow and swap it into the DNS proxy. Holds s_lock.
static esp_err_t publish_locked(void)
{
    const char *ptrs[CONTROLS_ALLOW_MAX];
    for (int i = 0; i < s_allow_count; i++) {
        ptrs[i] = s_allow[i];
    }
    hashset_t *set = calloc(1, sizeof(*set));
    if (!set || !hashset_init_from_strings(set, ptrs, (size_t)s_allow_count)) {
        free(set);
        return ESP_ERR_NO_MEM;
    }
    const hashset_t *old = dns_proxy_set_allowlist(set);
    if (old && old == s_live) {
        hashset_free(s_live);
        free(s_live);
    }
    s_live = set;
    return ESP_OK;
}

// Saved as one newline-separated string.
static esp_err_t save_locked(void)
{
    size_t total = 1;
    for (int i = 0; i < s_allow_count; i++) {
        total += strlen(s_allow[i]) + 1;
    }
    char *buf = malloc(total);
    if (!buf) {
        return ESP_ERR_NO_MEM;
    }
    size_t o = 0;
    for (int i = 0; i < s_allow_count; i++) {
        o += (size_t)sprintf(buf + o, "%s\n", s_allow[i]);
    }
    buf[o] = '\0';
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_ALLOW, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_blob(h, "allow", buf, o + 1);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    free(buf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "saving allow-list failed: %s", esp_err_to_name(err));
    }
    return err;
}

static void load_locked(void)
{
    s_allow_count = 0;
    nvs_handle_t h;
    if (nvs_open(NS_ALLOW, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    size_t len = 0;
    if (nvs_get_blob(h, "allow", NULL, &len) == ESP_OK && len > 0) {
        char *buf = malloc(len);
        if (buf && nvs_get_blob(h, "allow", buf, &len) == ESP_OK) {
            buf[len - 1] = '\0';
            for (char *line = strtok(buf, "\n"); line && s_allow_count < CONTROLS_ALLOW_MAX;
                 line = strtok(NULL, "\n")) {
                if (domain_normalize(line, s_allow[s_allow_count], CONTROLS_DOMAIN_LEN)) {
                    s_allow_count++;
                }
            }
        }
        free(buf);
    }
    nvs_close(h);
    qsort(s_allow, (size_t)s_allow_count, CONTROLS_DOMAIN_LEN, cmp_str);
}

esp_err_t controls_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    load_locked();
    esp_err_t err = publish_locked();
    xSemaphoreGive(s_lock);
    ESP_LOGI(TAG, "allow-list: %d domain%s", s_allow_count, s_allow_count == 1 ? "" : "s");
    return err;
}

static int find_locked(const char *d)
{
    for (int i = 0; i < s_allow_count; i++) {
        if (strcmp(s_allow[i], d) == 0) {
            return i;
        }
    }
    return -1;
}

esp_err_t controls_allow_add(const char *domain, char *normalized)
{
    char d[CONTROLS_DOMAIN_LEN];
    if (!domain_normalize(domain, d, sizeof(d))) {
        return ESP_ERR_INVALID_ARG;
    }
    if (normalized) {
        strlcpy(normalized, d, CONTROLS_DOMAIN_LEN);
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = ESP_OK;
    if (find_locked(d) < 0) {
        if (s_allow_count >= CONTROLS_ALLOW_MAX) {
            err = ESP_ERR_NO_MEM;
        } else {
            strlcpy(s_allow[s_allow_count++], d, CONTROLS_DOMAIN_LEN);
            qsort(s_allow, (size_t)s_allow_count, CONTROLS_DOMAIN_LEN, cmp_str);
            err = save_locked();
            if (err == ESP_OK) {
                err = publish_locked();
            }
            ESP_LOGI(TAG, "allowed %s", d);
        }
    }
    xSemaphoreGive(s_lock);
    return err;
}

esp_err_t controls_allow_remove(const char *domain)
{
    char d[CONTROLS_DOMAIN_LEN];
    if (!domain_normalize(domain, d, sizeof(d))) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = ESP_ERR_NOT_FOUND;
    int i = find_locked(d);
    if (i >= 0) {
        memmove(s_allow[i], s_allow[i + 1], (size_t)(s_allow_count - i - 1) * CONTROLS_DOMAIN_LEN);
        s_allow_count--;
        err = save_locked();
        if (err == ESP_OK) {
            err = publish_locked();
        }
        ESP_LOGI(TAG, "removed %s from allow-list", d);
    }
    xSemaphoreGive(s_lock);
    return err;
}

int controls_allow_list(char (*out)[CONTROLS_DOMAIN_LEN], int max)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int n = s_allow_count < max ? s_allow_count : max;
    memcpy(out, s_allow, (size_t)n * CONTROLS_DOMAIN_LEN);
    xSemaphoreGive(s_lock);
    return n;
}

void controls_pause(uint32_t minutes)
{
    s_pause_until_s = minutes ? now_s() + minutes * 60 : 0;
    if (minutes) {
        ESP_LOGI(TAG, "blocking paused for %lu min", (unsigned long)minutes);
    } else {
        ESP_LOGI(TAG, "blocking resumed");
    }
}

bool controls_paused(void)
{
    uint32_t until = s_pause_until_s;
    return until && now_s() < until;
}

uint32_t controls_pause_remaining_s(void)
{
    uint32_t until = s_pause_until_s, now = now_s();
    return until > now ? until - now : 0;
}

static void mac_key(const uint8_t mac[6], char key[13])
{
    snprintf(key, 13, "%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

esp_err_t controls_set_device_name(const uint8_t mac[6], const char *name)
{
    char key[13];
    mac_key(mac, key);
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS_NAMES, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    if (name && *name) {
        char clean[CONTROLS_DEVICE_NAME_LEN];
        strlcpy(clean, name, sizeof(clean));
        err = nvs_set_str(h, key, clean);
    } else {
        err = nvs_erase_key(h, key);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        }
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

bool controls_get_device_name(const uint8_t mac[6], char *out, size_t out_sz)
{
    char key[13];
    mac_key(mac, key);
    nvs_handle_t h;
    if (nvs_open(NS_NAMES, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t len = out_sz;
    bool ok = nvs_get_str(h, key, out, &len) == ESP_OK;
    nvs_close(h);
    return ok;
}
