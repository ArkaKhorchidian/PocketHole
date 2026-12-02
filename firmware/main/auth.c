#include "auth.h"

#include <stdio.h>
#include <string.h>

#include "auth_core.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/sha256.h"
#include "nvs.h"

static const char *TAG = "auth";
static const char *NS = "auth";

typedef struct {
    uint8_t count;
    uint8_t hash[AUTH_MAX_SESSIONS][32];  // SHA-256 of each token; newest last
} sessions_t;

static SemaphoreHandle_t s_lock;
static bool s_pin_set;
static uint8_t s_salt[AUTH_SALT_LEN];
static uint8_t s_pin_hash[AUTH_HASH_LEN];
static sessions_t s_sessions;
static auth_limiter_t s_limiter;

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static esp_err_t save_locked(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    if (s_pin_set) {
        err = nvs_set_blob(h, "salt", s_salt, sizeof(s_salt));
        if (err == ESP_OK) err = nvs_set_blob(h, "pin", s_pin_hash, sizeof(s_pin_hash));
    } else {
        nvs_erase_key(h, "salt");
        nvs_erase_key(h, "pin");
    }
    if (err == ESP_OK) err = nvs_set_blob(h, "sessions", &s_sessions, sizeof(s_sessions));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t auth_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        size_t a = sizeof(s_salt), b = sizeof(s_pin_hash), c = sizeof(s_sessions);
        s_pin_set = nvs_get_blob(h, "salt", s_salt, &a) == ESP_OK && a == sizeof(s_salt) &&
                    nvs_get_blob(h, "pin", s_pin_hash, &b) == ESP_OK && b == sizeof(s_pin_hash);
        if (nvs_get_blob(h, "sessions", &s_sessions, &c) != ESP_OK || c != sizeof(s_sessions) ||
            s_sessions.count > AUTH_MAX_SESSIONS) {
            memset(&s_sessions, 0, sizeof(s_sessions));
        }
        nvs_close(h);
    }
    ESP_LOGI(TAG, "dashboard PIN %s", s_pin_set ? "set" : "not set (dashboard open on the PocketHole Wi-Fi)");
    return ESP_OK;
}

bool auth_pin_set(void)
{
    return s_pin_set;
}

static void token_hash(const char *token, uint8_t out[32])
{
    mbedtls_sha256((const unsigned char *)token, strlen(token), out, 0);
}

// New random session; the newest AUTH_MAX_SESSIONS survive. Holds s_lock.
static void new_session_locked(char token_out[AUTH_TOKEN_HEX + 1])
{
    uint8_t raw[AUTH_TOKEN_HEX / 2];
    esp_fill_random(raw, sizeof(raw));
    for (size_t i = 0; i < sizeof(raw); i++) {
        snprintf(token_out + 2 * i, 3, "%02x", raw[i]);
    }
    if (s_sessions.count == AUTH_MAX_SESSIONS) {
        memmove(s_sessions.hash[0], s_sessions.hash[1], (AUTH_MAX_SESSIONS - 1) * 32);
        s_sessions.count--;
    }
    token_hash(token_out, s_sessions.hash[s_sessions.count++]);
}

static int find_session_locked(const char *cookie_header)
{
    char token[AUTH_TOKEN_HEX + 1];
    if (!auth_cookie_get(cookie_header, AUTH_COOKIE, token, sizeof(token)) ||
        strlen(token) != AUTH_TOKEN_HEX) {
        return -1;
    }
    uint8_t h[32];
    token_hash(token, h);
    int found = -1;
    for (int i = 0; i < s_sessions.count; i++) {
        if (auth_ct_equal(h, s_sessions.hash[i], 32)) {
            found = i;  // keep looping: same time whether found early or late
        }
    }
    return found;
}

bool auth_session_ok(const char *cookie_header)
{
    if (!s_pin_set) {
        return true;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = find_session_locked(cookie_header) >= 0;
    xSemaphoreGive(s_lock);
    return ok;
}

auth_result_t auth_login(uint32_t ip, const char *pin, char *token_out, uint32_t *wait_s)
{
    *wait_s = 0;
    if (!s_pin_set) {
        return AUTH_NO_PIN;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t wait = auth_limiter_wait(&s_limiter, ip, now_s());
    if (wait) {
        xSemaphoreGive(s_lock);
        *wait_s = wait;
        return AUTH_LOCKED;
    }
    uint8_t h[AUTH_HASH_LEN];
    bool ok = auth_pin_valid(pin) && auth_hash_pin(pin, s_salt, AUTH_PBKDF2_ITERS, h) &&
              auth_ct_equal(h, s_pin_hash, AUTH_HASH_LEN);
    auth_result_t r;
    if (ok) {
        auth_limiter_success(&s_limiter, ip);
        new_session_locked(token_out);
        save_locked();
        r = AUTH_OK;
    } else {
        auth_limiter_fail(&s_limiter, ip, now_s());
        *wait_s = auth_limiter_wait(&s_limiter, ip, now_s());
        r = *wait_s ? AUTH_LOCKED : AUTH_WRONG_PIN;
        ESP_LOGW(TAG, "wrong dashboard PIN from %lu.%lu.%lu.%lu%s", (unsigned long)(ip & 0xff),
                 (unsigned long)((ip >> 8) & 0xff), (unsigned long)((ip >> 16) & 0xff),
                 (unsigned long)(ip >> 24), *wait_s ? " (locked out)" : "");
    }
    xSemaphoreGive(s_lock);
    return r;
}

esp_err_t auth_set_pin(const char *pin, char *token_out)
{
    if (!auth_pin_valid(pin)) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_fill_random(s_salt, sizeof(s_salt));
    esp_err_t err = ESP_FAIL;
    if (auth_hash_pin(pin, s_salt, AUTH_PBKDF2_ITERS, s_pin_hash)) {
        s_pin_set = true;
        memset(&s_sessions, 0, sizeof(s_sessions));  // everyone else signs in again
        new_session_locked(token_out);
        err = save_locked();
    }
    xSemaphoreGive(s_lock);
    ESP_LOGI(TAG, "dashboard PIN %s", err == ESP_OK ? "set" : "could not be saved");
    return err;
}

esp_err_t auth_clear_pin(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_pin_set = false;
    memset(s_pin_hash, 0, sizeof(s_pin_hash));
    memset(&s_sessions, 0, sizeof(s_sessions));
    memset(&s_limiter, 0, sizeof(s_limiter));
    esp_err_t err = save_locked();
    xSemaphoreGive(s_lock);
    ESP_LOGI(TAG, "dashboard PIN removed");
    return err;
}

void auth_logout(const char *cookie_header)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int i = find_session_locked(cookie_header);
    if (i >= 0) {
        memmove(s_sessions.hash[i], s_sessions.hash[i + 1], (size_t)(s_sessions.count - i - 1) * 32);
        s_sessions.count--;
        save_locked();
    }
    xSemaphoreGive(s_lock);
}

void auth_logout_all(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memset(&s_sessions, 0, sizeof(s_sessions));
    save_locked();
    xSemaphoreGive(s_lock);
}
