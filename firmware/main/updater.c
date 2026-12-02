// Update flow, once a day (and on demand):
//
//   1. GET <base>/manifest.txt; verify its trailing ECDSA signature line with
//      the public key built into the firmware; refuse a
//      sequence number lower than the last one accepted (stored in NVS).
//   2. Firmware newer than the running one -> esp_https_ota into the other
//      app slot, check the SHA-256 against the manifest, switch, reboot.
//      Bootloader rollback undoes it if the new build doesn't confirm itself.
//   3. Blocklist serial newer than the active one -> download into the
//      inactive blocklist slot, check SHA-256, validate, swap in live.
//   4. Model serial newer -> download to PSRAM, check SHA-256 and format,
//      write the model partition, reboot.
//
// Only downloads; nothing about the network or its users is sent anywhere.

#include "updater.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blocklist_store.h"
#include "classifier.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "manifest.h"
#include "mbedtls/sha256.h"
#include "mlfile.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "sigverify.h"
#include "wifi_bridge.h"

static const char *TAG = "updater";

extern const char update_pubkey_pem_start[] asm("_binary_update_pubkey_pem_start");

#define MANIFEST_MAX     8192
#define SIG_MAX          80          // DER ECDSA P-256 is at most 72 bytes
#define FIRST_CHECK_S    90          // after the uplink first comes up
#define CONFIRM_AFTER_S  60          // new firmware: mark good after this long
#define HTTP_BUF         4096        // GitHub's redirect URLs are long
#define MODEL_SUBTYPE    ((esp_partition_subtype_t)0x41)

static TaskHandle_t s_task;
static updater_status_t s_status;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

static void set_result(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void set_result(const char *fmt, ...)
{
    char buf[sizeof(s_status.result)];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    taskENTER_CRITICAL(&s_mux);
    strcpy(s_status.result, buf);
    taskEXIT_CRITICAL(&s_mux);
    ESP_LOGI(TAG, "%s", buf);
}

void updater_get_status(updater_status_t *out)
{
    taskENTER_CRITICAL(&s_mux);
    *out = s_status;
    taskEXIT_CRITICAL(&s_mux);
}

void updater_check_now(void)
{
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

// ---- HTTP downloads ---------------------------------------------------------

typedef struct {
    // exactly one sink: a RAM buffer or a flash partition
    uint8_t *buf;
    const esp_partition_t *part;
    size_t cap;        // max bytes accepted
    size_t len;        // bytes received
    bool overflow;
    bool write_error;
    mbedtls_sha256_context sha;
} sink_t;

static esp_err_t on_http_event(esp_http_client_event_t *evt)
{
    sink_t *s = evt->user_data;
    if (evt->event_id != HTTP_EVENT_ON_DATA || esp_http_client_get_status_code(evt->client) != 200) {
        return ESP_OK;  // ignore redirect bodies and headers
    }
    if (s->len + (size_t)evt->data_len > s->cap) {
        s->overflow = true;
        return ESP_FAIL;
    }
    if (s->buf) {
        memcpy(s->buf + s->len, evt->data, (size_t)evt->data_len);
    } else if (esp_partition_write(s->part, s->len, evt->data, (size_t)evt->data_len) != ESP_OK) {
        s->write_error = true;
        return ESP_FAIL;
    }
    mbedtls_sha256_update(&s->sha, evt->data, (size_t)evt->data_len);
    s->len += (size_t)evt->data_len;
    return ESP_OK;
}

static bool url_allowed(const char *url)
{
    if (strncmp(url, "https://", 8) == 0) {
        return true;
    }
#if CONFIG_POCKETHOLE_UPDATE_ALLOW_HTTP
    return strncmp(url, "http://", 7) == 0;  // local testing only
#else
    return false;
#endif
}

static void http_config(esp_http_client_config_t *c, const char *url)
{
    memset(c, 0, sizeof(*c));
    c->url = url;
    c->timeout_ms = 30000;
    c->buffer_size = HTTP_BUF;
    c->buffer_size_tx = 2048;
    c->max_redirection_count = 5;
    if (strncmp(url, "https://", 8) == 0) {
        c->crt_bundle_attach = esp_crt_bundle_attach;
    }
}

// Download `url` into the sink; on success `digest` holds its SHA-256.
static esp_err_t download(const char *url, sink_t *s, uint8_t digest[32])
{
    if (!url_allowed(url)) {
        ESP_LOGW(TAG, "refusing non-HTTPS URL %s", url);
        return ESP_ERR_INVALID_ARG;
    }
    esp_http_client_config_t cfg;
    http_config(&cfg, url);
    cfg.event_handler = on_http_event;
    cfg.user_data = s;
    s->len = 0;
    s->overflow = s->write_error = false;
    mbedtls_sha256_init(&s->sha);
    mbedtls_sha256_starts(&s->sha, 0);

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) {
        mbedtls_sha256_free(&s->sha);
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);
    esp_http_client_cleanup(client);
    mbedtls_sha256_finish(&s->sha, digest);
    mbedtls_sha256_free(&s->sha);
    if (err == ESP_OK && status != 200) {
        ESP_LOGW(TAG, "%s: HTTP %d", url, status);
        err = ESP_FAIL;
    }
    if (s->overflow) {
        err = ESP_ERR_INVALID_SIZE;
    } else if (s->write_error) {
        err = ESP_FAIL;  // flash write failed
    }
    return err;
}

// ---- individual updates -----------------------------------------------------

static bool sha_matches(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

static void update_blocklist(const manifest_artifact_t *a)
{
    const esp_partition_t *target = blocklist_update_target();
    if (!target || a->size > target->size) {
        set_result("blocklist %lu doesn't fit the %s slot", (unsigned long)a->serial,
                   target ? target->label : "?");
        return;
    }
    ESP_LOGI(TAG, "downloading blocklist %lu (%lu KB) into %s", (unsigned long)a->serial,
             (unsigned long)(a->size / 1024), target->label);
    size_t erase = (a->size + 4095) & ~(size_t)4095;
    if (esp_partition_erase_range(target, 0, erase) != ESP_OK) {
        set_result("couldn't erase %s", target->label);
        return;
    }
    sink_t s = {.part = target, .cap = a->size};
    uint8_t digest[32];
    esp_err_t err = download(a->url, &s, digest);
    if (err != ESP_OK || s.len != a->size || !sha_matches(digest, a->sha256)) {
        set_result("blocklist download failed (%s, %u of %lu bytes%s)", esp_err_to_name(err),
                   (unsigned)s.len, (unsigned long)a->size,
                   err == ESP_OK && s.len == a->size ? ", checksum mismatch" : "");
        esp_partition_erase_range(target, 0, 4096);  // never leave a half image that parses
        return;
    }
    if (blocklist_activate(target) == ESP_OK) {
        set_result("blocklist updated to %lu", (unsigned long)a->serial);
    } else {
        set_result("blocklist %lu failed validation", (unsigned long)a->serial);
    }
}

static void update_model(const manifest_artifact_t *a)
{
    const esp_partition_t *part =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, MODEL_SUBTYPE, "model");
    if (!part || a->size > part->size) {
        set_result("model %lu doesn't fit the model partition", (unsigned long)a->serial);
        return;
    }
    // Stage in PSRAM: the model partition has no spare slot, so it is only
    // rewritten once the new image is known to be good.
    uint8_t *buf = heap_caps_aligned_alloc(16, a->size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf) {
        set_result("no memory to stage model %lu", (unsigned long)a->serial);
        return;
    }
    ESP_LOGI(TAG, "downloading model %lu (%lu KB)", (unsigned long)a->serial,
             (unsigned long)(a->size / 1024));
    sink_t s = {.buf = buf, .cap = a->size};
    uint8_t digest[32];
    esp_err_t err = download(a->url, &s, digest);
    mlfile_info_t info;
    if (err != ESP_OK || s.len != a->size || !sha_matches(digest, a->sha256) ||
        mlfile_parse(buf, s.len, &info) != MLFILE_OK) {
        set_result("model download failed (%s)", esp_err_to_name(err));
        heap_caps_free(buf);
        return;
    }

    classifier_suspend();  // nothing may read the partition while it changes
    size_t erase = (s.len + 4095) & ~(size_t)4095;
    err = esp_partition_erase_range(part, 0, erase);
    if (err == ESP_OK) {
        err = esp_partition_write(part, 0, buf, s.len);
    }
    heap_caps_free(buf);
    if (err != ESP_OK) {
        // The CRC check at boot keeps a damaged model off; the lists still work.
        set_result("writing model failed (%s); AI off until the next update", esp_err_to_name(err));
        return;
    }
    set_result("model updated to %lu, restarting", (unsigned long)a->serial);
    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_restart();
}

// SHA-256 of the first `len` bytes written to an app partition.
static esp_err_t partition_sha(const esp_partition_t *p, size_t len, uint8_t out[32])
{
    uint8_t *chunk = malloc(4096);
    if (!chunk) {
        return ESP_ERR_NO_MEM;
    }
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    esp_err_t err = ESP_OK;
    for (size_t off = 0; off < len && err == ESP_OK; off += 4096) {
        size_t n = len - off < 4096 ? len - off : 4096;
        err = esp_partition_read(p, off, chunk, n);
        mbedtls_sha256_update(&sha, chunk, n);
    }
    mbedtls_sha256_finish(&sha, out);
    mbedtls_sha256_free(&sha);
    free(chunk);
    return err;
}

static void update_firmware(const manifest_artifact_t *a)
{
    if (!url_allowed(a->url)) {
        set_result("refusing non-HTTPS firmware URL");
        return;
    }
    ESP_LOGI(TAG, "downloading firmware %s (%lu KB)", a->version, (unsigned long)(a->size / 1024));
    esp_http_client_config_t http;
    http_config(&http, a->url);
    esp_https_ota_config_t ota = {.http_config = &http};
    esp_https_ota_handle_t h = NULL;
    esp_err_t err = esp_https_ota_begin(&ota, &h);
    if (err != ESP_OK) {
        set_result("firmware download failed to start (%s)", esp_err_to_name(err));
        return;
    }
    while ((err = esp_https_ota_perform(h)) == ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
    }
    int len = esp_https_ota_get_image_len_read(h);
    if (err != ESP_OK || !esp_https_ota_is_complete_data_received(h) || (uint32_t)len != a->size) {
        set_result("firmware download failed (%s, %d of %lu bytes)", esp_err_to_name(err), len,
                   (unsigned long)a->size);
        esp_https_ota_abort(h);
        return;
    }
    // esp_https_ota checks the image format; the signed manifest's hash proves
    // it is the build we published.
    uint8_t digest[32];
    const esp_partition_t *slot = esp_ota_get_next_update_partition(NULL);
    if (partition_sha(slot, (size_t)len, digest) != ESP_OK || !sha_matches(digest, a->sha256)) {
        set_result("firmware %s checksum mismatch, discarded", a->version);
        esp_https_ota_abort(h);
        return;
    }
    err = esp_https_ota_finish(h);
    if (err != ESP_OK) {
        set_result("firmware %s rejected (%s)", a->version, esp_err_to_name(err));
        return;
    }
    set_result("firmware %s installed, restarting", a->version);
    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_restart();
}

// ---- the check --------------------------------------------------------------

static uint32_t stored_seq(void)
{
    nvs_handle_t h;
    uint32_t v = 0;
    if (nvs_open("pockethole", NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u32(h, "upd_seq", &v);
        nvs_close(h);
    }
    return v;
}

static void store_seq(uint32_t v)
{
    nvs_handle_t h;
    if (nvs_open("pockethole", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u32(h, "upd_seq", v);
        nvs_commit(h);
        nvs_close(h);
    }
}

static void check_once(void)
{
    taskENTER_CRITICAL(&s_mux);
    s_status.checking = true;
    s_status.last_check_s = (uint32_t)(esp_timer_get_time() / 1000000);
    taskEXIT_CRITICAL(&s_mux);

    char url[MANIFEST_URL_LEN + 32];
    char *text = malloc(MANIFEST_MAX);
    uint8_t sig[SIG_MAX], digest[32];
    manifest_t *m = calloc(1, sizeof(*m));
    if (!text || !m) {
        set_result("out of memory");
        goto out;
    }
    if (!wifi_bridge_uplink_ready()) {
        set_result("no internet connection");
        goto out;
    }

    snprintf(url, sizeof(url), "%s/manifest.txt", CONFIG_POCKETHOLE_UPDATE_URL);
    sink_t s = {.buf = (uint8_t *)text, .cap = MANIFEST_MAX - 1};
    if (download(url, &s, digest) != ESP_OK) {
        set_result("couldn't reach the update server");
        goto out;
    }
    size_t body_len, sig_len;
    if (!manifest_split_signature(text, s.len, &body_len, sig, sizeof(sig), &sig_len) ||
        !sig_verify_p256(update_pubkey_pem_start, (const uint8_t *)text, body_len, sig, sig_len)) {
        set_result("manifest signature invalid, ignored");
        goto out;
    }
    if (!manifest_parse(text, body_len, m)) {
        set_result("manifest unreadable, ignored");
        goto out;
    }
    uint32_t prev = stored_seq();
    if (m->seq < prev) {
        set_result("old manifest %lu refused (have seen %lu)", (unsigned long)m->seq,
                   (unsigned long)prev);
        goto out;
    }
    if (m->seq > prev) {
        store_seq(m->seq);
    }

    blocklist_info_t bl;
    classifier_info_t ai;
    blocklist_get_info(&bl);
    classifier_get_info(&ai);
    taskENTER_CRITICAL(&s_mux);
    s_status.seq = m->seq;
    strlcpy(s_status.fw_available, m->firmware.present ? m->firmware.version : "",
            sizeof(s_status.fw_available));
    s_status.list_available = m->blocklist.present ? m->blocklist.serial : 0;
    s_status.model_available = m->model.present ? m->model.serial : 0;
    taskEXIT_CRITICAL(&s_mux);

    bool did = false;
#if CONFIG_POCKETHOLE_UPDATE_FIRMWARE
    if (m->firmware.present &&
        manifest_version_compare(m->firmware.version, esp_app_get_description()->version) > 0) {
        update_firmware(&m->firmware);  // reboots on success
        did = true;
    }
#endif
    if (m->blocklist.present && (!bl.from_flash || m->blocklist.serial > bl.serial)) {
        update_blocklist(&m->blocklist);
        did = true;
    }
    if (m->model.present && m->model.serial > ai.serial) {
        update_model(&m->model);  // reboots on success
        did = true;
    }
    if (!did) {
        set_result("up to date");
    }
out:
    free(text);
    free(m);
    taskENTER_CRITICAL(&s_mux);
    s_status.checking = false;
    taskEXIT_CRITICAL(&s_mux);
}

static void updater_task(void *arg)
{
    // Wait for the uplink, then give everything a moment to settle.
    while (!wifi_bridge_uplink_ready()) {
        if (ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5000))) {
            check_once();  // manual check while offline: reports "no internet"
        }
    }
    ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(FIRST_CHECK_S * 1000));
    for (;;) {
        check_once();
        // Daily, +/- 10% so a fleet doesn't hit the server at the same second.
        uint32_t base_ms = CONFIG_POCKETHOLE_UPDATE_INTERVAL_H * 3600u * 1000u;
        uint32_t jitter = base_ms / 10;
        uint32_t wait_ms = base_ms - jitter + esp_random() % (2 * jitter + 1);
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(wait_ms));
    }
}

static void confirm_firmware(void *arg)
{
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    ESP_LOGI(TAG, "new firmware %s confirmed (%s)", esp_app_get_description()->version,
             esp_err_to_name(err));
}

esp_err_t updater_start(void)
{
    strlcpy(s_status.fw_running, esp_app_get_description()->version, sizeof(s_status.fw_running));
    strcpy(s_status.result, "not checked yet");

    // A firmware installed by OTA boots as "pending verify": if it crashes
    // before confirming, the bootloader goes back to the previous one.
    esp_ota_img_states_t state;
    if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &state) == ESP_OK &&
        state == ESP_OTA_IMG_PENDING_VERIFY) {
        static esp_timer_handle_t t;
        const esp_timer_create_args_t args = {.callback = confirm_firmware, .name = "fw_ok"};
        if (esp_timer_create(&args, &t) == ESP_OK) {
            esp_timer_start_once(t, CONFIRM_AFTER_S * 1000000LL);
            ESP_LOGI(TAG, "running new firmware; confirming in %d s", CONFIRM_AFTER_S);
        }
    }

#if CONFIG_POCKETHOLE_UPDATE_ENABLE
    s_status.enabled = true;
    // TLS + 4 KB HTTP buffers + flash writes: give it room.
    if (xTaskCreate(updater_task, "updater", 8192, NULL, 3, &s_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "checking %s every %d h", CONFIG_POCKETHOLE_UPDATE_URL,
             CONFIG_POCKETHOLE_UPDATE_INTERVAL_H);
#else
    strcpy(s_status.result, "updates turned off in menuconfig");
#endif
    return ESP_OK;
}
