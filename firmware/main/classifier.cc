#include "classifier.h"

#include <math.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "hashset.h"
#include "mlfeat.h"
#include "mlfile.h"
#include "sdkconfig.h"
#include "tensorflow/lite/micro/micro_interpreter.h"
#include "tensorflow/lite/micro/micro_mutable_op_resolver.h"

static const char *TAG = "classifier";

#define MODEL_SUBTYPE ((esp_partition_subtype_t)0x41)
#define ARENA_BYTES   (48 * 1024)
#define CACHE_SLOTS   256  // direct-mapped by name hash; A + AAAA hit it twice

namespace {

struct CacheEntry {
    uint64_t hash;
    float logit;
};

classifier_info_t s_info{};  // status set by classifier_start()
mlfile_info_t s_model;
esp_partition_mmap_handle_t s_mmap;
hashset_t s_guard;
tflite::MicroInterpreter *s_interp;
TfLiteTensor *s_in;
TfLiteTensor *s_out;
float *s_features;
CacheEntry *s_cache;
SemaphoreHandle_t s_lock;  // held during inference; see classifier_suspend()

float sigmoid(float x)
{
    return 1.0f / (1.0f + expf(-x));
}

bool fail(const char *why)
{
    s_info.status = why;
    ESP_LOGW(TAG, "classifier off: %s", why);
    return false;
}

bool load()
{
    const esp_partition_t *part =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, MODEL_SUBTYPE, "model");
    if (!part) {
        return fail("no model partition");
    }
    const void *ptr;
    if (esp_partition_mmap(part, 0, part->size, ESP_PARTITION_MMAP_DATA, &ptr, &s_mmap) != ESP_OK) {
        return fail("mmap failed");
    }
    mlfile_result_t r = mlfile_parse(static_cast<const uint8_t *>(ptr), part->size, &s_model);
    if (r != MLFILE_OK) {
        esp_partition_munmap(s_mmap);
        return fail(mlfile_result_str(r));
    }
    hashset_init_sorted(&s_guard, s_model.guard, s_model.guard_count);

    const tflite::Model *model = tflite::GetModel(s_model.tflite);
    if (model->version() != TFLITE_SCHEMA_VERSION) {
        return fail("TFLite schema mismatch");
    }

    static tflite::MicroMutableOpResolver<4> resolver;
    resolver.AddFullyConnected();
    resolver.AddRelu();
    resolver.AddQuantize();
    resolver.AddDequantize();

    uint32_t psram = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
    auto *arena = static_cast<uint8_t *>(heap_caps_aligned_alloc(16, ARENA_BYTES, psram));
    s_features = static_cast<float *>(
        heap_caps_malloc(mlfeat_width(s_model.buckets) * sizeof(float), psram));
    s_cache = static_cast<CacheEntry *>(heap_caps_calloc(CACHE_SLOTS, sizeof(CacheEntry), psram));
    if (!arena || !s_features || !s_cache) {
        return fail("out of memory");
    }

    // The interpreter lives for the rest of the program.
    auto *interp = new tflite::MicroInterpreter(model, resolver, arena, ARENA_BYTES);
    if (interp->AllocateTensors() != kTfLiteOk) {
        return fail("tensor allocation failed");
    }
    s_interp = interp;
    s_in = interp->input(0);
    s_out = interp->output(0);
    if (s_in->type != kTfLiteInt8 || s_out->type != kTfLiteInt8 ||
        s_in->dims->data[s_in->dims->size - 1] != (int)mlfeat_width(s_model.buckets)) {
        return fail("unexpected model input/output");
    }

    s_info.buckets = s_model.buckets;
    s_info.flag_p = sigmoid(s_model.flag_logit);
    s_info.block_p = sigmoid(s_model.block_logit);
    s_info.guard_sites = s_model.guard_count;
    s_info.built_at = s_model.built_at;
    s_info.serial = s_model.serial;
    s_info.test_recall = s_model.test_recall;
    s_info.test_fpr = s_model.test_fpr;
    s_info.model_bytes = s_model.tflite_len;
    s_info.status = "ok";
    return true;
}

// Model output: a logit (the sigmoid is applied here, not in int8).
float infer(const char *name)
{
    mlfeat_extract(name, s_model.buckets, s_features);
    const float scale = s_in->params.scale;
    const int zero = s_in->params.zero_point;
    int8_t *q = s_in->data.int8;
    const size_t n = mlfeat_width(s_model.buckets);
    for (size_t i = 0; i < n; i++) {
        int v = (int)lroundf(s_features[i] / scale) + zero;
        q[i] = (int8_t)(v < -128 ? -128 : v > 127 ? 127 : v);
    }
    if (s_interp->Invoke() != kTfLiteOk) {
        return NAN;
    }
    return (s_out->data.int8[0] - s_out->params.zero_point) * s_out->params.scale;
}

bool ends_with(const char *s, size_t n, const char *suffix)
{
    size_t m = strlen(suffix);
    return n >= m && memcmp(s + n - m, suffix, m) == 0;
}

// Names the model wasn't trained for, or must never touch.
bool skip(const char *name)
{
    size_t n = strlen(name);
    if (n < 4 || !strchr(name, '.')) {
        return true;  // single-label / local names
    }
    static const char *const local[] = {".arpa", ".local", ".lan", ".home", ".internal",
                                        ".localdomain", ".test", ".invalid"};
    for (const char *s : local) {
        if (ends_with(name, n, s)) {
            return true;  // reverse lookups and LAN names
        }
    }
    return hashset_matches(&s_guard, name);  // under a popular site
}

classifier_verdict_t apply_mode(classifier_verdict_t v)
{
#if CONFIG_POCKETHOLE_AI_MODE_FLAG
    return v == CLASSIFIER_BLOCK ? CLASSIFIER_FLAG : v;
#elif CONFIG_POCKETHOLE_AI_MODE_AGGRESSIVE
    return v == CLASSIFIER_FLAG ? CLASSIFIER_BLOCK : v;
#else
    return v;  // auto: block only very confident scores
#endif
}

}  // namespace

extern "C" esp_err_t classifier_start(void)
{
#if CONFIG_POCKETHOLE_AI_MODE_OFF
    s_info.status = "turned off in menuconfig";
    return ESP_OK;
#else
    s_lock = xSemaphoreCreateMutex();
    if (!load()) {
        return ESP_FAIL;
    }
    int64_t t0 = esp_timer_get_time();
    float x = infer("pockethole-selftest.example.org");  // warm-up + timing
    s_info.last_us = (uint32_t)(esp_timer_get_time() - t0);
    s_info.ready = !isnan(x);
    ESP_LOGI(TAG, "model %lu KB, %lu buckets, %lu guard sites, flag p>=%.4f, block p>=%.4f, "
                  "%lu us/inference; trained recall %.1f%% at %.2f%% false positives on unseen sites",
             (unsigned long)(s_model.tflite_len / 1024), (unsigned long)s_model.buckets,
             (unsigned long)s_model.guard_count, s_info.flag_p, s_info.block_p,
             (unsigned long)s_info.last_us, 100.0 * s_model.test_recall, 100.0 * s_model.test_fpr);
    return s_info.ready ? ESP_OK : ESP_FAIL;
#endif
}

extern "C" bool classifier_ready(void)
{
    return s_info.ready;
}

extern "C" classifier_verdict_t classifier_check(const char *name, float *prob)
{
    if (prob) {
        *prob = -1.0f;
    }
    if (!s_info.ready) {
        return CLASSIFIER_SKIP;
    }
    if (skip(name)) {
        s_info.skipped++;
        return CLASSIFIER_SKIP;
    }

    uint64_t h = hashset_hash(name, strlen(name));
    CacheEntry &c = s_cache[h % CACHE_SLOTS];
    float logit;
    if (c.hash == h && h != 0) {
        s_info.cache_hits++;
        logit = c.logit;
    } else {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (!s_info.ready) {  // suspended while we waited
            xSemaphoreGive(s_lock);
            return CLASSIFIER_SKIP;
        }
        int64_t t0 = esp_timer_get_time();
        logit = infer(name);
        xSemaphoreGive(s_lock);
        s_info.last_us = (uint32_t)(esp_timer_get_time() - t0);
        s_info.scored++;
        if (isnan(logit)) {
            return CLASSIFIER_SKIP;
        }
        c.hash = h;
        c.logit = logit;
    }
    if (prob) {
        *prob = sigmoid(logit);
    }

    classifier_verdict_t v = logit >= s_model.block_logit  ? CLASSIFIER_BLOCK
                             : logit >= s_model.flag_logit ? CLASSIFIER_FLAG
                                                           : CLASSIFIER_CLEAN;
    v = apply_mode(v);
    if (v == CLASSIFIER_BLOCK) {
        s_info.blocked++;
    } else if (v == CLASSIFIER_FLAG) {
        s_info.flagged++;
    }
    return v;
}

extern "C" void classifier_suspend(void)
{
    if (!s_lock) {
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_info.ready = false;
    s_info.status = "suspended for update";
    xSemaphoreGive(s_lock);
}

extern "C" void classifier_get_info(classifier_info_t *out)
{
    *out = s_info;
    if (!out->status) {
        out->status = "not started";
    }
}
