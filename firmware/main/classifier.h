// On-device domain classifier (TensorFlow Lite Micro). Scores names that
// aren't on any list, so the DNS proxy can block or flag new ad and tracking
// domains. Model + popular-site guard: flash partition "model", written by
// tools/ml/train.py.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CLASSIFIER_SKIP = 0,  // not scored: model off, popular site, reverse lookup, ...
    CLASSIFIER_CLEAN,
    CLASSIFIER_FLAG,      // above the flag threshold (~0.1% false positives)
    CLASSIFIER_BLOCK,     // above the block threshold (~0.01% false positives)
} classifier_verdict_t;

typedef struct {
    bool ready;
    const char *status;     // "ok" or why the model isn't loaded
    uint32_t buckets;
    float flag_p;           // thresholds as probabilities
    float block_p;
    uint32_t guard_sites;
    uint32_t built_at;
    uint32_t serial;        // model image serial (update ordering)
    float test_recall;      // from training: flag-threshold recall on unseen sites
    float test_fpr;
    uint32_t model_bytes;
    uint32_t scored;        // inferences run
    uint32_t cache_hits;
    uint32_t skipped;       // guard / reverse lookups / etc.
    uint32_t flagged;
    uint32_t blocked;
    uint32_t last_us;       // duration of the most recent inference
} classifier_info_t;

// Load and validate the model; failure leaves the classifier off (the DNS
// proxy then relies on the blocklist alone).
esp_err_t classifier_start(void);

bool classifier_ready(void);

// Classify a name that is on no list and not allow-listed. `prob` (optional)
// receives the model's probability, or -1 if not scored. Not thread-safe:
// called only from the DNS task.
classifier_verdict_t classifier_check(const char *name, float *prob);

void classifier_get_info(classifier_info_t *out);

// Stop scoring before the model partition is rewritten (by the updater; the
// device reboots afterwards). Waits for an inference in progress to finish.
void classifier_suspend(void);

#ifdef __cplusplus
}
#endif
