#include "blocklist_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blfile.h"
#include "bloom.h"
#include "default_blocklist.h"
#include "dns_proxy.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "sdkconfig.h"

static const char *TAG = "blocklist";

#define BLOCKLIST_SUBTYPE   ((esp_partition_subtype_t)0x40)
#define HEAP_RESERVE_BYTES  (48 * 1024)  // internal RAM left for sockets, httpd, TLS
#define BLOOM_MIN_BYTES     (4 * 1024)

// One loaded list: a mapped flash image (or the seed list) + its Bloom filter.
typedef struct {
    hashset_t set;
    bloom_t bloom;
    uint8_t *bloom_bits;
    const esp_partition_t *part;  // NULL for the built-in seed list
    esp_partition_mmap_handle_t mmap;
    blfile_info_t bi;
} slot_t;

static slot_t *s_active;
static blocklist_info_t s_info = {.flash_status = "not loaded", .slot = "none"};

static void slot_free(slot_t *s)
{
    if (!s) {
        return;
    }
    free(s->bloom_bits);
    if (s->part) {
        esp_partition_munmap(s->mmap);
    } else {
        hashset_free(&s->set);
    }
    free(s);
}

// Map and validate the image in `part`. NULL (with *why set) if unusable.
static slot_t *slot_from_flash(const esp_partition_t *part, const char **why)
{
    slot_t *s = calloc(1, sizeof(*s));
    if (!s) {
        *why = "out of memory";
        return NULL;
    }
    const void *ptr;
    if (esp_partition_mmap(part, 0, part->size, ESP_PARTITION_MMAP_DATA, &ptr, &s->mmap) != ESP_OK) {
        *why = "mmap failed";
        free(s);
        return NULL;
    }
    blfile_result_t r = blfile_parse(ptr, part->size, &s->bi);
    if (r != BLFILE_OK || s->bi.count == 0) {
        *why = r != BLFILE_OK ? blfile_result_str(r) : "empty image";
        esp_partition_munmap(s->mmap);
        free(s);
        return NULL;
    }
    s->part = part;
    hashset_init_sorted(&s->set, s->bi.hashes, s->bi.count);
    return s;
}

static slot_t *slot_seed(void)
{
    slot_t *s = calloc(1, sizeof(*s));
    if (s && !hashset_init_from_strings(&s->set, pockethole_default_blocklist,
                                        pockethole_default_blocklist_len)) {
        free(s);
        s = NULL;
    }
    return s;
}

static const esp_partition_t *find(const char *label)
{
    return esp_partition_find_first(ESP_PARTITION_TYPE_DATA, BLOCKLIST_SUBTYPE, label);
}

static void publish_info(const slot_t *s)
{
    s_info.from_flash = s->part != NULL;
    s_info.slot = s->part ? s->part->label : "built-in";
    s_info.count = (uint32_t)s->set.count;
    s_info.built_at = s->part ? s->bi.built_at : 0;
    s_info.serial = s->part ? s->bi.serial : 0;
    s_info.bloom_bytes = s->bloom_bits ? s->bloom.nbits / 8 : 0;
    s_info.bloom_k = s->bloom_bits ? s->bloom.k : 0;
    if (s->part) {
        s_info.flash_status = "ok";
    }
}

esp_err_t blocklist_load(void)
{
    const char *labels[] = {"blocklist", "blocklist_b"};
    slot_t *best = NULL;
    const char *why = "no blocklist partition";
    for (int i = 0; i < 2; i++) {
        const esp_partition_t *p = find(labels[i]);
        if (!p) {
            continue;
        }
        const char *w = NULL;
        int64_t t0 = esp_timer_get_time();
        slot_t *s = slot_from_flash(p, &w);
        if (!s) {
            ESP_LOGI(TAG, "%s: %s", labels[i], w);
            if (i == 0) {
                why = w;
            }
            continue;
        }
        ESP_LOGI(TAG, "%s: %lu domains, serial %lu (verified in %lld ms)", labels[i],
                 (unsigned long)s->bi.count, (unsigned long)s->bi.serial,
                 (esp_timer_get_time() - t0) / 1000);
        // Newest wins, so a USB-flashed list and a cloud update never fight.
        if (!best || s->bi.serial > best->bi.serial ||
            (s->bi.serial == best->bi.serial && s->bi.built_at > best->bi.built_at)) {
            slot_free(best);
            best = s;
        } else {
            slot_free(s);
        }
    }
    if (!best) {
        ESP_LOGW(TAG, "flash list unavailable (%s); using built-in seed list. "
                      "Run tools/build_blocklist.py, then idf.py blocklist-flash", why);
        s_info.flash_status = why;
        best = slot_seed();
        if (!best) {
            return ESP_ERR_NO_MEM;
        }
    }
    s_active = best;
    publish_info(best);
    ESP_LOGI(TAG, "using %s: %lu domains", s_info.slot, (unsigned long)s_info.count);
    return ESP_OK;
}

const hashset_t *blocklist_set(void)
{
    return s_active ? &s_active->set : NULL;
}

// Average time for hashset_matches() on names that are not on the list
// (the common case), so the Bloom filter's effect shows up in the boot log.
static uint32_t bench_miss_ns(const hashset_t *set)
{
    char name[48];
    const int n = 2000;
    int64_t t0 = esp_timer_get_time();
    for (int i = 0; i < n; i++) {
        snprintf(name, sizeof(name), "img%d.cdn%d.pockethole-bench.net", i, i % 7);
        (void)hashset_matches(set, name);
    }
    return (uint32_t)((esp_timer_get_time() - t0) * 1000 / n);
}

static void build_bloom(slot_t *s, bool bench)
{
    if (s->set.count < 1000) {
        return;  // binary search over a tiny list is already trivial
    }
    size_t want = (size_t)CONFIG_POCKETHOLE_BLOOM_KB * 1024;
    if (want == 0) {
        return;
    }
    // Prefer PSRAM: it's plentiful and the filter isn't latency-critical. Fall
    // back to internal RAM, keeping a reserve for the network stack.
    uint32_t caps = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
    size_t reserve = 0;
    if (heap_caps_get_free_size(caps) < BLOOM_MIN_BYTES) {
        caps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
        reserve = HEAP_RESERVE_BYTES;
    }
    size_t largest = heap_caps_get_largest_free_block(caps);
    size_t free_total = heap_caps_get_free_size(caps);
    size_t can = free_total > reserve ? free_total - reserve : 0;
    size_t bytes = want;
    if (bytes > can) bytes = can;
    if (bytes > largest) bytes = largest;
    bytes &= ~(size_t)3;
    if (bytes < BLOOM_MIN_BYTES) {
        ESP_LOGW(TAG, "no Bloom filter: only %u B free (largest block %u B)",
                 (unsigned)free_total, (unsigned)largest);
        return;
    }
    uint8_t *bits = heap_caps_malloc(bytes, caps);
    if (!bits) {
        ESP_LOGW(TAG, "no Bloom filter: allocation of %u B failed", (unsigned)bytes);
        return;
    }

    uint32_t before_ns = bench ? bench_miss_ns(&s->set) : 0;
    uint32_t nbits = (uint32_t)bytes * 8;
    uint8_t k = bloom_optimal_k(nbits, (uint32_t)s->set.count);
    int64_t t0 = esp_timer_get_time();
    bloom_init(&s->bloom, bits, nbits, k);
    hashset_attach_bloom(&s->set, &s->bloom);
    s->bloom_bits = bits;
    int64_t build_ms = (esp_timer_get_time() - t0) / 1000;
    uint32_t after_ns = bench ? bench_miss_ns(&s->set) : 0;

    ESP_LOGI(TAG, "Bloom filter: %u KB in %s, k=%u, %.1f bits/domain, built in %lld ms%s",
             (unsigned)(bytes / 1024), (caps & MALLOC_CAP_SPIRAM) ? "PSRAM" : "internal RAM", k,
             (double)nbits / s->set.count, build_ms, bench ? "" : " (update)");
    if (bench) {
        ESP_LOGI(TAG, "miss lookup %lu ns -> %lu ns", (unsigned long)before_ns,
                 (unsigned long)after_ns);
    }
    if (bytes < want) {
        ESP_LOGW(TAG, "Bloom filter shrunk from %u KB to fit the heap", (unsigned)(want / 1024));
    }
}

void blocklist_attach_bloom(void)
{
    if (s_active) {
        build_bloom(s_active, true);
        publish_info(s_active);
    }
}

const esp_partition_t *blocklist_update_target(void)
{
    const esp_partition_t *a = find("blocklist"), *b = find("blocklist_b");
    if (s_active && s_active->part == a) {
        return b;
    }
    if (s_active && s_active->part == b) {
        return a;
    }
    return b ? b : a;  // on the seed list: either; prefer leaving A to USB flashing
}

esp_err_t blocklist_activate(const esp_partition_t *part)
{
    const char *why = NULL;
    slot_t *next = slot_from_flash(part, &why);
    if (!next) {
        ESP_LOGW(TAG, "update in %s rejected: %s", part->label, why);
        return ESP_ERR_INVALID_STATE;
    }
    build_bloom(next, false);  // before the swap, so lookups never see it half-built

    // The proxy holds its list lock during lookups, so once this returns the
    // previous list is no longer in use and can be released.
    const hashset_t *prev = dns_proxy_set_blocklist(&next->set);
    slot_t *old = s_active;
    s_active = next;
    publish_info(next);
    if (old && prev == &old->set) {
        slot_free(old);
    }
    ESP_LOGI(TAG, "switched to %s: %lu domains, serial %lu", part->label,
             (unsigned long)next->bi.count, (unsigned long)next->bi.serial);
    return ESP_OK;
}

void blocklist_get_info(blocklist_info_t *out)
{
    *out = s_info;
}
