#include "blocklist_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blfile.h"
#include "bloom.h"
#include "default_blocklist.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "sdkconfig.h"

static const char *TAG = "blocklist";

#define BLOCKLIST_SUBTYPE   0x40
#define HEAP_RESERVE_BYTES  (48 * 1024)  // internal RAM left for sockets, httpd, TLS
#define BLOOM_MIN_BYTES     (4 * 1024)

static blocklist_info_t s_info = {.flash_status = "not loaded"};
static esp_partition_mmap_handle_t s_mmap;
static bloom_t s_bloom;

static bool load_from_flash(hashset_t *set)
{
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, BLOCKLIST_SUBTYPE, "blocklist");
    if (!part) {
        s_info.flash_status = "no blocklist partition";
        return false;
    }

    const void *ptr;
    esp_err_t err = esp_partition_mmap(part, 0, part->size, ESP_PARTITION_MMAP_DATA, &ptr, &s_mmap);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "mmap failed: %s", esp_err_to_name(err));
        s_info.flash_status = "mmap failed";
        return false;
    }

    int64_t t0 = esp_timer_get_time();
    blfile_info_t bi;
    blfile_result_t r = blfile_parse(ptr, part->size, &bi);
    int64_t dt = esp_timer_get_time() - t0;
    if (r != BLFILE_OK || bi.count == 0) {
        s_info.flash_status = r != BLFILE_OK ? blfile_result_str(r) : "empty image";
        esp_partition_munmap(s_mmap);
        return false;
    }

    hashset_init_sorted(set, bi.hashes, bi.count);
    s_info.from_flash = true;
    s_info.count = bi.count;
    s_info.built_at = bi.built_at;
    s_info.serial = bi.serial;
    s_info.flash_status = "ok";
    ESP_LOGI(TAG, "flash list: %lu domains, serial %lu, built %lu (verified in %lld ms)",
             (unsigned long)bi.count, (unsigned long)bi.serial, (unsigned long)bi.built_at, dt / 1000);
    return true;
}

esp_err_t blocklist_load(hashset_t *set)
{
    if (load_from_flash(set)) {
        return ESP_OK;
    }
    ESP_LOGW(TAG, "flash list unavailable (%s); using built-in seed list. "
                  "Run tools/build_blocklist.py, then idf.py blocklist-flash",
             s_info.flash_status);
    if (!hashset_init_from_strings(set, pockethole_default_blocklist,
                                   pockethole_default_blocklist_len)) {
        return ESP_ERR_NO_MEM;
    }
    s_info.from_flash = false;
    s_info.count = set->count;
    return ESP_OK;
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

void blocklist_attach_bloom(hashset_t *set)
{
    if (set->count < 1000) {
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
    const char *where = (caps & MALLOC_CAP_SPIRAM) ? "PSRAM" : "internal RAM";
    uint8_t *bits = heap_caps_malloc(bytes, caps);
    if (!bits) {
        ESP_LOGW(TAG, "no Bloom filter: allocation of %u B failed", (unsigned)bytes);
        return;
    }

    uint32_t before_ns = bench_miss_ns(set);
    uint32_t nbits = (uint32_t)bytes * 8;
    uint8_t k = bloom_optimal_k(nbits, (uint32_t)set->count);
    int64_t t0 = esp_timer_get_time();
    bloom_init(&s_bloom, bits, nbits, k);
    hashset_attach_bloom(set, &s_bloom);
    int64_t build_ms = (esp_timer_get_time() - t0) / 1000;
    uint32_t after_ns = bench_miss_ns(set);

    s_info.bloom_bytes = (uint32_t)bytes;
    s_info.bloom_k = k;
    ESP_LOGI(TAG, "Bloom filter: %u KB in %s, k=%u, %.1f bits/domain, built in %lld ms; "
                  "miss lookup %lu ns -> %lu ns",
             (unsigned)(bytes / 1024), where, k, (double)nbits / set->count, build_ms,
             (unsigned long)before_ns, (unsigned long)after_ns);
    if (bytes < want) {
        ESP_LOGW(TAG, "Bloom filter shrunk from %u KB to fit the heap", (unsigned)(want / 1024));
    }
}

void blocklist_get_info(blocklist_info_t *out)
{
    *out = s_info;
}
