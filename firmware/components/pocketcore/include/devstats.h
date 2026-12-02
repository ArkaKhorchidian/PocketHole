// Per-device DNS statistics for the dashboard: queries, blocked count and
// most-blocked domains per client, plus a global most-blocked list.
//
// Top-k lists use the Space-Saving algorithm: fixed memory, and any domain
// blocked more than (total / k) times is guaranteed to be listed. Counts of
// entries that replaced an evicted one may be overestimated by at most the
// evicted count.
//
// Plain C, not thread-safe: the DNS proxy owns one and hands out snapshots.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DEVSTATS_MAX_DEVICES 16
#define DEVSTATS_DEVICE_TOP  8
#define DEVSTATS_GLOBAL_TOP  24
#define DEVSTATS_NAME_LEN    64

typedef struct {
    char name[DEVSTATS_NAME_LEN];
    uint32_t count;
} devstats_top_t;

typedef struct {
    bool used;
    uint32_t ip;            // network byte order
    uint32_t queries;
    uint32_t blocked;
    uint32_t first_seen_s;
    uint32_t last_seen_s;
    devstats_top_t top[DEVSTATS_DEVICE_TOP];
} devstats_device_t;

typedef struct {
    devstats_device_t dev[DEVSTATS_MAX_DEVICES];
    devstats_top_t global[DEVSTATS_GLOBAL_TOP];
} devstats_t;

void devstats_init(devstats_t *s);

// Record one query from `ip`. `blocked_name` is the blocked domain, or NULL
// if the query was answered normally. A full device table evicts the device
// seen least recently.
void devstats_record(devstats_t *s, uint32_t ip, const char *blocked_name, uint32_t now_s);

// Sort a top-k list by count, highest first (entries with count 0 last).
// Returns how many are non-empty.
int devstats_sort_top(devstats_top_t *top, int k);

// Find a device by address (NULL if unknown).
const devstats_device_t *devstats_find(const devstats_t *s, uint32_t ip);

#ifdef __cplusplus
}
#endif
