// Sorted set of 64-bit domain hashes with suffix matching.
//
// Plain C, no ESP-IDF dependencies, so it can be unit-tested on the host.
// Today the set is built in RAM from a string list; later the cloud builder
// will ship a pre-sorted hash file that is memory-mapped from the
// "blocklist" flash partition and passed to hashset_init_sorted().
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bloom.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint64_t *hashes;  // sorted ascending, unique
    size_t count;
    uint64_t *owned;         // non-NULL if we malloc'd the array
    const bloom_t *bloom;    // optional prefilter; NULL = always search
} hashset_t;

// 64-bit FNV-1a over a lowercase domain name (no trailing dot).
uint64_t hashset_hash(const char *s, size_t len);

// Build a set from a list of domain strings. Returns false on OOM.
bool hashset_init_from_strings(hashset_t *set, const char *const *domains, size_t n);

// Use an already sorted, de-duplicated hash array (e.g. mmapped from flash).
// The array must outlive the set.
void hashset_init_sorted(hashset_t *set, const uint64_t *sorted, size_t n);

void hashset_free(hashset_t *set);

// Fill `b` (already bloom_init'ed) with every hash in the set and attach it,
// so lookups that miss the filter skip the binary search.
void hashset_attach_bloom(hashset_t *set, bloom_t *b);

// Exact match on the full name.
bool hashset_contains_exact(const hashset_t *set, const char *domain);

// True if the domain or any parent domain is in the set, e.g. a set holding
// "doubleclick.net" matches "ad.doubleclick.net" but not "notdoubleclick.net".
bool hashset_matches(const hashset_t *set, const char *domain);

#ifdef __cplusplus
}
#endif
