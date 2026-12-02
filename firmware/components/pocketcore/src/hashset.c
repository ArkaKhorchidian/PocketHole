#include "hashset.h"

#include <stdlib.h>
#include <string.h>

uint64_t hashset_hash(const char *s, size_t len)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') {
            c = (unsigned char)(c - 'A' + 'a');
        }
        h ^= c;
        h *= 0x100000001b3ULL;
    }
    return h;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

bool hashset_init_from_strings(hashset_t *set, const char *const *domains, size_t n)
{
    memset(set, 0, sizeof(*set));
    if (n == 0) {
        return true;
    }
    uint64_t *arr = malloc(n * sizeof(uint64_t));
    if (!arr) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        arr[i] = hashset_hash(domains[i], strlen(domains[i]));
    }
    qsort(arr, n, sizeof(uint64_t), cmp_u64);

    size_t unique = 0;
    for (size_t i = 0; i < n; i++) {
        if (unique == 0 || arr[unique - 1] != arr[i]) {
            arr[unique++] = arr[i];
        }
    }
    set->hashes = arr;
    set->count = unique;
    set->owned = arr;
    return true;
}

void hashset_init_sorted(hashset_t *set, const uint64_t *sorted, size_t n)
{
    memset(set, 0, sizeof(*set));
    set->hashes = sorted;
    set->count = n;
}

void hashset_free(hashset_t *set)
{
    free(set->owned);
    memset(set, 0, sizeof(*set));
}

void hashset_attach_bloom(hashset_t *set, bloom_t *b)
{
    for (size_t i = 0; i < set->count; i++) {
        bloom_add(b, set->hashes[i]);
    }
    set->bloom = b;
}

static bool contains_hash(const hashset_t *set, uint64_t h)
{
    if (set->bloom && !bloom_maybe(set->bloom, h)) {
        return false;
    }
    size_t lo = 0, hi = set->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t v = set->hashes[mid];
        if (v == h) {
            return true;
        }
        if (v < h) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return false;
}

bool hashset_contains_exact(const hashset_t *set, const char *domain)
{
    return contains_hash(set, hashset_hash(domain, strlen(domain)));
}

bool hashset_matches(const hashset_t *set, const char *domain)
{
    if (set->count == 0 || !domain || !*domain) {
        return false;
    }
    // Walk "a.b.example.com" -> "b.example.com" -> "example.com" -> "com".
    const char *p = domain;
    while (*p) {
        if (contains_hash(set, hashset_hash(p, strlen(p)))) {
            return true;
        }
        const char *dot = strchr(p, '.');
        if (!dot) {
            break;
        }
        p = dot + 1;
    }
    return false;
}
