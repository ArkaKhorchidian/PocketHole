// Bloom filter over the same 64-bit domain hashes the hash set stores.
// Sits in RAM in front of the flash binary search: most DNS names are not on
// the list, and the filter answers "definitely not" without touching flash.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *bits;
    uint32_t nbits;
    uint8_t k;
} bloom_t;

// Number of hash functions that minimises false positives for n items.
uint8_t bloom_optimal_k(uint32_t nbits, uint32_t n);

// `bits` must hold nbits/8 bytes; it is zeroed here.
void bloom_init(bloom_t *b, uint8_t *bits, uint32_t nbits, uint8_t k);

void bloom_add(bloom_t *b, uint64_t h);

// false = definitely absent; true = maybe present.
bool bloom_maybe(const bloom_t *b, uint64_t h);

#ifdef __cplusplus
}
#endif
