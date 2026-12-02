#include "bloom.h"

#include <string.h>

// Kirsch-Mitzenmacher double hashing: g_i = h1 + i*h2, derived from the one
// 64-bit FNV hash we already have. The FNV halves are remixed first so the
// two halves are independent enough for bit selection.
static uint64_t mix64(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

uint8_t bloom_optimal_k(uint32_t nbits, uint32_t n)
{
    if (n == 0) {
        return 1;
    }
    // k = ln2 * m / n, rounded, clamped to [1, 8].
    uint32_t k = (uint32_t)((693ULL * nbits / n + 500) / 1000);
    if (k < 1) k = 1;
    if (k > 8) k = 8;
    return (uint8_t)k;
}

void bloom_init(bloom_t *b, uint8_t *bits, uint32_t nbits, uint8_t k)
{
    b->bits = bits;
    b->nbits = nbits;
    b->k = k;
    memset(bits, 0, nbits / 8);
}

void bloom_add(bloom_t *b, uint64_t h)
{
    uint64_t m = mix64(h);
    uint32_t h1 = (uint32_t)m, h2 = (uint32_t)(m >> 32) | 1u;
    for (uint8_t i = 0; i < b->k; i++) {
        uint32_t bit = (h1 + i * h2) % b->nbits;
        b->bits[bit >> 3] |= (uint8_t)(1u << (bit & 7));
    }
}

bool bloom_maybe(const bloom_t *b, uint64_t h)
{
    uint64_t m = mix64(h);
    uint32_t h1 = (uint32_t)m, h2 = (uint32_t)(m >> 32) | 1u;
    for (uint8_t i = 0; i < b->k; i++) {
        uint32_t bit = (h1 + i * h2) % b->nbits;
        if (!(b->bits[bit >> 3] & (1u << (bit & 7)))) {
            return false;
        }
    }
    return true;
}
