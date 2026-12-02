// Feature extraction for the on-device domain classifier. The training
// script (tools/ml/features.py) implements exactly the same thing; host tests
// compare the two on shared test vectors.
//
// Spec, version 1. For a lowercase domain name without trailing dot:
//
//   Hashed sparse part, `buckets` binary slots:
//     - character n-grams (n = 3, 4, 5) of "^" + name + "$"
//     - every label                       ("ads" in ads.example.com)
//     - the leftmost label, tagged apart  (only for names with 3+ labels)
//     Each feature sets slot fnv1a32(tag + text) % buckets to 1, where tag
//     is one byte: the n for n-grams, 'L' for labels, 'F' for the leftmost.
//
//   Dense numeric part, MLFEAT_NUMERIC slots after the hashed ones:
//     0 length / 64            (capped at 2)
//     1 label count / 8        (capped at 2)
//     2 digit fraction
//     3 hyphen count / 4       (capped at 2)
//     4 character entropy / 5  (Shannon, bits per char)
//     5 longest label / 32     (capped at 2)
//     6 vowel fraction of letters
//     7 longest consonant run / 8 (capped at 2)
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MLFEAT_VERSION  1
#define MLFEAT_NUMERIC  8
#define MLFEAT_NGRAM_MIN 3
#define MLFEAT_NGRAM_MAX 5

uint32_t mlfeat_fnv1a32(uint8_t tag, const char *s, size_t len);

// Total input width for a given bucket count.
static inline size_t mlfeat_width(uint32_t buckets)
{
    return (size_t)buckets + MLFEAT_NUMERIC;
}

// Fill `out` (mlfeat_width(buckets) floats). Returns the number of distinct
// hashed slots set.
int mlfeat_extract(const char *name, uint32_t buckets, float *out);

#ifdef __cplusplus
}
#endif
