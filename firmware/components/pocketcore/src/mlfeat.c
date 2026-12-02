#include "mlfeat.h"

#include <math.h>
#include <string.h>

uint32_t mlfeat_fnv1a32(uint8_t tag, const char *s, size_t len)
{
    uint32_t h = 2166136261u;
    h ^= tag;
    h *= 16777619u;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static int set_slot(float *out, uint32_t buckets, uint8_t tag, const char *s, size_t len)
{
    uint32_t slot = mlfeat_fnv1a32(tag, s, len) % buckets;
    if (out[slot] == 0.0f) {
        out[slot] = 1.0f;
        return 1;
    }
    return 0;
}

static float cap(float v, float hi)
{
    return v > hi ? hi : v;
}

static int is_vowel(char c)
{
    return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u';
}

int mlfeat_extract(const char *name, uint32_t buckets, float *out)
{
    memset(out, 0, mlfeat_width(buckets) * sizeof(float));
    size_t len = strlen(name);
    if (len > 253) {
        len = 253;
    }
    int set = 0;

    // Character n-grams over "^name$".
    char padded[256];
    padded[0] = '^';
    memcpy(padded + 1, name, len);
    padded[len + 1] = '$';
    size_t plen = len + 2;
    for (size_t n = MLFEAT_NGRAM_MIN; n <= MLFEAT_NGRAM_MAX; n++) {
        for (size_t i = 0; i + n <= plen; i++) {
            set += set_slot(out, buckets, (uint8_t)n, padded + i, n);
        }
    }

    // Labels, plus the leftmost one tagged separately on 3+ label names.
    size_t labels = 0, longest = 0;
    const char *first = name;
    size_t first_len = 0;
    for (size_t i = 0, start = 0; i <= len; i++) {
        if (i == len || name[i] == '.') {
            size_t l = i - start;
            if (l) {
                set += set_slot(out, buckets, 'L', name + start, l);
                if (labels == 0) {
                    first = name + start;
                    first_len = l;
                }
                labels++;
                if (l > longest) {
                    longest = l;
                }
            }
            start = i + 1;
        }
    }
    if (labels >= 3) {
        set += set_slot(out, buckets, 'F', first, first_len);
    }

    // Numeric features.
    size_t digits = 0, hyphens = 0, letters = 0, vowels = 0, run = 0, max_run = 0;
    unsigned counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        counts[c]++;
        if (c >= '0' && c <= '9') {
            digits++;
        } else if (c == '-') {
            hyphens++;
        }
        if (c >= 'a' && c <= 'z') {
            letters++;
            if (is_vowel((char)c)) {
                vowels++;
                run = 0;
            } else if (++run > max_run) {
                max_run = run;
            }
        } else {
            run = 0;
        }
    }
    double entropy = 0.0;
    for (int c = 0; c < 256; c++) {
        if (counts[c]) {
            double p = (double)counts[c] / (double)len;
            entropy -= p * log2(p);
        }
    }

    float *num = out + buckets;
    num[0] = cap((float)len / 64.0f, 2.0f);
    num[1] = cap((float)labels / 8.0f, 2.0f);
    num[2] = len ? (float)digits / (float)len : 0.0f;
    num[3] = cap((float)hyphens / 4.0f, 2.0f);
    num[4] = (float)(entropy / 5.0);
    num[5] = cap((float)longest / 32.0f, 2.0f);
    num[6] = letters ? (float)vowels / (float)letters : 0.0f;
    num[7] = cap((float)max_run / 8.0f, 2.0f);
    return set;
}
