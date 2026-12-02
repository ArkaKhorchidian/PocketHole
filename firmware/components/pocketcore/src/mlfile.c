#include "mlfile.h"

#include <string.h>

#include "blfile.h"
#include "mlfeat.h"

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static float rdf32(const uint8_t *p)
{
    uint32_t u = rd32(p);
    float f;
    memcpy(&f, &u, 4);
    return f;
}

mlfile_result_t mlfile_parse(const uint8_t *data, size_t len, mlfile_info_t *out)
{
    memset(out, 0, sizeof(*out));
    if (len < MLFILE_HEADER_SIZE || memcmp(data, "PHML", 4) != 0) {
        return MLFILE_NO_IMAGE;
    }
    if ((data[4] | (data[5] << 8)) != 1 || (data[6] | (data[7] << 8)) != MLFILE_HEADER_SIZE) {
        return MLFILE_BAD_VERSION;
    }
    if (rd32(data + 8) != MLFEAT_VERSION) {
        return MLFILE_FEATURE_MISMATCH;
    }
    uint32_t buckets = rd32(data + 12);
    uint32_t n = rd32(data + 16);
    uint32_t guard_off = rd32(data + 48);
    uint32_t guard_count = rd32(data + 52);
    if (n > len - MLFILE_HEADER_SIZE) {
        return MLFILE_TRUNCATED;
    }
    size_t end = MLFILE_HEADER_SIZE + (size_t)n;
    if (guard_count) {
        if (guard_off < end || (guard_off & 7)) {
            return MLFILE_BAD_GUARD;
        }
        if (guard_off > len || guard_count > (len - guard_off) / 8) {
            return MLFILE_TRUNCATED;
        }
        end = guard_off + (size_t)guard_count * 8;
    }
    const uint8_t *blob = data + MLFILE_HEADER_SIZE;
    if (blfile_crc32(blob, end - MLFILE_HEADER_SIZE) != rd32(data + 20)) {
        return MLFILE_BAD_CRC;
    }
    float flag = rdf32(data + 24), block = rdf32(data + 28);
    if (buckets < 64 || buckets > 65536 || !(flag > -50.0f && flag < 50.0f) ||
        !(block >= flag && block < 50.0f)) {
        return MLFILE_BAD_PARAMS;
    }
    const uint64_t *guard = guard_count ? (const uint64_t *)(data + guard_off) : NULL;
    if (guard && ((uintptr_t)guard & 7)) {
        return MLFILE_BAD_GUARD;
    }
    for (uint32_t i = 1; i < guard_count; i++) {
        if (guard[i] <= guard[i - 1]) {
            return MLFILE_BAD_GUARD;
        }
    }
    out->tflite = blob;
    out->tflite_len = n;
    out->buckets = buckets;
    out->flag_logit = flag;
    out->block_logit = block;
    out->guard = guard;
    out->guard_count = guard_count;
    out->built_at = rd32(data + 32);
    out->serial = rd32(data + 36);
    out->test_recall = rdf32(data + 40);
    out->test_fpr = rdf32(data + 44);
    return MLFILE_OK;
}

const char *mlfile_result_str(mlfile_result_t r)
{
    switch (r) {
    case MLFILE_OK:               return "ok";
    case MLFILE_NO_IMAGE:         return "no model";
    case MLFILE_BAD_VERSION:      return "unsupported image version";
    case MLFILE_FEATURE_MISMATCH: return "feature spec mismatch";
    case MLFILE_TRUNCATED:        return "truncated";
    case MLFILE_BAD_CRC:          return "CRC mismatch";
    case MLFILE_BAD_PARAMS:       return "bad parameters";
    case MLFILE_BAD_GUARD:        return "bad guard table";
    default:                      return "?";
    }
}
