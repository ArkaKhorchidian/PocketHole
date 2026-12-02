#include "blfile.h"

#include <string.h>

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t blfile_crc32(const uint8_t *data, size_t len)
{
    static uint32_t table[256];
    static int ready;
    if (!ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            }
            table[i] = c;
        }
        ready = 1;  // benign race: every writer stores identical values
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

blfile_result_t blfile_parse(const uint8_t *data, size_t len, blfile_info_t *out)
{
    memset(out, 0, sizeof(*out));
    if (len < BLFILE_HEADER_SIZE || memcmp(data, "PHBL", 4) != 0) {
        return BLFILE_NO_IMAGE;
    }
    if (rd16(data + 4) != BLFILE_VERSION || rd16(data + 6) != BLFILE_HEADER_SIZE) {
        return BLFILE_BAD_VERSION;
    }
    uint32_t count = rd32(data + 8);
    if (count > (len - BLFILE_HEADER_SIZE) / 8) {
        return BLFILE_TRUNCATED;
    }
    const uint8_t *payload = data + BLFILE_HEADER_SIZE;
    if (((uintptr_t)payload & 7u) != 0) {
        return BLFILE_MISALIGNED;
    }
    if (blfile_crc32(payload, (size_t)count * 8) != rd32(data + 16)) {
        return BLFILE_BAD_CRC;
    }
    const uint64_t *h = (const uint64_t *)payload;
    for (uint32_t i = 1; i < count; i++) {
        if (h[i] <= h[i - 1]) {
            return BLFILE_NOT_SORTED;
        }
    }
    out->hashes = h;
    out->count = count;
    out->built_at = rd32(data + 12);
    out->serial = rd32(data + 20);
    return BLFILE_OK;
}

const char *blfile_result_str(blfile_result_t r)
{
    switch (r) {
    case BLFILE_OK:          return "ok";
    case BLFILE_NO_IMAGE:    return "no image";
    case BLFILE_BAD_VERSION: return "unsupported version";
    case BLFILE_TRUNCATED:   return "truncated";
    case BLFILE_BAD_CRC:     return "CRC mismatch";
    case BLFILE_NOT_SORTED:  return "hashes not sorted";
    case BLFILE_MISALIGNED:  return "misaligned";
    default:                 return "?";
    }
}
