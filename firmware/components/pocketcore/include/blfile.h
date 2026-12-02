// Blocklist image format, written by tools/build_blocklist.py:
//
//   0   char[4]  "PHBL"
//   4   u16      version (1)
//   6   u16      header size (32)
//   8   u32      hash count
//   12  u32      build time (unix seconds)
//   16  u32      CRC-32 (IEEE) of the hash array
//   20  u32      list serial
//   24  u8[8]    reserved
//   32  u64[n]   hashes, ascending, unique
//
// All fields little-endian. The hash array is used in place (memory-mapped
// from flash), which assumes a little-endian CPU like the ESP32.
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLFILE_HEADER_SIZE 32
#define BLFILE_VERSION     1

typedef struct {
    const uint64_t *hashes;
    uint32_t count;
    uint32_t built_at;
    uint32_t serial;
} blfile_info_t;

typedef enum {
    BLFILE_OK = 0,
    BLFILE_NO_IMAGE,      // wrong magic (e.g. erased flash)
    BLFILE_BAD_VERSION,
    BLFILE_TRUNCATED,     // count doesn't fit in the given length
    BLFILE_BAD_CRC,
    BLFILE_NOT_SORTED,    // hashes not strictly ascending
    BLFILE_MISALIGNED,    // hash array not 8-byte aligned in memory
} blfile_result_t;

// Validate an image (header, length, CRC and sort order) and point `out`
// at its hash array. `data` must stay valid while `out` is used.
blfile_result_t blfile_parse(const uint8_t *data, size_t len, blfile_info_t *out);

const char *blfile_result_str(blfile_result_t r);

// Standard CRC-32 (IEEE 802.3, as zlib.crc32).
uint32_t blfile_crc32(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
