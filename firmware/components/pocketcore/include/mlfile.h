// Classifier model image, written by tools/ml/train.py:
//
//   0   char[4]  "PHML"
//   4   u16      image version (1)
//   6   u16      header size (64)
//   8   u32      feature spec version (MLFEAT_VERSION)
//   12  u32      hashed feature buckets
//   16  u32      TFLite flatbuffer length
//   20  u32      CRC-32 (IEEE) of everything after the header
//   24  f32      flag threshold, as a logit (model output before sigmoid)
//   28  f32      block threshold, as a logit (>= flag threshold)
//   32  u32      build time (unix seconds)
//   36  u32      serial
//   40  f32      test recall at the flag threshold (unseen sites)
//   44  f32      test false-positive rate at the flag threshold
//   48  u32      guard offset (from the start of the image)
//   52  u32      guard count
//   56  u8[8]    reserved
//   64  ...      TFLite flatbuffer (16-byte aligned when mapped from flash)
//   ...          zero padding to 8 bytes
//   guard        sorted u64 FNV-1a hashes of popular sites (as in hashset.h):
//                names under these are never scored
//
// Little-endian, used in place on the ESP32-S3.
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MLFILE_HEADER_SIZE 64

typedef struct {
    const uint8_t *tflite;
    uint32_t tflite_len;
    uint32_t buckets;
    float flag_logit;
    float block_logit;
    const uint64_t *guard;
    uint32_t guard_count;
    uint32_t built_at;
    uint32_t serial;
    float test_recall;
    float test_fpr;
} mlfile_info_t;

typedef enum {
    MLFILE_OK = 0,
    MLFILE_NO_IMAGE,
    MLFILE_BAD_VERSION,
    MLFILE_FEATURE_MISMATCH,  // trained with a different feature spec
    MLFILE_TRUNCATED,
    MLFILE_BAD_CRC,
    MLFILE_BAD_PARAMS,
    MLFILE_BAD_GUARD,         // guard table misplaced or not sorted
} mlfile_result_t;

mlfile_result_t mlfile_parse(const uint8_t *data, size_t len, mlfile_info_t *out);

const char *mlfile_result_str(mlfile_result_t r);

#ifdef __cplusplus
}
#endif
