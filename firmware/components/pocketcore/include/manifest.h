// Update manifest: what the update service currently offers. One small text
// file whose last line carries the signature, so it can be replaced
// atomically on the server:
//
//   pockethole-manifest 1
//   seq 42                       monotonic; devices refuse anything older
//   issued 1796200000            unix seconds (informational)
//   blocklist <serial> <size> <sha256 hex> <url>
//   model <serial> <size> <sha256 hex> <url>
//   firmware <version> <size> <sha256 hex> <url>
//   sig <hex DER ECDSA P-256 signature over every byte before this line>
//
// Unknown lines are ignored so the format can grow. Written by
// tools/publish/make_manifest.py.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MANIFEST_URL_LEN 256
#define MANIFEST_VER_LEN 24

typedef struct {
    bool present;
    uint32_t serial;                 // blocklist / model
    char version[MANIFEST_VER_LEN];  // firmware ("0.8.0")
    uint32_t size;
    uint8_t sha256[32];
    char url[MANIFEST_URL_LEN];
} manifest_artifact_t;

typedef struct {
    uint32_t seq;
    uint32_t issued;
    manifest_artifact_t blocklist;
    manifest_artifact_t model;
    manifest_artifact_t firmware;
} manifest_t;

// Parse `len` bytes. False if the header is wrong or any known line is
// malformed (a half-understood manifest is not acted on).
bool manifest_parse(const char *text, size_t len, manifest_t *out);

// Split off the trailing "sig <hex>" line: *body_len gets the length of the
// signed part, `sig` (sig_cap bytes) the decoded DER signature. False if
// there is no well-formed signature line at the end.
bool manifest_split_signature(const char *text, size_t len, size_t *body_len,
                              uint8_t *sig, size_t sig_cap, size_t *sig_len);

// Compare dotted numeric versions ("0.10.1" > "0.9.7"); a leading "v" is
// ignored. Returns <0, 0 or >0.
int manifest_version_compare(const char *a, const char *b);

#ifdef __cplusplus
}
#endif
