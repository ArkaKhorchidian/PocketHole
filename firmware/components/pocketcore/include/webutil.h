// Small helpers for the setup portal's HTTP API. Plain C, host-testable.
#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Find `key` in an application/x-www-form-urlencoded body ("a=1&b=x%20y")
// and URL-decode its value into `out` (NUL-terminated). Returns false if the
// key is missing, the value is malformed (bad %XX, embedded NUL), or the
// decoded value does not fit in out_sz - 1 bytes.
bool form_get_field(const char *body, const char *key, char *out, size_t out_sz);

// Escape `len` bytes of `in` for use inside a JSON string literal (quotes not
// included). Control characters become \uXXXX; bytes >= 0x80 pass through.
// Returns false if the result does not fit in out_sz (out is still
// NUL-terminated).
bool json_escape(const char *in, size_t len, char *out, size_t out_sz);

// Turn user input ("https://Ads.Example.com:443/x", "*.example.com.") into
// a bare lowercase domain ("ads.example.com"). Returns false unless the
// result is a valid name with at least two labels that fits in out_sz.
bool domain_normalize(const char *in, char *out, size_t out_sz);

#ifdef __cplusplus
}
#endif
