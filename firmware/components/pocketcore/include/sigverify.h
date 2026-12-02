// ECDSA P-256 / SHA-256 signature check for update manifests (mbedTLS).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// `pubkey_pem` is a PEM "PUBLIC KEY" (NUL-terminated); `sig` is a DER-encoded
// ECDSA signature over SHA-256(msg).
bool sig_verify_p256(const char *pubkey_pem, const uint8_t *msg, size_t msg_len,
                     const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif
