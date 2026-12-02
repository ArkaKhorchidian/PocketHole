#include "sigverify.h"

#include <string.h>

#include "mbedtls/ecp.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

bool sig_verify_p256(const char *pubkey_pem, const uint8_t *msg, size_t msg_len,
                     const uint8_t *sig, size_t sig_len)
{
    if (!pubkey_pem || !msg || !sig || sig_len == 0) {
        return false;
    }
    uint8_t hash[32];
    if (mbedtls_sha256(msg, msg_len, hash, 0) != 0) {
        return false;
    }

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    bool ok = false;
    // mbedtls_pk_parse_public_key wants the length including the NUL for PEM.
    if (mbedtls_pk_parse_public_key(&pk, (const unsigned char *)pubkey_pem,
                                    strlen(pubkey_pem) + 1) == 0 &&
        mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECDSA) &&
        mbedtls_pk_get_bitlen(&pk) == 256) {
        ok = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sig_len) == 0;
    }
    mbedtls_pk_free(&pk);
    return ok;
}
