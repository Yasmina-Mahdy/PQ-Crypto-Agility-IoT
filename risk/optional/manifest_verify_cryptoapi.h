#ifndef RV2_MANIFEST_VERIFY_CRYPTOAPI_H
#define RV2_MANIFEST_VERIFY_CRYPTOAPI_H
/* Manifest verifier backed by Crypto/include/crypto_api.h verify() (Ed25519). Linked into the gateway, rv2_manifest_tool and the crypto tests. */
#include <stddef.h>
#include <stdint.h>
#include "crypto_api.h"
typedef struct { session_ctx_t sctx; uint8_t issuer_pk[32]; } rv2_cryptoapi_verifier_ctx;
/* Check a manifest signature with the Crypto API. Returns 0 if valid. */
int rv2_cryptoapi_verify(void *ctx, const char *msg, size_t msg_len, const char *sig_hex, const char *issued_by);
#endif
