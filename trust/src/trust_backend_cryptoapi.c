/*
 * trust_backend_cryptoapi.c — signature backend for server, gateway and
 * ca_tool: crypto_api's verify() (libsodium Ed25519 / liboqs ML-DSA-65).
 */

#include <string.h>
#include <sodium.h>

#include "Crypto/include/crypto_api.h"
#include "trust/include/trust_anchor.h"

int trust_backend_verify(sig_mode_t mode,
                         const uint8_t *pk, size_t pk_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len)
{
    if (pk_len != trust_sig_pk_len(mode)) return -1;

    session_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sig_mode = mode;
    /* crypto_api's verify() takes non-const buffers but only reads them. */
    return verify(&ctx, (uint8_t *)msg, msg_len, (uint8_t *)pk, (uint8_t *)sig, sig_len) == CRYPTO_OK
               ? 0 : -1;
}

int trust_backend_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return crypto_hash_sha256(out, data, len) == 0 ? 0 : -1;
}

int trust_backend_keygen(sig_mode_t mode, uint8_t *pk_out, uint8_t *sk_out)
{
    session_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sig_mode = mode;
    return sig_keygen(&ctx, pk_out, sk_out) == CRYPTO_OK ? 0 : -1;
}

int trust_backend_sign(sig_mode_t mode, const uint8_t *sk,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t *sig_out, size_t *sig_len_out)
{
    session_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sig_mode = mode;
    /* crypto_api's sign() takes non-const buffers but only reads them. */
    return sign(&ctx, (uint8_t *)msg, msg_len, (uint8_t *)sk, sig_out, sig_len_out) == CRYPTO_OK ? 0 : -1;
}
