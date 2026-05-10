/**
 * kdf.c — Key Derivation Function implementation
 *
 * Uses HKDF-SHA256 (RFC 5869) via libsodium to derive AES-256-GCM
 * session key and IV seed from the raw shared secret produced by KEM.
 *
 * HKDF works in two steps:
 *
 *   1. Extract: takes the raw shared secret (which may have biases)
 *      and produces a clean, uniformly random pseudorandom key (PRK).
 *
 *   2. Expand: takes the PRK and a context string (e.g. session_id),
 *      and stretches it into the exact amount of key material needed.
 *      The context string ensures different sessions with the same
 *      shared secret produce different keys.
 *
 * Output is 44 bytes total:
 *   - 32 bytes → aes_key (AES-256-GCM session key)
 *   - 12 bytes → iv_seed (base for per-packet IV construction)
 *
 * Both are written directly into the session context struct.
 */

#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session-management/session_ctx.h"

/* Total key material needed: AES-256 key + GCM IV seed */
#define KDF_OUTPUT_LEN  (32 + 12)
static const unsigned char KDF_SALT[] = "PQ-Agility-Gateway-v1";


int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret,
               size_t secret_len) {
    if (!ctx || !shared_secret || secret_len == 0)
        return CRYPTO_ERR_INVALID;

    unsigned char prk[crypto_kdf_hkdf_sha256_KEYBYTES];
    unsigned char output[KDF_OUTPUT_LEN];

    /*
     * Step 1 — Extract
     *
     * Input:  shared_secret from KEM (32 bytes, may have biases)
     * Salt:   NULL (no salt for now — acceptable per RFC 5869)
     *         => can add any random salt later but needs to be consistent on both sides
     * Output: prk — 32-byte clean pseudorandom key
     */
    if (crypto_kdf_hkdf_sha256_extract(prk, KDF_SALT, sizeof(KDF_SALT) - 1,
                                        shared_secret, secret_len) != 0) {
        return CRYPTO_ERR_GENERAL;
    }

    /*
     * Step 2 — Expand
     *
     * Input:  prk from Extract step
     * Context: session_id (16 bytes) — binds the derived keys to this session,
     *          so two sessions with the same shared secret get different keys
     *          can concatenate directionality later
     * Output: 44 bytes of key material
     */
    if (crypto_kdf_hkdf_sha256_expand(output, KDF_OUTPUT_LEN,
                                       (const char *)ctx->session_id, 16,
                                       prk) != 0) {
        sodium_memzero(prk, sizeof(prk));
        return CRYPTO_ERR_GENERAL;
    }

    /* Split output into aes_key (32 bytes) and iv_seed (12 bytes) */
    memcpy(ctx->aes_key, output, 32);
    memcpy(ctx->iv_seed, output + 32, 12);

    /* Zero out intermediate key material */
    sodium_memzero(prk, sizeof(prk));
    sodium_memzero(output, sizeof(output));

    return CRYPTO_OK;
}