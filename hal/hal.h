#pragma once
#include <stdint.h>
#include <stddef.h>

/*
 * Adjust this path to match your project structure.
 * crypto_api.c uses "session-management/session_ctx.h"
 * so from hal/ the path is:
 */
#include "../session-management/session_ctx.h"

/* Return codes — must match crypto_api.h */
#ifndef CRYPTO_OK
#define CRYPTO_OK               0
#define CRYPTO_ERR_GENERAL     -1
#define CRYPTO_ERR_INVALID     -2
#define CRYPTO_ERR_AUTH        -3
#define CRYPTO_ERR_BACKEND     -4
#define CRYPTO_ERR_UNSUPPORTED -5
#endif

/* ================================================================
 * Public HAL interface — this is what the Crypto API calls.
 * Team C never calls libsodium or register writes directly.
 *
 * ct_out for encrypt: caller allocates pt_len + 16 bytes
 *   (libsodium appends 16-byte tag to ciphertext)
 * pt_out for decrypt: caller allocates ct_len - 16 bytes
 * ================================================================ */
int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out);

/* ================================================================
 * Internal SW/HW functions — not for Team C.
 * hal.c routes to these based on ctx->backend.
 * ================================================================ */
int hal_aes_gcm_sw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_sw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out);

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out);

/* ================================================================
 * Test hook (unit tests only).
 * hal.c serialises the hardware backend with a mutex: when it is already in use
 * the call falls back to the SW backend instead of waiting. This hook lets a test
 * substitute the function that stands in for the HW backend (e.g. the SW backend,
 * so nothing opens /dev/mem). Pass NULL, NULL to restore the real HW backend.
 * Not thread-safe: call it before any concurrent use.
 * ================================================================ */
typedef int (*hal_hw_encrypt_fn)(session_ctx_t *ctx, const uint8_t *pt, size_t pt_len,
                                 const uint8_t *ad, size_t ad_len, uint8_t *ct_out, size_t *ct_len_out);
typedef int (*hal_hw_decrypt_fn)(session_ctx_t *ctx, const uint8_t *ct, size_t ct_len,
                                 const uint8_t *ad, size_t ad_len, uint8_t *pt_out, size_t *pt_len_out);
void hal_set_hw_backend_for_test(hal_hw_encrypt_fn enc, hal_hw_decrypt_fn dec);
