/*
 * hal/hal.c
 * Routes AES-GCM operations to SW (libsodium) or HW (FPGA) backend.
 * Team C calls hal_aes_gcm_encrypt/decrypt and never knows which ran.
 *
 * The hardware backend drives one shared accelerator (one register file), so it
 * is used by one call at a time: hal.c takes a mutex with pthread_mutex_trylock
 * and, if the accelerator is busy, serves that call with the SW backend
 * instead of waiting. SW and HW produce identical output (tests/test_hal_equiv).
 * This protects the accelerator, not the session: a session_ctx_t must still be
 * used by one thread at a time (seq_num is not atomic).
 */

#include <pthread.h>
#include "hal.h"

static pthread_mutex_t   g_hw_lock = PTHREAD_MUTEX_INITIALIZER;
static hal_hw_encrypt_fn g_hw_enc  = hal_aes_gcm_hw_encrypt;
static hal_hw_decrypt_fn g_hw_dec  = hal_aes_gcm_hw_decrypt;

void hal_set_hw_backend_for_test(hal_hw_encrypt_fn enc, hal_hw_decrypt_fn dec) {
    g_hw_enc = enc ? enc : hal_aes_gcm_hw_encrypt;
    g_hw_dec = dec ? dec : hal_aes_gcm_hw_decrypt;
}

int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out) {
    /* F7: validate every pointer before any backend touches it */
    if (!ctx || !ct_out || !ct_len_out || (pt_len && !pt) || (ad_len && !ad))
        return CRYPTO_ERR_INVALID;
    if (ctx->backend == BACKEND_HW && pthread_mutex_trylock(&g_hw_lock) == 0) {
        int ret = g_hw_enc(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
        pthread_mutex_unlock(&g_hw_lock);
        if (ret != CRYPTO_ERR_UNSUPPORTED) return ret;
        /* CRYPTO_ERR_UNSUPPORTED: request the HW cannot serve - use SW */
    }
    /* BACKEND_SW, HW busy (lock held by another call) or unsupported request */
    return hal_aes_gcm_sw_encrypt(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
}

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out) {
    /* F7: validate every pointer before any backend touches it.
     * pt_out is required: ct_len < 16 is rejected by the backend anyway. */
    if (!ctx || !ct || !pt_out || !pt_len_out || (ad_len && !ad))
        return CRYPTO_ERR_INVALID;
    if (ctx->backend == BACKEND_HW && pthread_mutex_trylock(&g_hw_lock) == 0) {
        int ret = g_hw_dec(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
        pthread_mutex_unlock(&g_hw_lock);
        if (ret != CRYPTO_ERR_UNSUPPORTED) return ret;
    }
    return hal_aes_gcm_sw_decrypt(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
}
