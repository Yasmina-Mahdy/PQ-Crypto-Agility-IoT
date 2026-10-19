/*
 * hal/hal.c
 * Routes AES-GCM operations to SW (libsodium) or HW (FPGA) backend.
 * Team C calls hal_aes_gcm_encrypt/decrypt and never knows which ran.
 */

#include "hal.h"

int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out) {
    if (ctx->backend == BACKEND_HW) {
        int ret = hal_aes_gcm_hw_encrypt(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
        if (ret != CRYPTO_ERR_UNSUPPORTED) return ret;
        /* HW handles one 16-byte block without AAD only - use SW for the rest */
    }
    return hal_aes_gcm_sw_encrypt(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
}

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out) {
    if (ctx->backend == BACKEND_HW) {
        int ret = hal_aes_gcm_hw_decrypt(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
        if (ret != CRYPTO_ERR_UNSUPPORTED) return ret;
    }
    return hal_aes_gcm_sw_decrypt(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
}
