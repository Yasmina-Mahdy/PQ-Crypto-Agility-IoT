/*
 * hal/aes_gcm_sw.c
 * SW backend: wraps libsodium AES-256-GCM.
 *
 * IV construction — must match crypto_api.c's aead_encrypt exactly:
 *   iv[0..3]  = iv_seed[0..3]             (fixed field, unchanged)
 *   iv[4..11] = iv_seed[4..11] XOR seq_num (little-endian, counter field)
 *
 * session_ctx_t has separate enc/dec fields (see session_ctx.h):
 *   encrypt uses: aes_key_enc, iv_seed_enc, seq_num_enc
 *   decrypt uses: aes_key_dec, iv_seed_dec, seq_num_dec
 *
 * libsodium output format for encrypt: ciphertext || 16-byte tag
 *   ct_len_out = pt_len + 16
 */

#include <string.h>
#include <sodium.h>
#include "hal.h"

static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

int hal_aes_gcm_sw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out) {
    if (!ctx || !ct_out || !ct_len_out) return CRYPTO_ERR_INVALID;
    /* The IV is built from seq_num: never wrap it. The last value (UINT64_MAX) is never used,
     * so the counter cannot return to 0 and repeat an IV under the same key. The session must be re-keyed. */
    if (ctx->seq_num_enc == UINT64_MAX) return CRYPTO_ERR_INVALID;
    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);

    unsigned long long ct_len_ull = 0;
    int ret = crypto_aead_aes256gcm_encrypt(
        ct_out, &ct_len_ull,
        pt, pt_len,
        ad, ad_len,
        NULL,
        iv, ctx->aes_key_enc
    );

    if (ret != 0) return CRYPTO_ERR_GENERAL;
    *ct_len_out = (size_t)ct_len_ull;
    ctx->seq_num_enc++;
    return CRYPTO_OK;
}

int hal_aes_gcm_sw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out) {
    /* pt_out may be NULL only when there is no plaintext (ct_len <= 16) */
    if (!ctx || !ct || !pt_len_out || (ct_len > 16 && !pt_out)) return CRYPTO_ERR_INVALID;
    uint8_t iv[12];
    build_iv(ctx->iv_seed_dec, ctx->seq_num_dec, iv);

    unsigned long long pt_len_ull = 0;
    int ret = crypto_aead_aes256gcm_decrypt(
        pt_out, &pt_len_ull,
        NULL,
        ct, ct_len,
        ad, ad_len,
        iv, ctx->aes_key_dec
    );

    if (ret != 0) return CRYPTO_ERR_AUTH;
    *pt_len_out = (size_t)pt_len_ull;
    ctx->seq_num_dec++;
    return CRYPTO_OK;
}
