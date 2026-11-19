/*
 * hal/aes_gcm_sw.c
 * SW backend: libsodium AES-256-GCM, or - only when libsodium's AES is unavailable on this CPU
 * (crypto_aead_aes256gcm_is_available() == 0, e.g. PYNQ-Z2) and the build has OpenSSL
 * (-DHAL_SW_AES_OPENSSL) - OpenSSL EVP AES-256-GCM (aes_gcm_sw_openssl.c).
 * Where libsodium's AES works nothing changes: it is always used. The choice is made per call.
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
#ifdef HAL_SW_AES_OPENSSL
#include "aes_gcm_sw_openssl.h"
#endif

static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

/* Test hook: force the OpenSSL path although libsodium's AES works. Off by default; no environment
 * variable on purpose (a stray variable must never silently change the production backend). */
static volatile int g_force_openssl;
void hal_sw_aes_force_openssl_for_test(int on) { g_force_openssl = on; }

int hal_sw_aes_openssl_compiled(void) {
#ifdef HAL_SW_AES_OPENSSL
    return 1;
#else
    return 0;
#endif
}

/* libsodium must be initialised before crypto_aead_aes256gcm_is_available() tells the truth (the CPU feature
 * detection runs in sodium_init). Do it here, once: sodium_init() is idempotent and thread-safe, so the backend
 * choice never depends on whether the application initialised libsodium. */
static int aes_available(void) {
    static volatile int inited;
    if (!inited) { if (sodium_init() < 0) return 0; inited = 1; }
    return crypto_aead_aes256gcm_is_available();
}

#ifdef HAL_SW_AES_OPENSSL
static int use_openssl(void) { return g_force_openssl || !aes_available(); }
#else
static int use_openssl(void) { (void)aes_available(); return 0; }
#endif

const char *hal_sw_aes_backend_name(void) {
    if (use_openssl()) return "openssl";
    return aes_available() ? "libsodium" : "none";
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

#ifdef HAL_SW_AES_OPENSSL
    if (use_openssl()) {
        if (hal_ossl_gcm_encrypt(ctx->aes_key_enc, iv, ad, ad_len, pt, pt_len, ct_out) != 0) return CRYPTO_ERR_GENERAL;
        *ct_len_out = pt_len + 16;
        ctx->seq_num_enc++;
        return CRYPTO_OK;
    }
#endif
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

#ifdef HAL_SW_AES_OPENSSL
    if (use_openssl()) {
        /* same as libsodium: a message shorter than the tag is an authentication failure */
        if (ct_len < 16 || hal_ossl_gcm_decrypt(ctx->aes_key_dec, iv, ad, ad_len, ct, ct_len, pt_out) != 0)
            return CRYPTO_ERR_AUTH;
        *pt_len_out = ct_len - 16;
        ctx->seq_num_dec++;
        return CRYPTO_OK;
    }
#endif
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
