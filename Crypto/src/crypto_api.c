/*
 * crypto_api.c - the crypto API on libsodium and liboqs.
 *
 * Implements session setup, rekey, key exchange, signatures and AES-256-GCM for the
 * gateway and server. AES-GCM goes through the HAL, so it can run on the FPGA. The
 * device build uses crypto_api_wolf.c instead; both follow crypto_api.h.
 */
#include <stdint.h>
#include <stddef.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <string.h>
#include "crypto_api.h"
#include "session-management/session_ctx.h"
#include "hal/hal.h"

static int ensure_sodium_init(void) {
    static int initialized = 0;
    if (!initialized) {
        if (sodium_init() < 0) {
            return CRYPTO_ERR_GENERAL;
        }
        initialized = 1;
    }
    return CRYPTO_OK;
}

static void build_nonce(uint8_t nonce[12], const uint8_t iv_seed[12], uint64_t seq_num) {
    uint64_t n = seq_num;
    memcpy(nonce, iv_seed, 12);
    /* XOR seq_num into last 8 bytes (little-endian) */
    for (size_t i = 0; i < 8; i++) {
        nonce[4 + i] ^= (uint8_t)(n & 0xFF);
        n >>= 8;
    }
}

static backend_t g_default_backend = BACKEND_SW;

void crypto_set_default_backend(backend_t backend) { g_default_backend = backend; }

int session_init(session_ctx_t *ctx,
                 kem_mode_t kem_mode,
                 sig_mode_t sig_mode,
                 uint8_t *session_id) {
    if (!ctx || !session_id) {
        return CRYPTO_ERR_INVALID;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = kem_mode;
    ctx->sig_mode = sig_mode;
    ctx->backend = g_default_backend;
    memcpy(ctx->session_id, session_id, sizeof(ctx->session_id));
    return CRYPTO_OK;
}

int session_rekey(session_ctx_t *ctx,
                  kem_mode_t new_kem_mode,
                  sig_mode_t new_sig_mode) {
    if (!ctx) {
        return CRYPTO_ERR_INVALID;
    }
    ctx->kem_mode = new_kem_mode;
    ctx->sig_mode = new_sig_mode;
    memset(ctx->aes_key_enc, 0, sizeof(ctx->aes_key_enc));
    memset(ctx->aes_key_dec, 0, sizeof(ctx->aes_key_dec));
    memset(ctx->iv_seed_enc, 0, sizeof(ctx->iv_seed_enc));
    memset(ctx->iv_seed_dec, 0, sizeof(ctx->iv_seed_dec));
    ctx->seq_num_enc = 0;
    ctx->seq_num_dec = 0;
    return CRYPTO_OK;
}

int session_destroy(session_ctx_t *ctx) {
    if (!ctx) {
        return CRYPTO_ERR_INVALID;
    }
    sodium_memzero(ctx, sizeof(*ctx));
    return CRYPTO_OK;
}

int hmac_sha256(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *out) {
    if (!key || !data || !out) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, key_len);
    crypto_auth_hmacsha256_update(&st, data, data_len);
    crypto_auth_hmacsha256_final(&st, out);
    return CRYPTO_OK;
}

int sig_keygen(session_ctx_t *ctx,
               uint8_t *pk,
               uint8_t *sk)
{
    if (ctx->sig_mode == SIG_CLASSICAL) {
        crypto_sign_keypair(pk, sk);
        return CRYPTO_OK;
    }
    else if (ctx->sig_mode == SIG_PQ) {
        OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");
        if (!sig)
            return CRYPTO_ERR_BACKEND;
        int rc = OQS_SIG_keypair(sig, pk, sk);
        OQS_SIG_free(sig);
        return (rc == OQS_SUCCESS) ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
    }
    else {
        return CRYPTO_ERR_INVALID;
    }
}

int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out)
{
    int error_check;
    unsigned long long siglen_ull = 0;

    if(ctx->sig_mode == SIG_PQ){

        OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");

        if(sig == NULL)
            return CRYPTO_ERR_BACKEND;

        error_check = OQS_SIG_sign(sig, signature_out, signature_len_out, message, msg_len, sk);
        OQS_SIG_free(sig);

        if(error_check == OQS_SUCCESS)
            return CRYPTO_OK;
        else
            return CRYPTO_ERR_GENERAL;
    }
    else if(ctx->sig_mode == SIG_CLASSICAL){
        error_check = crypto_sign_detached(signature_out, &siglen_ull, message, msg_len, sk);

        if(error_check == 0){
            if (signature_len_out) *signature_len_out = (size_t)siglen_ull;
            return CRYPTO_OK;
        }
        else
            return CRYPTO_ERR_GENERAL;
    }
    else{
        return CRYPTO_ERR_INVALID;
    }
 
}

int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len)
{
     int error_check;

    if(ctx->sig_mode == SIG_PQ){

    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");

    if(sig == NULL)
        return CRYPTO_ERR_BACKEND;

    error_check = OQS_SIG_verify(sig, message, msg_len, signature, signature_len, pk);
    OQS_SIG_free(sig);

    if(error_check == OQS_SUCCESS)
        return CRYPTO_OK;
    else
        return CRYPTO_ERR_AUTH;
    }
    else if(ctx->sig_mode == SIG_CLASSICAL){
        error_check = crypto_sign_verify_detached(signature, message, msg_len, pk);

        if(error_check == 0)
            return CRYPTO_OK;
        else
            return CRYPTO_ERR_AUTH;

    }
    else{
        return CRYPTO_ERR_INVALID;
    }
 
}

/*
 * AEAD goes through the HAL: hal_aes_gcm_encrypt/decrypt route to the SW backend (OpenSSL EVP in the baseline
 * builds, libsodium only without OpenSSL; hal/aes_gcm_sw.c) or the HW backend according to ctx->backend
 * (BACKEND_SW by default). A HW call that fails or finds the accelerator busy is redone in software by the HAL.
 * IV construction is unchanged and lives in the HAL backends:
 *   iv[0..3]  = iv_seed[0..3]
 *   iv[4..11] = iv_seed[4..11] XOR seq_num (little-endian)
 * Encrypt uses the _enc fields of the context, decrypt the _dec fields;
 * seq_num_enc/seq_num_dec advance on success only.
 */
int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out,
                 uint8_t *ad,
                 size_t ad_len)
{
    /* before any backend: libsodium aborts the process (sodium_misuse) above this length */
    if ((uint64_t)plaintext_len > AEAD_MAX_PLAINTEXT_BYTES) return CRYPTO_ERR_INVALID;
    return hal_aes_gcm_encrypt(ctx, plaintext, plaintext_len, ad, ad_len,
                               ciphertext_out, ciphertext_len_out);
}

int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out,
                 uint8_t *ad,
                 size_t ad_len)
{
    if ((uint64_t)ciphertext_len > AEAD_MAX_PLAINTEXT_BYTES + 16) return CRYPTO_ERR_INVALID;
    return hal_aes_gcm_decrypt(ctx, ciphertext, ciphertext_len, ad, ad_len,
                               plaintext_out, plaintext_len_out);
}
