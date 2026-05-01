#include "crypto_api.h"
#include <string.h>

/* ───────── Session ───────── */

int session_init(session_ctx_t *ctx,
                 kem_mode_t kem_mode,
                 sig_mode_t sig_mode,
                 uint8_t *session_id)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = kem_mode;
    ctx->sig_mode = sig_mode;
    if (session_id) memcpy(ctx->session_id, session_id, 16);
    return CRYPTO_OK;
}

int session_rekey(session_ctx_t* ctx,
                  kem_mode_t new_kem_mode,
                  sig_mode_t new_sig_mode)
{
    ctx->kem_mode = new_kem_mode;
    ctx->sig_mode = new_sig_mode;
    return CRYPTO_OK;
}

int session_destroy(session_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    return CRYPTO_OK;
}

/* ───────── KEM ───────── */

int kem_keygen(session_ctx_t* ctx, uint8_t* pk, uint8_t* sk)
{
    (void)ctx;
    memset(pk, 0xA1, 32);
    memset(sk, 0xB2, 32);
    return CRYPTO_OK;
}

int kem_encapsulate(session_ctx_t *ctx,
                    uint8_t *pk,
                    uint8_t *ciphertext_out,
                    uint8_t *secret_out)
{
    (void)ctx; (void)pk;
    memset(ciphertext_out, 0xC3, 32);
    memset(secret_out, 0xD4, 32);
    return CRYPTO_OK;
}

int kem_decapsulate(session_ctx_t *ctx,
                    uint8_t *ciphertext,
                    uint8_t *sk,
                    uint8_t *secret_out)
{
    (void)ctx; (void)ciphertext; (void)sk;
    memset(secret_out, 0xD4, 32);
    return CRYPTO_OK;
}

/* ───────── KDF ───────── */

int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret,
               size_t secret_len)
{
    (void)shared_secret;
    (void)secret_len;

    memset(ctx->aes_key, 0x11, 32);
    memset(ctx->iv_seed, 0x22, 12);
    return CRYPTO_OK;
}

/* ───────── Signatures ───────── */

int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out)
{
    (void)ctx; (void)message; (void)msg_len; (void)sk;

    memset(signature_out, 0x33, 64);
    *signature_len_out = 64;
    return CRYPTO_OK;
}

int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len)
{
    (void)ctx; (void)message; (void)msg_len;
    (void)pk; (void)signature; (void)signature_len;

    return CRYPTO_OK;
}

/* ───────── AEAD ───────── */

int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out)
{
    (void)ctx;

    memcpy(ciphertext_out, plaintext, plaintext_len);
    memset(ciphertext_out + plaintext_len, 0x44, AES_GCM_TAG_SIZE);

    *ciphertext_len_out = plaintext_len + AES_GCM_TAG_SIZE;
    return CRYPTO_OK;
}

int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out)
{
    (void)ctx;

    size_t pt_len = ciphertext_len - AES_GCM_TAG_SIZE;
    memcpy(plaintext_out, ciphertext, pt_len);

    *plaintext_len_out = pt_len;
    return CRYPTO_OK;
}

/* ───────── Extra gateway functions ───────── */

int hmac_compute(session_ctx_t* ctx, uint8_t* data, size_t len, uint8_t* out)
{
    (void)ctx; (void)data; (void)len;
    memset(out, 0x55, 32);
    return CRYPTO_OK;
}

int hmac_verify(session_ctx_t* ctx, uint8_t* data, size_t len, uint8_t* mac)
{
    (void)ctx; (void)data; (void)len; (void)mac;
    return CRYPTO_OK;
}

int ca_issue_certificate(session_ctx_t* ctx, ...)
{
    (void)ctx;
    return CRYPTO_OK;
}

int stub_sig_keygen(session_ctx_t* ctx, uint8_t* pk, uint8_t* sk)
{
    (void)ctx;
    memset(pk, 0x66, 32);
    memset(sk, 0x77, 32);
    return CRYPTO_OK;
}

void stub_fill(uint8_t *buf, size_t len, uint8_t val)
{
    memset(buf, val, len);
}