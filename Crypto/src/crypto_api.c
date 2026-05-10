#include <string.h>
#include <sodium.h>

#include "../include/crypto_api.h"
#include "session-management/session_ctx.h"

/*
 * NOTE: These implementations are minimal stubs to restore linkability.
 * They provide deterministic, non-cryptographic placeholders for sign/verify
 * and use libsodium's ChaCha20-Poly1305 AEAD for packet protection.
 */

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
    ctx->backend = BACKEND_SW;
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

int sig_keypair(session_ctx_t *ctx,
                uint8_t *pk_out, size_t pk_len,
                uint8_t *sk_out, size_t sk_len) {
    if (!ctx || !pk_out || !sk_out || pk_len == 0 || sk_len == 0) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    randombytes_buf(pk_out, pk_len);
    randombytes_buf(sk_out, sk_len);
    return CRYPTO_OK;
}

int sig_keygen(session_ctx_t *ctx,
               uint8_t *pk,
               uint8_t *sk) {
    const size_t stub_len = 32;
    if (!ctx || !pk || !sk) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    randombytes_buf(pk, stub_len);
    randombytes_buf(sk, stub_len);
    return CRYPTO_OK;
}

int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out) {
    uint8_t h1[crypto_hash_sha256_BYTES];
    uint8_t h2[crypto_hash_sha256_BYTES];
    uint8_t domain;

    (void)ctx;
    (void)sk;

    if (!message || !signature_out || !signature_len_out) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    domain = 0x00;
    crypto_hash_sha256_state st1;
    crypto_hash_sha256_init(&st1);
    crypto_hash_sha256_update(&st1, &domain, 1);
    crypto_hash_sha256_update(&st1, message, msg_len);
    crypto_hash_sha256_final(&st1, h1);

    domain = 0x01;
    crypto_hash_sha256_state st2;
    crypto_hash_sha256_init(&st2);
    crypto_hash_sha256_update(&st2, &domain, 1);
    crypto_hash_sha256_update(&st2, message, msg_len);
    crypto_hash_sha256_final(&st2, h2);

    memcpy(signature_out, h1, sizeof(h1));
    memcpy(signature_out + sizeof(h1), h2, sizeof(h2));
    *signature_len_out = sizeof(h1) + sizeof(h2);
    return CRYPTO_OK;
}

int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len) {
    uint8_t expected[crypto_hash_sha256_BYTES * 2];
    size_t expected_len = sizeof(expected);

    (void)ctx;
    (void)pk;

    if (!message || !signature) {
        return CRYPTO_ERR_INVALID;
    }
    if (signature_len != expected_len) {
        return CRYPTO_ERR_AUTH;
    }

    if (sign(ctx, message, msg_len, NULL, expected, &expected_len) != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    if (sodium_memcmp(expected, signature, expected_len) != 0) {
        return CRYPTO_ERR_AUTH;
    }
    return CRYPTO_OK;
}

int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out,
                 uint8_t *ad,
                 size_t ad_len) {
    unsigned long long clen = 0;
    uint8_t nonce[12];

    if (!ctx || !plaintext || !ciphertext_out || !ciphertext_len_out) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    build_nonce(nonce, ctx->iv_seed_enc, ctx->seq_num_enc);

    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            ciphertext_out, &clen,
            plaintext, (unsigned long long)plaintext_len,
            ad, (unsigned long long)ad_len, NULL,
            nonce, ctx->aes_key_enc) != 0) {
        return CRYPTO_ERR_GENERAL;
    }

    ctx->seq_num_enc++;
    *ciphertext_len_out = (size_t)clen;
    return CRYPTO_OK;
}

int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out,
                 uint8_t *ad,
                 size_t ad_len) {
    unsigned long long mlen = 0;
    uint8_t nonce[12];

    if (!ctx || !ciphertext || !plaintext_out || !plaintext_len_out) {
        return CRYPTO_ERR_INVALID;
    }
    if (ensure_sodium_init() != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }

    build_nonce(nonce, ctx->iv_seed_dec, ctx->seq_num_dec);

    if (crypto_aead_chacha20poly1305_ietf_decrypt(
            plaintext_out, &mlen,
            NULL,
            ciphertext, (unsigned long long)ciphertext_len,
            ad, (unsigned long long)ad_len,
            nonce, ctx->aes_key_dec) != 0) {
        return CRYPTO_ERR_AUTH;
    }

    ctx->seq_num_dec++;
    *plaintext_len_out = (size_t)mlen;
    return CRYPTO_OK;
}
