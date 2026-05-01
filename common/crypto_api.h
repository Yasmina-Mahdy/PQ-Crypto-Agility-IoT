#ifndef CRYPTO_API_H
#define CRYPTO_API_H

#include <stdint.h>
#include <stddef.h>
#include "session_ctx.h"

/* ─────────────────────────────────────────
 * Return codes
 * ───────────────────────────────────────── */

#define CRYPTO_OK               0
#define CRYPTO_ERR_GENERAL     -1
#define CRYPTO_ERR_INVALID     -2
#define CRYPTO_ERR_AUTH        -3
#define CRYPTO_ERR_BACKEND     -4
#define CRYPTO_ERR_UNSUPPORTED -5

/* ─────────────────────────────────────────
 * Key / output size constants
 * ───────────────────────────────────────── */

/* X25519 (classical KEM) */
#define X25519_PK_SIZE          32
#define X25519_SK_SIZE          32
#define X25519_SHARED_SIZE      32
#define X25519_CT_SIZE          32   

/* Kyber-768 (PQ KEM) */
#define KYBER768_PK_SIZE        1184
#define KYBER768_SK_SIZE        2400
#define KYBER768_CT_SIZE        1088
#define KYBER768_SHARED_SIZE    32

/* ECDSA */
#define ECDSA_SIG_MAX_SIZE      72
#define ECDSA_PK_SIZE           64
#define ECDSA_SK_SIZE           32          

/* Dilithium */
#define DILITHIUM_SIG_SIZE      3309 
#define DILITHIUM_PK_SIZE       1952 
#define DILITHIUM_SK_SIZE       4032 

/* AES-256-GCM */
#define AES_GCM_TAG_SIZE        16


/* ─────────────────────────────────────────
 * Session Lifecycle
 * ───────────────────────────────────────── */

int session_init(session_ctx_t *ctx,
                 kem_mode_t kem_mode,
                 sig_mode_t sig_mode,
                 uint8_t *session_id);

int session_rekey(session_ctx_t* ctx,
                  kem_mode_t new_kem_mode,
                  sig_mode_t new_sig_mode);

int session_destroy(session_ctx_t *ctx);


/* ─────────────────────────────────────────
 * Key Agreement (KEM)
 * ───────────────────────────────────────── */

int kem_encapsulate(session_ctx_t *ctx,
                    uint8_t *pk,
                    uint8_t *ciphertext_out,
                    uint8_t *secret_out);

int kem_decapsulate(session_ctx_t *ctx,
                    uint8_t *ciphertext,
                    uint8_t *sk,
                    uint8_t *secret_out);


/* ─────────────────────────────────────────
 * Key Derivation (KDF)
 * ───────────────────────────────────────── */

int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret,
               size_t secret_len);


/* ─────────────────────────────────────────
 * Digital Signatures
 * ───────────────────────────────────────── */

int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out);

int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len);


/* ─────────────────────────────────────────
 * Authenticated Encryption (AEAD)
 * ───────────────────────────────────────── */

int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out);

int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out);


int kem_keygen(session_ctx_t*, uint8_t*, uint8_t*);
int ca_issue_certificate(session_ctx_t*, ...);
int hmac_verify(session_ctx_t*, uint8_t*, size_t, uint8_t*);
int hmac_compute(session_ctx_t*, uint8_t*, size_t, uint8_t*);
int stub_sig_keygen(session_ctx_t*, uint8_t*, uint8_t*);
#endif /* CRYPTO_API_H */