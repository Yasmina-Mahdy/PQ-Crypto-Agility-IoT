#ifndef CRYPTO_API_H
#define CRYPTO_API_H

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"

/* ─────────────────────────────────────────
 * Return codes
 * ───────────────────────────────────────── */

#define CRYPTO_OK               0
#define CRYPTO_ERR_GENERAL     -1
#define CRYPTO_ERR_INVALID     -2   /* Invalid input parameters */
#define CRYPTO_ERR_AUTH        -3   /* Authentication tag verification failed (aead_decrypt) */
#define CRYPTO_ERR_BACKEND     -4   /* HW backend unavailable */
#define CRYPTO_ERR_UNSUPPORTED -5   /* Algorithm not supported */

/* ─────────────────────────────────────────
 * Key / output size constants
 * ───────────────────────────────────────── */

/* X25519 (classical KEM) */
#define X25519_PK_SIZE          32
#define X25519_SK_SIZE          32
#define X25519_SHARED_SIZE      32
#define X25519_CT_SIZE          32   

/* Kyber-768 (ML-KEM, PQ KEM) */
#define KYBER768_PK_SIZE        1184
#define KYBER768_SK_SIZE        2400
#define KYBER768_CT_SIZE        1088
#define KYBER768_SHARED_SIZE    32

/* ECDSA (classical signature) */
#define ECDSA_SIG_MAX_SIZE      72   /* DER-encoded ECDSA sig max size */
#define ECDSA_PK_SIZE           64   /* uncompressed P-256 public key (minus prefix byte) */
#define ECDSA_SK_SIZE           32          

/* Dilithium / ML-DSA (PQ signature) */
#define DILITHIUM_SIG_SIZE      3309 
#define DILITHIUM_PK_SIZE       1952 
#define DILITHIUM_SK_SIZE       4032 

/* AES-256-GCM */
#define AES_GCM_TAG_SIZE        16   /* Authentication tag appended to ciphertext */


/* ─────────────────────────────────────────
 * Session Lifecycle
 * To initialize and clean up session contexts
 * ───────────────────────────────────────── */

/*
 * session_init — initialize a new session context
 *
 * Zeroes out all fields, sets algorithm modes and session ID.
 * Backend is selected internally by the Crypto API.
 *
 * @param ctx           pointer to an allocated session_ctx_t (owned by session management team)
 * @param kem_mode      KEM_CLASSICAL or KEM_PQ
 * @param sig_mode      SIG_CLASSICAL or SIG_PQ
 * @param session_id    16-byte unique session identifier (copied into ctx)
 * @return              CRYPTO_OK on success, negative error code on failure
 */
int session_init(session_ctx_t *ctx,
                 kem_mode_t kem_mode,
                 sig_mode_t sig_mode,
                 uint8_t *session_id);

/*
 * session_rekey — update session context with new crypto parameters mid-session
 *
 * Called when the Risk Engine triggers a mode switch during an active session.
 * Or when session just needs regular rekeying (check)
 * Updates kem_mode and sig_mode, clears old key material, re-runs backend selection.
 * Does NOT run KEM or KDF — caller (session management) is responsible for running
 * kem_encapsulate/decapsulate and kdf_derive after this to populate new keys.
 * seq_num behavior on rekey is TBD — confirm with Team C.
 *
 * @param ctx               pointer to active session context to update
 * @param new_kem_mode      new KEM mode to switch to (KEM_CLASSICAL or KEM_PQ)
 * @param new_sig_mode      new signature mode to switch to (SIG_CLASSICAL or SIG_PQ)
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int session_rekey(session_ctx_t* ctx,
    kem_mode_t new_kem_mode,
    sig_mode_t new_sig_mode);

/*
 * session_destroy — securely clean up a session context
 *
 * Zeroes out all key material from memory before the context is freed.
 * Session management calls this when ending a session.
 *
 * @param ctx           pointer to session context to destroy
 * @return              CRYPTO_OK on success, negative error code on failure
 */
int session_destroy(session_ctx_t *ctx);


/* ─────────────────────────────────────────
 * Key Agreement (KEM)
 * Routes to X25519 (classical) or Kyber-768 (PQ) based on ctx->kem_mode.
 * Called during handshake and after rekeying.
 * ───────────────────────────────────────── */

/*
 * kem_encapsulate — generate shared secret and ciphertext from peer public key
 *
 * Takes the device's public key, produces a ciphertext to send to the device
 * and a shared secret to pass to kdf_derive().
 *
 * @param ctx               session context (reads kem_mode)
 * @param pk                peer's public key buffer
 *                            X25519: X25519_PK_SIZE bytes
 *                            Kyber768: KYBER768_PK_SIZE bytes
 * @param ciphertext_out    output buffer for ciphertext to send to peer
 *                            X25519: X25519_CT_SIZE bytes
 *                            Kyber768: KYBER768_CT_SIZE bytes
 * @param secret_out        output buffer for shared secret
 *                            both modes: 32 bytes
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int kem_encapsulate(session_ctx_t *ctx,
                    uint8_t *pk,
                    uint8_t *ciphertext_out,
                    uint8_t *secret_out);

/*
 * kem_decapsulate — extract shared secret from received ciphertext
 *
 * Takes the received ciphertext and the device's own private key,
 * produces the same shared secret as kem_encapsulate().
 *
 * @param ctx               session context (reads kem_mode)
 * @param ciphertext        received ciphertext buffer
 *                            X25519: X25519_CT_SIZE bytes
 *                            Kyber768: KYBER768_CT_SIZE bytes
 * @param sk                own private key buffer
 *                            X25519: X25519_SK_SIZE bytes
 *                            Kyber768: KYBER768_SK_SIZE bytes
 * @param secret_out        output buffer for shared secret (32 bytes)
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int kem_decapsulate(session_ctx_t *ctx,
                    uint8_t *ciphertext,
                    uint8_t *sk,
                    uint8_t *secret_out);

/* ─────────────────────────────────────────
 * Key Derivation (KDF)
 * Always SW. Called immediately after KEM on both sides.
 * Writes AES key and IV seed into the session context.
 * ───────────────────────────────────────── */

/*
 * kdf_derive — derive AES session key and IV seed from shared secret
 *
 * Runs HKDF on the shared secret using session_id as context.
 * Writes ctx->aes_key (32 bytes) and ctx->iv_seed (12 bytes).
 * Must be called after kem_encapsulate/decapsulate, before aead_encrypt/decrypt.
 *
 * @param ctx               session context (reads session_id, writes aes_key + iv_seed)
 * @param shared_secret     shared secret from KEM (32 bytes)
 * @param secret_len        length of shared secret in bytes
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret,
               size_t secret_len);

/* ─────────────────────────────────────────
 * Digital Signatures
 * Routes to ED25519 (classical) or Dilithium (PQ) based on ctx->sig_mode.
 * Called during handshake for identity authentication. [Need to verify its behavior with Dr Mougy]
 * NOT called per packet.
 * ───────────────────────────────────────── */

/*
 * sig_keypair — generate a signature keypair
 *
 * @param ctx               session context (reads sig_mode)
 * @param pk_out            output buffer for public key
 * @param pk_len            length of pk_out in bytes
 * @param sk_out            output buffer for private key
 * @param sk_len            length of sk_out in bytes
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int sig_keypair(session_ctx_t *ctx,
                uint8_t *pk_out, size_t pk_len,
                uint8_t *sk_out, size_t sk_len);

/*
 * sign — sign a message using the local private key
 *
 * @param ctx               session context (reads sig_mode)
 * @param message           message buffer to sign
 * @param msg_len           length of message in bytes
 * @param sk                signer's private key
 *                            ED25519: ED25519_SK_SIZE
 *                            Dilithium: DILITHIUM_SK_SIZE
 * @param signature_out     output buffer for signature
 *                            ED25519: up to ED25519_SIG_MAX_SIZE bytes
 *                            Dilithium: DILITHIUM_SIG_SIZE bytes
 * @param signature_len_out actual signature length written to signature_out
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out);

/* ─────────────────────────────────────────
 * Signature Key Generation
 * Generates a long-term identity keypair for use with sign() and verify().
 * Routes to Ed25519 (classical) or ML-DSA-65 (PQ) based on ctx->sig_mode.
 * Called once at provisioning/startup — NOT per session, NOT per packet.
 * sk stays on the local side. pk is shared with the peer out-of-band.
 * ───────────────────────────────────────── */

/*
 * sig_keygen — generate a long-term signature keypair
 *
 * @param ctx   session context (reads sig_mode)
 * @param pk    output buffer for public key
 *                Ed25519:   ED25519_PK_SIZE  (32 bytes)
 *                ML-DSA-65: MLDSA65_PK_SIZE  (1952 bytes)
 * @param sk    output buffer for private key
 *                Ed25519:   ED25519_SK_SIZE  (64 bytes)
 *                ML-DSA-65: MLDSA65_SK_SIZE  (4032 bytes)
 * @return      CRYPTO_OK on success, negative error code on failure
 */
int sig_keygen(session_ctx_t *ctx,
               uint8_t *pk,
               uint8_t *sk);

/*
 * verify — verify a signature against a message and peer public key
 *
 * @param ctx               session context (reads sig_mode)
 * @param message           message buffer that was signed
 * @param msg_len           length of message in bytes
 * @param pk                signer's public key
 *                            ECDSA: ECDSA_PK_SIZE bytes
 *                            Dilithium: DILITHIUM_PK_SIZE bytes
 * @param signature         received signature buffer
 * @param signature_len     length of signature in bytes
 * @return                  CRYPTO_OK if valid, CRYPTO_ERR_AUTH if invalid
 */
int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len);

/* ─────────────────────────────────────────
 * Authenticated Encryption (AEAD)
 * AES-256-GCM. Routes to SW (libsodium) or HW (FPGA) based on ctx->backend
 * Called on every packet after session is established.
 * ───────────────────────────────────────── */

/*
 * aead_encrypt — encrypt and authenticate a packet
 *
 * Constructs per-packet IV as iv_seed XOR seq_num.
 * Appends AES_GCM_TAG_SIZE byte authentication tag to ciphertext.
 * Increments ctx->seq_num after successful encryption.
 *
 * @param ctx               session context (reads aes_key, iv_seed, seq_num; increments seq_num)
 * @param plaintext         input plaintext buffer
 * @param plaintext_len     length of plaintext in bytes
 * @param ciphertext_out    output buffer (must be plaintext_len + AES_GCM_TAG_SIZE bytes)
 * @param ciphertext_len_out actual ciphertext length written (plaintext_len + AES_GCM_TAG_SIZE)
 * @return                  CRYPTO_OK on success, negative error code on failure
 */
int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out,
                 uint8_t *ad,
                 size_t ad_len);

/*
 * aead_decrypt — decrypt and verify a packet
 *
 * Constructs per-packet IV as iv_seed XOR seq_num.
 * Verifies authentication tag — returns CRYPTO_ERR_AUTH if tag is invalid.
 * Increments ctx->seq_num after successful decryption.
 *
 * @param ctx               session context (reads aes_key, iv_seed, seq_num; increments seq_num)
 * @param ciphertext        input ciphertext buffer (includes authentication tag)
 * @param ciphertext_len    length of ciphertext in bytes (including tag)
 * @param plaintext_out     output buffer (must be ciphertext_len - AES_GCM_TAG_SIZE bytes)
 * @param plaintext_len_out actual plaintext length written
 * @return                  CRYPTO_OK on success, CRYPTO_ERR_AUTH if tag invalid
 */
int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out,
                 uint8_t *ad,
                 size_t ad_len);

#endif /* CRYPTO_API_H */