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
 * INTEGRATION CONTRACT (read before calling this API)
 *
 * 1. Threads. One encrypt thread and one decrypt thread per session; a session_ctx_t is never
 *    used by two threads at the same time (see THREAD SAFETY below). Different sessions may run
 *    on different threads concurrently.
 * 2. FPGA. Never run two programs that use the FPGA at once: the accelerator has one register
 *    file / one DMA, and the HAL's lock only serialises calls inside ONE process.
 * 3. kdf_derive. int kdf_derive(ctx, shared_secret, secret_len, nonce_gw, nonce_peer,
 *    pk_gateway, pk_gateway_len, pk_peer, pk_peer_len, party). HKDF info =
 *    label || nonce_gw || nonce_peer || pk_gateway || pk_peer, GATEWAY FIRST on both sides,
 *    never local-then-peer: a mixed order makes every packet fail with CRYPTO_ERR_AUTH, which
 *    looks like tampering. pk_gateway is the gateway's KEM contribution as sent on the wire
 *    (kem_ct: X25519 ephemeral pk, 32 B, or ML-KEM-768 ciphertext, 1088 B); pk_peer is the
 *    server's KEM public key (32 B or 1184 B).
 * 4. Message size. Up to about 512 KiB per message on the hardware (DMA) path, which has a
 *    1 MiB buffer for input plus output; a larger message is served by the software backend
 *    automatically (no error). Size ciphertext buffers as plaintext_len + AES_GCM_TAG_SIZE.
 * 5. DMA sync_mode. The u-dma-buf device must have sync_mode = 2, and the setting resets
 *    when the kernel module is reloaded (and at reboot): set it again after every reload.
 *    The DMA backend refuses to start otherwise.
 * 6. Error codes. CRYPTO_ERR_AUTH: the authentication tag did not verify (tampered or
 *    corrupted data, wrong key, wrong or out-of-order sequence number, replay, or keys
 *    derived from different inputs); no plaintext is released and seq_num_dec does not
 *    advance. CRYPTO_ERR_GENERAL: an internal/library failure (e.g. libsodium or HKDF
 *    returned an error); it says nothing about the peer or the data. CRYPTO_ERR_INVALID:
 *    bad arguments (NULL pointer, bad length) or sequence-number exhaustion on encrypt.
 *    CRYPTO_ERR_BACKEND: a backend library could not be used (sig_keygen / sig_sign / sig_verify with
 *    SIG_PQ when liboqs cannot create ML-DSA-65). aead_encrypt / aead_decrypt never return it: a
 *    hardware AES-GCM call that is not reachable, times out, fails or finds the accelerator busy is
 *    redone in software by the HAL, silently (same output; hal_get_stats() counts it).
 * 7. Rekey. When aead_encrypt returns CRYPTO_ERR_INVALID at seq_num_enc == UINT64_MAX, run a
 *    new handshake and call kdf_derive again with fresh nonces (see aead_encrypt).
 * ───────────────────────────────────────── */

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

/* Handshake nonce — fresh per-handshake random value, fed into KDF */
#define NONCE_SIZE              32

/* ─────────────────────────────────────────
 * Session lifecycle helpers
 * ───────────────────────────────────────── */

/*
 * session_init — initialize a session context
 *
 * @param ctx         session context to initialize
 * @param kem_mode    negotiated KEM mode
 * @param sig_mode    negotiated signature mode
 * @param session_id  session identifier (STUB_SESSION_ID_SIZE bytes)
 * @return            CRYPTO_OK on success, negative error code on failure
 */
int session_init(session_ctx_t *ctx,
                 kem_mode_t kem_mode,
                 sig_mode_t sig_mode,
                 uint8_t *session_id);

/*
 * crypto_set_default_backend — the backend session_init gives new sessions (BACKEND_SW unless
 * changed). BACKEND_HW sends their record encryption to the AES-GCM accelerator through the HAL,
 * which serves a call in software whenever the accelerator is busy, detached (bitstream switching)
 * or failed, so a HW session never waits for or depends on the FPGA. Set it once at start-up.
 */
void crypto_set_default_backend(backend_t backend);

/*
 * session_rekey — update modes and reset key material counters
 *
 * @param ctx          session context to update
 * @param new_kem_mode new KEM mode
 * @param new_sig_mode new signature mode
 * @return             CRYPTO_OK on success, negative error code on failure
 */
int session_rekey(session_ctx_t *ctx,
                  kem_mode_t new_kem_mode,
                  sig_mode_t new_sig_mode);

/*
 * session_destroy — securely wipe a session context
 *
 * @param ctx  session context to destroy
 * @return     CRYPTO_OK on success, negative error code on failure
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
 * kem_keypair — generate a KEM keypair for the negotiated mode
 *
 * @param ctx   session context (reads kem_mode)
 * @param pk    output buffer for public key
 * @param sk    output buffer for private key
 * @return      CRYPTO_OK on success, negative error code on failure
 */
int kem_keypair(session_ctx_t *ctx,
                uint8_t *pk,
                uint8_t *sk);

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
 * Called immediately after KEM on both sides.
 * Writes bidirectional AES keys and IV seeds into the session context.
 * ───────────────────────────────────────── */

/*
 * kdf_derive — derive bidirectional AES keys and IV seeds from shared secret + handshake nonces
 *
 * Runs HKDF-SHA256 twice — once per direction — using both handshake nonces as
 * context. Populates aes_key_enc/iv_seed_enc and aes_key_dec/iv_seed_dec
 * with direction-specific keys, so each direction has its own AES-GCM
 * key and IV space (no nonce reuse risk).
 *
 * The 'party' parameter tells the function which direction labels to assign
 * to enc vs dec, so my enc keys match the peer's dec keys and vice versa.
 *
 * Both nonces must be freshly generated per handshake. Reusing nonces
 * across rekeys with the same shared secret would derive identical keys.
 *
 * Must be called after kem_encapsulate/decapsulate, before aead_encrypt/decrypt.
 * Resets seq_num_enc and seq_num_dec to 0.
 *
 * @param ctx               session context (writes aes_key_enc/dec, iv_seed_enc/dec, seq_num_enc/dec)
 * @param shared_secret     shared secret from KEM
 * @param secret_len        length of shared secret in bytes
 * @param nonce_gw          the gateway's handshake nonce (NONCE_SIZE bytes) [regardless of which side this is]
 * @param nonce_peer        the peer's handshake nonce (NONCE_SIZE bytes)
 * @param pk_gateway        the gateway's KEM contribution as sent on the wire = kem_ct
 *                            (X25519: ephemeral pk, X25519_CT_SIZE = 32 B;
 *                             ML-KEM-768: ciphertext, KYBER768_CT_SIZE = 1088 B)
 * @param pk_gateway_len    length of pk_gateway
 * @param pk_peer           the server's KEM public key
 *                            (X25519_PK_SIZE = 32 B or KYBER768_PK_SIZE = 1184 B)
 * @param pk_peer_len       length of pk_peer
 * @param party              PARTY_GATEWAY or PARTY_PEER [regardless of which side this is]
 * ORDER RULE: HKDF info = label || nonce_gw || nonce_peer || pk_gateway || pk_peer.
 * The order is FIXED, gateway first, on BOTH sides. Never pass local-then-peer:
 * if the two sides disagree, keys differ and every packet fails with
 * CRYPTO_ERR_AUTH, which looks exactly like tampering. The gateway passes its own
 * kem_ct and the server pk it received; the server passes the kem_ct it received
 * and its own pk. Lengths follow kem_mode (X25519 vs ML-KEM-768 sizes).
 *
 * @return                  CRYPTO_OK on success, CRYPTO_ERR_INVALID on NULL pk or a pk
 *                          length of 0 or > KYBER768_PK_SIZE, other negative codes on failure
 */
int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret, size_t secret_len,
               uint8_t *nonce_gw, uint8_t *nonce_peer,
               const uint8_t *pk_gateway, size_t pk_gateway_len,
               const uint8_t *pk_peer, size_t pk_peer_len,
               party_t party);

/*
 * generate_nonce — generate a fresh random handshake nonce
 *
 * Produces NONCE_SIZE bytes of cryptographically secure random data
 * for use as a handshake nonce in kdf_derive.
 *
 * IMPLEMENTATION TODO: verify libsodium's randombytes_buf is suitable
 * for nonces (uses /dev/urandom on Linux — needs confirmation).
 *
 * @param nonce_out     output buffer (must be NONCE_SIZE bytes)
 * @return              CRYPTO_OK on success, negative error code on failure
 */
int generate_nonce(uint8_t *nonce_out);

/* ─────────────────────────────────────────
 * HMAC (SHA-256)
 * Used for Finished handshake verification.
 * ───────────────────────────────────────── */

/*
 * hmac_sha256 — compute HMAC-SHA256
 *
 * @param key       HMAC key bytes
 * @param key_len   length of key in bytes
 * @param data      message bytes
 * @param data_len  length of message in bytes
 * @param out       output buffer (32 bytes)
 * @return          CRYPTO_OK on success, negative error code on failure
 */
int hmac_sha256(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *out);

/* ─────────────────────────────────────────
 * Digital Signatures
 * Routes to ED25519 (classical) or Dilithium (PQ) based on ctx->sig_mode.
 * Called during handshake for identity authentication. [Need to verify its behavior with Dr Mougy]
 * NOT called per packet.
 * ───────────────────────────────────────── */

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
 * AES-256-GCM. Routes to SW (OpenSSL EVP in the baseline builds, libsodium only without OpenSSL) or HW (FPGA)
 * based on ctx->backend; a failed or busy HW call falls back to SW silently
 * Called on every packet after session is established.
 * ───────────────────────────────────────── */

/*
 * THREAD SAFETY (one thread per session)
 * A session_ctx_t must be used by ONE thread at a time. aead_encrypt reads seq_num_enc to build the IV and
 * increments it afterwards; aead_decrypt does the same with seq_num_dec. Two threads calling aead_encrypt
 * on the same context can read the same seq_num_enc and encrypt two different messages under the same
 * (key, IV) - a catastrophic AES-GCM nonce reuse. Different sessions may be used from different threads
 * concurrently. The hardware backend is serialised inside the HAL (a busy accelerator is served by the SW
 * backend), which protects the accelerator, not the session. session_ctx_t has no lock field by design;
 * if a session is shared between threads the caller must serialise it. See docs/hal_audit.md (F3).
 *
 * CONTRACT (confirmed by Team C): each session is used by exactly ONE thread, and that thread does both
 * encrypt and decrypt for it. Different sessions run on different threads. Under this contract no session
 * state is shared between threads, so aead_encrypt/aead_decrypt need no locking of their own.
 * tests/test_multi_session.c (N = 2, 4, 8, 16 threads, also under ThreadSanitizer) exercises exactly this.
 */

/* Largest plaintext one AEAD call accepts: (2^32 - 2) AES-GCM blocks of 16 bytes (the limit for a 96-bit IV, and
 * libsodium's own maximum, above which libsodium aborts the process). Larger requests return CRYPTO_ERR_INVALID. */
#define AEAD_MAX_PLAINTEXT_BYTES ((((uint64_t)1 << 32) - 2) * 16)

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
 * @return                  CRYPTO_OK on success, CRYPTO_ERR_INVALID on a NULL ctx / output pointer /
 *                          required input pointer, negative error code on other failures
 *
 * SEQUENCE EXHAUSTION / REKEY: when seq_num_enc reaches UINT64_MAX, aead_encrypt refuses with
 * CRYPTO_ERR_INVALID (the same code as a bad argument), writes nothing and leaves the counter
 * unchanged, so an IV is never reused. The session must then be re-keyed: run a new handshake
 * and call kdf_derive again with FRESH nonces (reusing nonces with the same shared secret
 * derives the same keys), which resets both sequence numbers to 0. Retrying the same encrypt
 * can never succeed. aead_decrypt has no such guard on seq_num_dec; it fails with
 * CRYPTO_ERR_AUTH once the peer's counter and ours disagree.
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