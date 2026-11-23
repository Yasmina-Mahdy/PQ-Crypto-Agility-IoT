/**
 * kem.c — Key Encapsulation Mechanism implementation
 *
 * Routes to X25519 (classical) or ML-KEM-768 (post-quantum) based on
 * the kem_mode field in the session context.
 *
 * X25519 note:
 * X25519 is a Diffie-Hellman key exchange, not a native KEM.
 * To fit the KEM API, we wrap it using the standard DH-based KEM
 * construction (same approach as HPKE / RFC 9180):
 *
 *   encapsulate(peer_pk):
 *     1. Generate ephemeral keypair (eph_pk, eph_sk) => only one-sided here
 *     2. shared_secret = DH(eph_sk, peer_pk)
 *     3. ciphertext_out = eph_pk  (sent to peer)
 *     4. Discard eph_sk
 *
 *   decapsulate(ciphertext, sk):
 *     1. ciphertext is the peer's ephemeral public key
 *     2. shared_secret = DH(sk, eph_pk)
 *
 * Both sides derive the same shared secret because DH is commutative:
 *   DH(eph_sk, pk) == DH(sk, eph_pk)
 *
 * ML-KEM-768 (Kyber) is a true KEM and maps directly to
 * encapsulate/decapsulate without any wrapping.
 */

#include "crypto_api.h"
#include "session-management/session_ctx.h"
#include <sodium.h>
#include <oqs/oqs.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>


/* ─────────────────────────────────────────
 * liboqs build info (unaccelerated software baseline)
 * The macros come from the oqsconfig.h this file is compiled against, i.e. the headers of the liboqs that gets linked
 * (tools/build_liboqs.sh: NEON on, ARM AES/SHA2/SHA3 instructions off). Logged once at process start unless
 * PQ_BASELINE_QUIET=1; also returned for the benchmark metadata.
 * ───────────────────────────────────────── */
#define OQS_FLAG(m) #m "=" OQS_FLAG_VAL_##m
#ifdef OQS_DIST_BUILD
#define OQS_FLAG_VAL_OQS_DIST_BUILD "ON"
#else
#define OQS_FLAG_VAL_OQS_DIST_BUILD "off"
#endif
#ifdef OQS_USE_OPENSSL
#define OQS_FLAG_VAL_OQS_USE_OPENSSL "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_OPENSSL "off"
#endif
#ifdef OQS_USE_ARM_NEON_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_ARM_NEON_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_ARM_NEON_INSTRUCTIONS "off"
#endif
#ifdef OQS_USE_ARM_AES_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_ARM_AES_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_ARM_AES_INSTRUCTIONS "off"
#endif
#ifdef OQS_USE_ARM_SHA2_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_ARM_SHA2_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_ARM_SHA2_INSTRUCTIONS "off"
#endif
#ifdef OQS_USE_ARM_SHA3_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_ARM_SHA3_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_ARM_SHA3_INSTRUCTIONS "off"
#endif
#ifdef OQS_USE_AES_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_AES_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_AES_INSTRUCTIONS "off"
#endif
#ifdef OQS_USE_SHA2_INSTRUCTIONS
#define OQS_FLAG_VAL_OQS_USE_SHA2_INSTRUCTIONS "ON"
#else
#define OQS_FLAG_VAL_OQS_USE_SHA2_INSTRUCTIONS "off"
#endif

const char *pq_oqs_build_info(void) {
    static char buf[400];
    if (!buf[0])
        snprintf(buf, sizeof buf, "liboqs %s %s %s %s %s %s %s %s %s", OQS_version(),
                 OQS_FLAG(OQS_DIST_BUILD), OQS_FLAG(OQS_USE_OPENSSL), OQS_FLAG(OQS_USE_ARM_NEON_INSTRUCTIONS),
                 OQS_FLAG(OQS_USE_ARM_AES_INSTRUCTIONS), OQS_FLAG(OQS_USE_ARM_SHA2_INSTRUCTIONS),
                 OQS_FLAG(OQS_USE_ARM_SHA3_INSTRUCTIONS), OQS_FLAG(OQS_USE_AES_INSTRUCTIONS),
                 OQS_FLAG(OQS_USE_SHA2_INSTRUCTIONS));
    return buf;
}

__attribute__((constructor(102)))
static void oqs_info_ctor(void) {
    const char *q = getenv("PQ_BASELINE_QUIET");
    if (!(q && q[0] == '1')) fprintf(stderr, "[pq-baseline] %s\n", pq_oqs_build_info());
}


/* ─────────────────────────────────────────
 * Defines
 * ───────────────────────────────────────── */
#define KYBER_METHOD OQS_KEM_alg_ml_kem_768


/* ─────────────────────────────────────────
 * X25519 (Classical) KEM — internal helpers
 * ───────────────────────────────────────── */

 /**
 * x25519_keypair — generate an X25519 keypair
 *
 * Generates a random secret key and derives the corresponding
 * public key by scalar multiplication with the curve base point G.
 *
 * @param pk_out  output: public key (32 bytes)
 * @param sk_out  output: secret key (32 bytes)
 * @return        CRYPTO_OK on success, error code on failure
 */
static int x25519_keypair(uint8_t *pk_out, uint8_t *sk_out) {
    /* Generate random secret key */
    randombytes_buf(sk_out, X25519_SK_SIZE);

    /* Derive public key: pk = sk × G */
    if (crypto_scalarmult_base(pk_out, sk_out) != 0) {
        sodium_memzero(sk_out, X25519_SK_SIZE);
        return CRYPTO_ERR_GENERAL;
    }

    return CRYPTO_OK;
}


/**
 * x25519_encapsulate — DH-based KEM encapsulation using X25519
 *
 * Generates an ephemeral keypair, computes the DH shared secret
 * against the peer's public key, and outputs the ephemeral public
 * key as "ciphertext" to send to the peer.
 *
 * @param pk              peer's X25519 public key (32 bytes)
 * @param ciphertext_out  output: ephemeral public key to send to peer (32 bytes)
 * @param secret_out      output: shared secret (32 bytes)
 * @return                CRYPTO_OK on success, error code on failure
 */
static int x25519_encapsulate(uint8_t *pk,
                               uint8_t *ciphertext_out,
                               uint8_t *secret_out) {
    uint8_t eph_sk[X25519_SK_SIZE];
    uint8_t eph_pk[X25519_PK_SIZE];

    /* 1. Generate ephemeral secret key and place it in eph_sk */
    randombytes_buf(eph_sk, X25519_SK_SIZE);

    /* 2. Derive ephemeral public key and place it in eph_pk by multiplying with G */
    if (crypto_scalarmult_base(eph_pk, eph_sk) != 0) { // on failure
        sodium_memzero(eph_sk, X25519_SK_SIZE); // delete sk, uses sodium_memzero as memset(0) might be optimized by compiler
        return CRYPTO_ERR_GENERAL;
    }

    /* 3. Compute shared secret = DH(eph_sk, peer_pk) and place it in secret_out*/
    if (crypto_scalarmult(secret_out, eph_sk, pk) != 0) { // on failure
        sodium_memzero(eph_sk, X25519_SK_SIZE); // delete sk
        return CRYPTO_ERR_GENERAL;
    }

    /* 4. Output ephemeral public key as "ciphertext" */
    memcpy(ciphertext_out, eph_pk, X25519_PK_SIZE);

    /* 5. Zero out ephemeral secret key — no longer needed */
    sodium_memzero(eph_sk, X25519_SK_SIZE);

    return CRYPTO_OK;
}

/**
 * x25519_decapsulate — DH-based KEM decapsulation using X25519
 *
 * Takes the peer's ephemeral public key ("ciphertext") and our
 * static secret key, computes the same DH shared secret.
 *
 * @param ciphertext  peer's ephemeral public key (32 bytes)
 * @param sk          our X25519 secret key (32 bytes)
 * @param secret_out  output: shared secret (32 bytes)
 * @return            CRYPTO_OK on success, error code on failure
 */
static int x25519_decapsulate(uint8_t *ciphertext,
                               uint8_t *sk,
                               uint8_t *secret_out) {
    /* Compute shared secret = DH(sk, peer's ephemeral pk) */
    if (crypto_scalarmult(secret_out, sk, ciphertext) != 0) {
        return CRYPTO_ERR_GENERAL;
    }

    return CRYPTO_OK;
}

/* ─────────────────────────────────────────
 * ML-KEM-768 (Post-Quantum) KEM — internal helpers
 * ───────────────────────────────────────── */

 /**
 * kyber_keypair — generate an ML-KEM-768 keypair via liboqs
 *
 * Generates a public/private keypair using the ML-KEM-768
 * algorithm. All internal operations (sampling, NTT, encoding)
 * are handled by liboqs.
 *
 * @param pk_out  output: public key (1184 bytes)
 * @param sk_out  output: secret key (2400 bytes)
 * @return        CRYPTO_OK on success, error code on failure
 */
static int kyber_keypair(uint8_t *pk_out, uint8_t *sk_out) {
    /* Create ML-KEM-768 KEM instance */
    OQS_KEM *kem = OQS_KEM_new(KYBER_METHOD);
    if (kem == NULL) {
        return CRYPTO_ERR_UNSUPPORTED;
    }

    /* Generate keypair:
     * Output: pk_out — public key (1184 bytes)
     *         sk_out — secret key (2400 bytes)
     */
    OQS_STATUS rc = OQS_KEM_keypair(kem, pk_out, sk_out);
    OQS_KEM_free(kem);

    return (rc == OQS_SUCCESS) ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}


/**
 * kyber_encapsulate — ML-KEM-768 encapsulation via liboqs
 *
 * Takes the peer's ML-KEM public key, produces a ciphertext
 * and shared secret using the standard KEM interface.
 *
 * @param pk              peer's ML-KEM-768 public key (1184 bytes)
 * @param ciphertext_out  output: KEM ciphertext to send to peer (1088 bytes)
 * @param secret_out      output: shared secret (32 bytes)
 * @return                CRYPTO_OK on success, error code on failure
 */
static int kyber_encapsulate(uint8_t *pk,
                              uint8_t *ciphertext_out,
                              uint8_t *secret_out) {
    
    OQS_KEM *kem = OQS_KEM_new(KYBER_METHOD); // create new kem
    if (kem == NULL) {
        return CRYPTO_ERR_UNSUPPORTED;
    }

    // rc = return code
    /* Encapsulate:
     * Input:  pk             — peer's public key (1184 bytes)
     * Output: ciphertext_out — KEM ciphertext to send to peer (1088 bytes)
     *         secret_out     — shared secret (32 bytes)
     */
    OQS_STATUS rc = OQS_KEM_encaps(kem, ciphertext_out, secret_out, pk);
    OQS_KEM_free(kem);

    return (rc == OQS_SUCCESS) ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

/**
 * kyber_decapsulate — ML-KEM-768 decapsulation via liboqs
 *
 * Takes a received KEM ciphertext and our secret key,
 * recovers the shared secret.
 *
 * @param ciphertext  received KEM ciphertext (1088 bytes)
 * @param sk          our ML-KEM-768 secret key (2400 bytes)
 * @param secret_out  output: shared secret (32 bytes)
 * @return            CRYPTO_OK on success, error code on failure
 */
static int kyber_decapsulate(uint8_t *ciphertext,
                              uint8_t *sk,
                              uint8_t *secret_out) {
    
    OQS_KEM *kem = OQS_KEM_new(KYBER_METHOD);
    if (kem == NULL) {
        return CRYPTO_ERR_UNSUPPORTED;
    }

    /* Decapsulate:
     * Input:  ciphertext — received KEM ciphertext (1088 bytes)
     *         sk         — our secret key (2400 bytes)
     * Output: secret_out — shared secret (32 bytes)
     */
    OQS_STATUS rc = OQS_KEM_decaps(kem, secret_out, ciphertext, sk);
    OQS_KEM_free(kem);

    return (rc == OQS_SUCCESS) ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

/* ─────────────────────────────────────────
 * Public API — routes based on ctx->kem_mode
 * ───────────────────────────────────────── */

 int kem_keypair(session_ctx_t *ctx,
                uint8_t *pk_out,
                uint8_t *sk_out) {
    if (!ctx || !pk_out || !sk_out)
        return CRYPTO_ERR_INVALID;

    switch (ctx->kem_mode) {
        case KEM_CLASSICAL:
            return x25519_keypair(pk_out, sk_out);
        case KEM_PQ:
            return kyber_keypair(pk_out, sk_out);
        default:
            return CRYPTO_ERR_UNSUPPORTED;
    }
}

int kem_encapsulate(session_ctx_t *ctx,
                    uint8_t *pk,
                    uint8_t *ciphertext_out,
                    uint8_t *secret_out) {
    if (!ctx || !pk || !ciphertext_out || !secret_out)
        return CRYPTO_ERR_INVALID;

    switch (ctx->kem_mode) {
        case KEM_CLASSICAL:
            return x25519_encapsulate(pk, ciphertext_out, secret_out);
        case KEM_PQ:
            return kyber_encapsulate(pk, ciphertext_out, secret_out);
        default:
            return CRYPTO_ERR_UNSUPPORTED;
    }
}

int kem_decapsulate(session_ctx_t *ctx,
                    uint8_t *ciphertext,
                    uint8_t *sk,
                    uint8_t *secret_out) {
    if (!ctx || !ciphertext || !sk || !secret_out)
        return CRYPTO_ERR_INVALID;

    switch (ctx->kem_mode) {
        case KEM_CLASSICAL:
            return x25519_decapsulate(ciphertext, sk, secret_out);
        case KEM_PQ:
            return kyber_decapsulate(ciphertext, sk, secret_out);
        default:
            return CRYPTO_ERR_UNSUPPORTED;
    }
}
