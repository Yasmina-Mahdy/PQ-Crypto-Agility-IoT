#ifndef SESSION_CTX_H
#define SESSION_CTX_H

#include <stdint.h>
#include <stddef.h>

/*
 * Algorithm selection enums
 */

/* Which KEM algorithm was negotiated for this session */
typedef enum {
    KEM_CLASSICAL,   /* X25519 (ECDH): libsodium */
    KEM_PQ           /* ML-KEM / Kyber-768: liboqs */
} kem_mode_t;

/* Which signature algorithm was negotiated for this session */
typedef enum {
    SIG_CLASSICAL,   /* ECDSA: libsodium */
    SIG_PQ           /* ML-DSA / Dilithium: liboqs */
} sig_mode_t;

/* Which crypto backend to route to */
typedef enum {
    BACKEND_SW,      /* Software: libsodium / liboqs */
    BACKEND_HW       /* Hardware: FPGA accelerator */
} backend_t;

/* Which side of the link this context represents.
 * Used by kdf_derive to pick the correct direction labels:
 *   - PARTY_GATEWAY: enc keys derive from "gateway-to-peer",
 *                   dec keys derive from "peer-to-gateway"
 *   - PARTY_PEER:    enc keys derive from "peer-to-gateway",
 *                   dec keys derive from "gateway-to-peer"
 * The symmetry guarantees: my enc keys == peer's dec keys, and vice versa.
 */
typedef enum {
    PARTY_GATEWAY,
    PARTY_PEER
} party_t;

/* ─────────────────────────────────────────
 * Session context struct
 * Holds all per-session crypto state.
 * One instance per active session.
 * Allocated and owned by session management team
 * Populated and operated on by the Crypto API.
 */

typedef struct {

    /* --- Outbound (encryption) state --- */
    uint8_t     aes_key_enc[32];    /* AES-256-GCM key for outgoing packets */
    uint8_t     iv_seed_enc[12];    /* IV seed for outgoing packet IV construction */
    uint64_t    seq_num_enc;        /* Counter for outgoing packets */

    /* --- Inbound (decryption) state --- */
    uint8_t     aes_key_dec[32];    /* AES-256-GCM key for incoming packets */
    uint8_t     iv_seed_dec[12];    /* IV seed for incoming packet IV construction */
    uint64_t    seq_num_dec;        /* Counter for incoming packets */

    /* --- Session identity --- */
    uint8_t     session_id[16];     /* Identifier for session table lookups (NOT used in KDF) */

    /* --- Algorithm selection --- */
    kem_mode_t  kem_mode;           /* Set by session management based on Risk Engine */
    sig_mode_t  sig_mode;           /* Set by session management based on Risk Engine */

    /* --- Backend selection --- */
    // Will probably expand to different variables for KEM/ DSA/ AES
    backend_t   backend;            /* Decided internally by Crypto API based on HW availability */

    /* --- Layer-2 frame authentication keys (written by kdf_derive) ---
     * HMAC-SHA256 keys for the per-frame tags of the layer-2 stream (l2_stream.h), one per
     * direction like the AES keys: l2_key_enc tags what we send, l2_key_dec checks what we
     * receive. Own HKDF labels, so they are independent of the AES keys. The L2 link takes a
     * copy once, right after the first handshake; a later rekey does not change that copy. */
    uint8_t     l2_key_enc[32];
    uint8_t     l2_key_dec[32];

} session_ctx_t;
#endif /* SESSION_CTX_H */
