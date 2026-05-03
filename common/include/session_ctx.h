#ifndef SESSION_CTX_H
#define SESSION_CTX_H

#include <stdint.h>
#include <stddef.h>

/* ─────────────────────────────────────────
 * Algorithm selection enums
 * ───────────────────────────────────────── */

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

/* ─────────────────────────────────────────
 * Session context struct
 * Holds all per-session crypto state.
 * One instance per active session.
 * Allocated and owned by session management team
 * Populated and operated on by the Crypto API.
 * ───────────────────────────────────────── */

typedef struct {

    /* --- Session encryption state --- */
    uint8_t     aes_key[32];        /* AES-256-GCM session key (written by kdf_derive) */
    uint8_t     iv_seed[12];        /* IV seed for per-packet IV construction (written by kdf_derive) */
    uint64_t    seq_num;            /* Packet counter; incremented by aead_encrypt/decrypt */

    /* --- Session identity --- */
    uint8_t     session_id[16];     /* Unique session identifier: confirm size later*/

    /* --- Algorithm selection --- */
    kem_mode_t  kem_mode;           /* KEM_CLASSICAL or KEM_PQ (set by session management team based on Risk Engine) */
    sig_mode_t  sig_mode;           /* SIG_CLASSICAL or SIG_PQ (set by session management team on Risk Engine) */

    /* --- Backend selection --- */
    // Will probably expand to different variables for KEM/ DSA/ AES
    backend_t   backend;            /* Decided internally by Crypto API based on HW availability */

} session_ctx_t;

#endif /* SESSION_CTX_H */
