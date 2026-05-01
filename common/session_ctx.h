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

    /* ═══════════════════════════════════════════════════════════════════════
     * Risk Engine State
     * All the fields we need to store about the session in order to compute the ERS
     * ═══════════════════════════════════════════════════════════════════════ */

    /* --- Risk Engine: Identity & Routing ---
     * Used to look up the device's cross-session profile and to set up
     * per-device iptables counters. Not a scoring input directly.       */
    char  re_device_id[128];           /* stable device identifier — primary key for DeviceProfile in SQLite */
    char  re_device_ip[46];            /* device IP (IPv4 or IPv6) — used for iptables per-device counters */

    /* --- Risk Engine: Scoring Output ---
     * Written by scoring loop; read by Session Manager via risk_get_decision. */
    float re_last_crs_score;           /* composite risk score [0.0, 100.0] from last scoring cycle */
    int   re_recommended_mode;         /* mode recommendation: 0=CLASSICAL, 1=PQ, 2=HYBRID */
    int   re_rekey_required;           /* 1 if scoring loop determined a rekey is needed this cycle */
    long  re_last_scored;              /* unix time of the last completed scoring cycle */

    /* --- Risk Engine: Internal ---
     * Slot management for the risk engine's internal session store array. */
    int   re_active;                   /* 1 if this slot is occupied in the risk engine store, 0 if free */

    /* ── Category 1: Session Age ────────────────────────────────────────────*/
    long  re_start_time;               /* unix timestamp of session establishment — age computed as now - re_start_time */
    float re_score_session_age;        /* last computed session age sub-score [0.0, 100.0] */

    /* ── Category 2: Behavioral Anomaly Signal ──────────────────────────────*/
    float re_score_behavioral_anomaly; /* last computed behavioral anomaly sub-score [0.0, 100.0] */

    /* ── Category 3: Transmission Pattern ──────────────────────────────────*/
    float re_baseline_packet_rate;     /* packets/sec mean learned during the learning window */
    float re_baseline_packet_size_avg; /* mean packet size (bytes) learned during the learning window */
    int   re_learning_window_complete; /* 1 once learning_window_seconds has elapsed */
    long  re_learning_window_end_time; /* unix time when the learning window closes */
    float re_learning_rate_sum;        /* running sum of packet rate samples (incremental mean accumulator) */
    float re_learning_size_sum;        /* running sum of packet size samples (incremental mean accumulator) */
    int   re_learning_sample_count;    /* number of samples collected so far in the learning window */
    float re_score_tx_pattern;         /* last computed transmission pattern deviation sub-score [0.0, 100.0] */

    /* ── Category 4: Network Boundary Context ───────────────────────────────*/
    int   re_boundary_id;              /* 0=TB1 (internal), 1=TB2 (external) — see BoundaryID in risk_engine.h */
    float re_boundary_weight_applied;  /* boundary multiplier used in the last scoring cycle */

} session_ctx_t;

#endif /* SESSION_CTX_H */
