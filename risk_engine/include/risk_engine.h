#ifndef RISK_ENGINE_H
#define RISK_ENGINE_H

/*
 * risk_engine.h — Public API for the Risk Assessment Module.
 *
 * This is the ONLY file the gateway team needs to include.
 * The interface is intentionally minimal: init, evaluate, close, stop.
 */

#include <stdint.h>
#include <time.h>

/* ── Boundary ────────────────────────────────────────────────────────────── */
typedef enum {
    TB1 = 0,  /* IoT / internal boundary */
    TB2 = 1   /* Cloud / external boundary */
} BoundaryID;

/* ── Crypto mode ─────────────────────────────────────────────────────────── */
/*
 * REVIEW LATER: confirm integer values with Crypto Engine team.
 * Values 0 and 1 intentionally match their kem_mode_t (KEM_CLASSICAL / KEM_PQ).
 */
/*
 * risk_mode_t — the risk engine's own crypto-mode enum.
 * Values 0/1 intentionally match session_ctx.h's KEM_CLASSICAL/KEM_PQ
 * so int casts between the two are safe, but the typedef names are
 * kept separate to avoid a redefinition conflict when both headers
 * are included together.
 */
typedef enum {
    CRYPTO_MODE_CLASSICAL = 0,
    CRYPTO_MODE_PQ        = 1
    /* CRYPTO_MODE_HYBRID = 2  — stretch goal, not active */
} risk_mode_t;

/* Alias used throughout the risk engine and by gateway.c helpers */
typedef risk_mode_t risk_kem_mode_t;

/* ── Saturation override reason ──────────────────────────────────────────── */
/*
 * risk_override_reason_t — which single ERS channel, if any, saturated past
 * saturation_override_threshold and forced PQ regardless of the combined
 * score (Phase 1 "saturation override"). RISK_OVERRIDE_NONE if no channel
 * triggered it this cycle.
 */
typedef enum {
    RISK_OVERRIDE_NONE        = 0,
    RISK_OVERRIDE_SESSION_AGE = 1,
    RISK_OVERRIDE_ANOMALY     = 2,
    RISK_OVERRIDE_TX_PATTERN  = 3,
    RISK_OVERRIDE_KEY_WEAR    = 4  /* Phase 2 */
} risk_override_reason_t;

/* ── RiskDecision — internal scoring result (kept for debugging / logging) ── */
typedef struct {
    uint8_t    session_id[16];       /* binary session ID */
    float      crs_score;            /* composite risk score [0.0, 100.0] */
    risk_mode_t recommended_mode;    /* CLASSICAL or PQ */
    int        rekey_required;       /* 1 if renegotiation is needed */
    long       score_timestamp;      /* unix time of computation */
    float      component_session_age;
    float      component_anomaly;
    float      component_tx_pattern;
    float      component_key_wear;   /* Phase 2 */
    float      boundary_weight_applied;
    risk_override_reason_t override_reason; /* which channel (if any) forced PQ via saturation */
} RiskDecision;

/* ── Rekey callback ──────────────────────────────────────────────────────── */
/*
 * risk_rekey_fn — callback fired by the background scoring loop when
 * risk crosses the rekey threshold.
 *
 * session_id:   binary session ID (uint8_t[16]) matching sess.session_id
 * new_kem_mode: 0 = Classical, 1 = PQ  — cast directly to kem_mode_t
 *
 * IMPORTANT: this callback runs in the Risk Engine's background thread.
 * Keep it short — set a flag or post to a queue, then handle the
 * actual renegotiation from your own thread.
 *
 * REVIEW LATER: confirm with Session Manager team whether a condition
 * variable or pipe is preferable to a volatile flag for signalling.
 */
typedef void (*risk_rekey_fn)(const uint8_t *session_id, int new_kem_mode);

/* ── Public API ──────────────────────────────────────────────────────────── */

/*
 * risk_engine_init — load config and initialise the engine.
 * Call once at gateway startup, before accepting any connections.
 *
 * config_path: path to risk_config.json
 * Returns 0 on success, -1 on failure (engine will use defaults).
 */
int risk_engine_init(const char *config_path);

/*
 * risk_engine_start — launch background scoring threads.
 * Call after risk_engine_init.
 */
int risk_engine_start(void);

/*
 * risk_register_rekey_callback — register the push-API rekey handler.
 * Call before risk_engine_start so no events are missed.
 * Returns 0 on success, -1 if callback is NULL.
 */
int risk_register_rekey_callback(risk_rekey_fn callback);

/*
 * risk_evaluate — register a session and return the initial crypto mode.
 *
 * Call at the start of step 2 (evaluate_risk), after session_id is known.
 * Internally creates a session entry, seeds baseline counters, and runs
 * the first scoring cycle synchronously.
 *
 * session_id:      g->sess.session_id  (uint8_t[16])
 * trust_boundary:  g->trust_boundary   (0 = IoT/TB1, 1 = Cloud/TB2)
 * session_created: g->session_created  (time_t)
 *
 * Returns recommended KEM mode as int:
 *   0 = Classical (KEM_CLASSICAL)
 *   1 = PQ        (KEM_PQ)
 * Cast the return value directly to kem_mode_t.
 *
 * If the engine is not initialised or an error occurs, returns 0 (Classical)
 * as the safe conservative default.
 *
 * device_ip: peer IP string from inet_ntop after accept (e.g. "127.0.0.1").
 *            Pass NULL to skip iptables tx_pattern counting (score stays 0).
 *            Requires the gateway to run with sudo for iptables rules to apply.
 */
int risk_evaluate(const uint8_t *session_id,
                  int            trust_boundary,
                  time_t         session_created,
                  const char    *device_ip);

/*
 * risk_report_tx — report bytes/packets sent or received in this session.
 * Call from the gateway data loop after each payload send or receive.
 * The risk engine accumulates these and uses them for tx_pattern scoring
 * instead of iptables, so no root is required and counting is per-session.
 */
void risk_report_tx(const uint8_t *session_id, long packets, long bytes);

/*
 * risk_notify_rekeyed — reset the key-wear counters (bytes/messages under
 * the current key) after a real rekey completes.
 *
 * Call once a rekey handshake has actually finished and new keys are
 * active (e.g. right after receiving MSG_REKEY_DONE), regardless of which
 * side initiated it. Without this call, key-wear scoring keeps accumulating
 * against the OLD key's usage and never reflects that a fresh key is now in
 * use. No-op if session_id is unknown.
 */
void risk_notify_rekeyed(const uint8_t *session_id);

/*
 * risk_session_close — deregister a session when it ends.
 * Call before session_destroy().
 * session_id: g->sess.session_id
 */
void risk_session_close(const uint8_t *session_id);

/*
 * risk_engine_stop — stop background threads and clean up.
 * Call at gateway shutdown.
 */
void risk_engine_stop(void);

/*
 * risk_get_session_score — read the most recent scoring result for a session.
 *
 * Fills *out with the last scored RiskDecision (crs_score, per-component scores,
 * recommended_mode, rekey_required). Thread-safe: acquires the session mutex.
 *
 * Returns 0 on success, -1 if session not found or args are NULL.
 * The score reflects the last completed scoring cycle; returns -1 if the
 * session exists but has not yet been scored (last_scored == 0).
 */
int risk_get_session_score(const uint8_t *session_id, RiskDecision *out);

/*
 * risk_set_available_modes — tell the engine which crypto modes are supported.
 * Call after risk_engine_init and before risk_engine_start.
 * modes: array of risk_mode_t values; count: number of entries (1–MAX_CRYPTO_MODES).
 * Returns 0 on success, -1 on invalid args.
 */
int risk_set_available_modes(risk_mode_t *modes, int count);

/* ── Type-mapping helpers (inline, no library call needed) ───────────────── */

/*
 * risk_mode_to_kem_mode — convert risk_mode_t to an int (0=Classical, 1=PQ).
 * HYBRID maps to PQ until HYBRID is implemented.
 * REVIEW LATER: revisit when HYBRID is activated.
 */
static inline int risk_mode_to_kem_mode(risk_mode_t mode)
{
    switch (mode) {
        case CRYPTO_MODE_CLASSICAL: return 0;
        case CRYPTO_MODE_PQ:        return 1;
        default:                    return 1; /* HYBRID → PQ for now */
    }
}

/*
 * risk_boundary_from_int — convert gateway trust_boundary to BoundaryID.
 * trust_boundary: 0 = IoT (TB1), 1 = Cloud (TB2)
 */
static inline BoundaryID risk_boundary_from_int(int trust_boundary)
{
    return (trust_boundary == 1) ? TB2 : TB1;
}

#endif /* RISK_ENGINE_H */
