#ifndef RISK_ENGINE_H
#define RISK_ENGINE_H

/*
 * risk_engine.h — Public API for the Risk Assessment Module
 */

#include <time.h>
#include "../../common/session_ctx.h"

/* -------------------------------------------------------------------------
 * Boundary Identifier
 * TB1 = internal/trusted boundary, TB2 = external/untrusted boundary
 * ------------------------------------------------------------------------- */
typedef enum {
    TB1 = 0,  /* internal network boundary — lower base risk weight */
    TB2 = 1   /* external network boundary — higher base risk weight */
} BoundaryID;

/* -------------------------------------------------------------------------
 * Crypto Modes
 * REVIEW LATER: confirm enum integer values with Crypto Engine team before
 * integration — they may need specific values for their dispatch table.
 * ------------------------------------------------------------------------- */
typedef enum {
    CRYPTO_MODE_CLASSICAL = 0,  /* legacy symmetric/asymmetric only */
    CRYPTO_MODE_PQ        = 1,  /* post-quantum algorithms only */
    CRYPTO_MODE_HYBRID    = 2   /* classical + PQ combined */
} CryptoMode;

/* -------------------------------------------------------------------------
 * RiskDecision — returned to Session Manager after every scoring cycle
 *
 * Session Manager should act on recommended_mode and rekey_required.
 * The component_* fields are for logging and debugging only.
 * ------------------------------------------------------------------------- */
typedef struct {
    char       session_id[64];           /* session this decision applies to */
    float      crs_score;                /* composite risk score [0.0, 100.0] */
    CryptoMode recommended_mode;         /* mode the engine recommends */
    int        rekey_required;           /* 1 if rekey should be triggered now when crypto mode changes*/
    long       score_timestamp;          /* unix time when score was computed */
    /* score component breakdown — for logging/debugging */
    float      component_session_age;    /* raw session age sub-score */
    float      component_anomaly;        /* raw behavioral anomaly sub-score */
    float      component_tx_pattern;     /* raw tx pattern deviation sub-score */
    float      boundary_weight_applied;  /* boundary multiplier that was used */
} RiskDecision;

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

/*
 * risk_engine_init — load config and open the device profile database.
 * Must be called once at gateway startup before any other risk_* function.
 *
 * config_path: path to risk_config.json
 * db_path:     path to SQLite device profile database (created if absent)
 * Returns 0 on success, -1 on failure (logged to stderr).
 */
int risk_engine_init(const char *config_path, const char *db_path);

/*
 * risk_engine_start — launch the background scoring loop thread.
 * Returns 0 on success, -1 on failure.
 */
int risk_engine_start(void);

/*
 * risk_engine_stop — signal the scoring loop to stop and join the thread.
 * Safe to call even if risk_engine_start was never called.
 */
int risk_engine_stop(void);

/*
 * risk_session_start — register a new session with the risk engine.
 *
 * Called by Session Manager immediately after a session is established.
 * PRECONDITION: the device must already be authenticated. Risk Engine never
 * performs authentication — that is Session Manager's responsibility.
 *
 * session_id:      string session identifier for lookup (null-terminated, max 63 chars)
 * ctx:             pointer to the session context allocated by Session Manager.
 *                  Risk Engine writes ONLY the re_* fields; all crypto fields
 *                  (aes_key, kem_mode, etc.) are untouched.
 * device_id:       stable device identifier used to look up cross-session profile
 * device_ip:       current IP address of the device (used for iptables counters)
 * boundary:        which network boundary this session crosses
 * start_timestamp: unix time of session establishment (caller provides, not computed)
 *
 * Returns 0 on success, -1 if session store is full or session_id already exists.
 */
int risk_session_start(const char    *session_id,
                       session_ctx_t *ctx,
                       const char    *device_id,
                       const char    *device_ip,
                       BoundaryID     boundary,
                       long           start_timestamp);

/*
 * risk_get_decision — retrieve the most recent risk decision for a session (pull API).
 *
 * Called by Session Manager at any time to get the latest computed decision.
 * The scoring loop updates decisions every scoring_interval_seconds in the background.
 * If called before the first scoring cycle completes, returns a zeroed decision
 * with recommended_mode = CRYPTO_MODE_CLASSICAL (conservative default).
 *
 * Returns a RiskDecision by value; session_id field will be empty string if
 * the session is not found.
 */
RiskDecision risk_get_decision(const char *session_id);

/*
 * risk_session_end — deregister a session and update the device's cross-session profile.
 *
 * Called by Session Manager when a session terminates (normal close, timeout, or error).
 * Triggers an incremental update to the DeviceProfile in SQLite.
 *
 * reason: short human-readable string for logging (e.g. "normal", "timeout", "reset")
 * Returns 0 on success, -1 if session not found.
 */
int risk_session_end(const char *session_id, const char *reason);

/*
 * risk_set_available_modes — inform Risk Engine which crypto modes the hardware supports.
 *
 * Called by Crypto Engine at startup and whenever hardware capability changes
 * (e.g. PQ accelerator fault). Risk Engine will never recommend an unavailable mode.
 *
 * REVIEW LATER: confirm calling convention with Crypto Engine team. Specifically:
 *   - Should this be a bitmask instead of an array?
 *   - Who holds the lock if hardware state changes mid-session?
 *
 * modes: array of available CryptoMode values
 * count: number of elements in modes[]
 * Returns 0 on success, -1 if count is out of range.
 */
int risk_set_available_modes(CryptoMode *modes, int count);

/*
 * rekey_callback_fn — function pointer type for push-API rekey notifications.
 *
 * session_id: the session that triggered the rekey
 * new_score:  the CRS score that caused the trigger
 */
typedef void (*rekey_callback_fn)(const char *session_id, float new_score);

/*
 * risk_register_rekey_callback — register a callback for push-API rekey events.
 *
 * Called by Session Manager at startup. When the scoring loop determines
 * rekey_required=1 for any session, it calls this callback from the scoring
 * loop thread.
 *
 * REVIEW LATER: confirm push vs pull approach with Session Manager team.
 * If they prefer polling, risk_get_decision already carries rekey_required.
 * Callback approach avoids polling latency but requires Session Manager to
 * be thread-safe.
 *
 * Returns 0 on success, -1 if callback is NULL.
 */
int risk_register_rekey_callback(rekey_callback_fn callback);

#endif /* RISK_ENGINE_H */
