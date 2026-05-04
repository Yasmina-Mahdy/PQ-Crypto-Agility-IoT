#ifndef RISK_ENGINE_H
#define RISK_ENGINE_H

/*
 * risk_engine.h — Public API for the Risk Assessment Module.
 * This is the only file other teams need to include.
 */

#include <time.h>

/* -------------------------------------------------------------------------
 * Boundary Identifier
 * TB1 = internal/trusted boundary (Local), TB2 = external/untrusted (Cloud)
 * ------------------------------------------------------------------------- */
typedef enum {
    TB1 = 0, /* IoT boundary */
    TB2 = 1  /* Cloud boundary */
} BoundaryID;

/* -------------------------------------------------------------------------
 * Crypto Modes
 * ------------------------------------------------------------------------- */
typedef enum {
    CRYPTO_MODE_CLASSICAL = 0, /* legacy symmetric/asymmetric only */
    CRYPTO_MODE_PQ = 1,        /* post-quantum algorithms only */
    // CRYPTO_MODE_HYBRID = 2     /* classical + PQ combined */
} kem_mode_t;

/* -------------------------------------------------------------------------
 * RiskDecision — returned to Session Manager after every scoring cycle.
 * All we need is to return the recommended crypto mode (REVIEW LATER)
 * ------------------------------------------------------------------------- */
typedef struct {
    char session_id[16];          /* session this decision applies to */
    float crs_score;              /* composite risk score [0.0, 100.0] */
    kem_mode_t recommended_mode;  /* mode the engine recommends */
    int rekey_required;           /* 1 if rekey should be triggered now */
    long score_timestamp;         /* unix time when score was computed */
    /* score component breakdown for logging/debugging */
    float component_session_age;  /* raw session age sub-score */
    float component_anomaly;      /* raw behavioral anomaly sub-score */
    float component_tx_pattern;   /* raw tx pattern deviation sub-score */
    float boundary_weight_applied; /* boundary multiplier that was used */
} RiskDecision;

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

/*
 * risk_engine_init — load config at gateway startup.
 * Must be called once before any other risk_* function.
 *
 * config_path: path to risk_config.json
 * db_path:     path for future persistent storage (not yet used)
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
 * Called by Session Manager immediately after a session is established.
 *
 * PRECONDITION: device must already be authenticated. The Risk Engine
 * never performs authentication — that is Session Manager's responsibility.
 *
 * session_id:      unique session identifier (null-terminated, max 16 chars)
 * device_id:       stable device identifier
 * device_ip:       current IP address of the device
 * boundary:        which network boundary this session crosses
 * start_timestamp: unix time of session establishment (caller provides)
 *
 * Returns 0 on success, -1 if session store is full or session_id already exists.
 */
int risk_session_start(const char *session_id,
                       const char *device_id,
                       const char *device_ip,
                       BoundaryID boundary,
                       long start_timestamp);

/*
 * risk_get_decision — retrieve the most recent risk decision for a session.
 * Called by Session Manager at any time to get the latest decision.
 * The scoring loop updates decisions every scoring_interval_seconds in the background.
 * If called before the first scoring cycle, returns a zeroed decision with
 * recommended_mode = CRYPTO_MODE_CLASSICAL (conservative default).
 *
 * Returns a RiskDecision by value; session_id field will be empty string if
 * the session is not found.
 */
RiskDecision risk_get_decision(const char *session_id);

/*
 * risk_session_end — deregister a session and clean up its state.
 * Called by Session Manager when a session terminates.
 *
 * reason: short human-readable string for logging (e.g. "normal", "timeout")
 * Returns 0 on success, -1 if session not found.
 */
int risk_session_end(const char *session_id, const char *reason);

/*
 * risk_set_available_modes — inform Risk Engine which crypto modes the hardware supports.
    REVIEW LATER: Hardware Team
 */
int risk_set_available_modes(kem_mode_t *modes, int count);

/*
 * rekey_callback_fn — function pointer type for push-API rekey notifications.
 * session_id: the session that triggered the rekey
 * new_score:  the CRS score that caused the trigger
 */
typedef void (*rekey_callback_fn)(const char *session_id, float new_score);

/*
 * risk_register_rekey_callback — register a callback for push-API rekey events.
 * Called by Session Manager at startup. When the scoring loop finds
 * rekey_required=1 for any session, it calls this callback from the scoring thread.
 *
 * REVIEW LATER
 *
 * Returns 0 on success, -1 if callback is NULL.
 */
int risk_register_rekey_callback(rekey_callback_fn callback);

#endif /* RISK_ENGINE_H */
