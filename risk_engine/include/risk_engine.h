#ifndef RISK_ENGINE_H
#define RISK_ENGINE_H

#include <time.h>

/* TB1 = internal/IoT boundary, TB2 = external/cloud boundary. */
typedef enum {
    TB1 = 0,
    TB2 = 1
} BoundaryID;

typedef enum {
    CRYPTO_MODE_CLASSICAL = 0,
    CRYPTO_MODE_PQ = 1,
    // CRYPTO_MODE_HYBRID = 2
} risk_kem_mode_t;

/* Returned to Session Manager after every scoring cycle. */
typedef struct {
    char session_id[16];
    float crs_score;
    risk_kem_mode_t recommended_mode;
    int rekey_required;
    long score_timestamp;
    float component_session_age;
    float component_anomaly;
    float component_tx_pattern;
    float boundary_weight_applied;
} RiskDecision;

/* Load config at gateway startup. Must be called once before any other risk_* function.
 * config_path: path to risk_config.json; db_path: reserved for future use. */
int risk_engine_init(const char *config_path, const char *db_path);

/* Launch the background scoring loop thread. */
int risk_engine_start(void);

/* Signal the scoring loop to stop and join the thread. */
int risk_engine_stop(void);

/* Register a new session. PRECONDITION: device must already be authenticated.
 * Returns 0 on success, -1 if store is full or session_id already exists. */
int risk_session_start(const char *session_id,
                       const char *device_id,
                       const char *device_ip,
                       BoundaryID boundary,
                       long start_timestamp);

/* Retrieve the most recent risk decision for a session (pull API).
 * Returns CLASSICAL default if session not found or before first scoring cycle. */
RiskDecision risk_get_decision(const char *session_id);

/* Deregister a session. reason is a short string for logging (e.g. "normal").
 * Returns 0 on success, -1 if session not found. */
int risk_session_end(const char *session_id, const char *reason);

/* Inform Risk Engine which crypto modes the hardware supports. REVIEW LATER: Hardware Team. */
int risk_set_available_modes(risk_kem_mode_t *modes, int count);

/* Function pointer type for push-API rekey notifications. */
typedef void (*rekey_callback_fn)(const char *session_id, float new_score);

/* Register a callback for push-API rekey events. Called from the scoring thread.
 * REVIEW LATER. Returns 0 on success, -1 if callback is NULL. */
int risk_register_rekey_callback(rekey_callback_fn callback);

#endif /* RISK_ENGINE_H */
