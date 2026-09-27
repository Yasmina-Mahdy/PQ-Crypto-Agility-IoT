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
    RISK_OVERRIDE_KEY_WEAR    = 4, /* Phase 2 */
    RISK_OVERRIDE_DECLARATION_MISMATCH = 5 /* Phase 4 */
} risk_override_reason_t;

/* ── Anomaly measurement source (Phase 3) ────────────────────────────────── */
/*
 * risk_anomaly_source_t — which measurement path produced the last anomaly
 * sub-score. PER_SOCKET is the correct, per-session TCP_INFO path
 * (risk_register_socket). HOST_WIDE_DEGRADED means no fd was registered, or
 * getsockopt(TCP_INFO) failed, and the engine fell back to the old
 * host-wide /proc/net/snmp path — which conflates this session's traffic
 * with every other session's and unrelated host traffic (gap #9). Surfaced
 * so the fallback is visible in decisions/logs, not silent.
 */
typedef enum {
    /* 0 is the zero-initialized default (matches every existing SessionState
     * this session doesn't touch, and every existing test's zero-init
     * fixtures) — so an untouched session correctly reports the pre-Phase-3
     * host-wide path, not a per-socket score that was never computed. */
    RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED = 0,
    RISK_ANOMALY_SOURCE_PER_SOCKET         = 1
} risk_anomaly_source_t;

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
    float      component_declaration_mismatch; /* Phase 4 */
    float      boundary_weight_applied;
    risk_override_reason_t override_reason; /* which channel (if any) forced PQ via saturation */
    risk_anomaly_source_t  anomaly_source;  /* Phase 3: which path produced component_anomaly */

    /* Phase 4 — Data Sensitivity Score */
    float dss_score;          /* [0, 100], 0 if dss_enabled is false */
    int   session_type_known; /* 0 if session_type was NULL/unregistered */
    int   floor_applied;      /* 1 if dss_score >= dss_pq_required_floor forced PQ at t=0 */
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
 * risk_evaluate_ex — Phase 4: risk_evaluate() plus a declared session_type,
 * so the Data Sensitivity Score (DSS) can be computed once, at handshake,
 * before any application byte (RISK_SYSTEM.md §5, §6).
 *
 * session_type: the device's declared session type (e.g.
 * "patient-vitals-stream"), looked up in the config-driven session
 * registry (risk_engine/config/session_registry.json). Pass NULL if the
 * caller has no session_type to offer — risk_evaluate() does exactly this.
 *
 * IMPORTANT — behaviour change gated by config: only takes effect if
 * config's "dss_enabled" is true (default: false, so existing deployments
 * keep today's exact behaviour). When enabled: NULL or an unregistered
 * session_type maps to the registry's worst-case fallback triple
 * (session_type_known=0 in RiskDecision) rather than being treated as
 * "no data sensitivity risk" — this is the prototype's documented
 * conservative-by-failure fix (RISK_SYSTEM.md §5.4 item 1), ported as-is.
 * If dss_score then reaches dss_pq_required_floor, the session's initial
 * posture is PQ regardless of ERS, and — like the existing no-downgrade
 * rule — this can never be relaxed mid-session, only raised further by
 * risk_redeclare_session_type().
 *
 * *** CROSS-TEAM NOTE (urgent — see RISK_SYSTEM.md §5, marked urgent) ***
 * There is currently NO WIRE PROTOCOL FIELD carrying session_type from
 * device to gateway (session-management/protocol.h has no such field).
 * gateway.c on this branch therefore still only calls risk_evaluate()
 * (session_type=NULL) — this function is fully implemented and usable by
 * any caller that already has a session_type string (tests, a future
 * gateway once the protocol is extended), but is NOT yet wired into the
 * live handshake. This needs a scoped discussion with the
 * session-management owners before protocol.h changes.
 *
 * Returns the same as risk_evaluate().
 */
int risk_evaluate_ex(const uint8_t *session_id,
                     int            trust_boundary,
                     time_t         session_created,
                     const char    *device_ip,
                     const char    *session_type);

/*
 * risk_evaluate_ex2 — risk_evaluate_ex() plus a SECOND, independently
 * declared session_type for the OTHER direction: the Server's own declared
 * type for what it's opening toward the Gateway (mirror registry —
 * risk_engine/config/server_session_registry.json — since the Gateway
 * remains the sole DSS-scoring authority for both directions, per
 * RISK_SYSTEM.md §5.1; the Server does not get its own risk-engine
 * instance).
 *
 * server_session_type: looked up in the server-side registry the same way
 * session_type is looked up in the device-side one. Pass NULL if the
 * caller has no server-declared type to offer — risk_evaluate_ex() does
 * exactly this (forwards NULL here).
 *
 * When both types are known, the resulting session DSS is whichever side's
 * lookup scores HIGHER (never an average) — the same "DSS may only go up"
 * principle already applied by risk_redeclare_session_type(), just applied
 * across two simultaneous declarations instead of across time.
 *
 * Same wire-protocol caveat as risk_evaluate_ex(): session_type and
 * server_session_type are both demo-only local stand-ins today (e.g. a CLI
 * argument to the gateway/server binaries) — protocol.h carries neither.
 *
 * Returns the same as risk_evaluate().
 */
int risk_evaluate_ex2(const uint8_t *session_id,
                      int            trust_boundary,
                      time_t         session_created,
                      const char    *device_ip,
                      const char    *session_type,
                      const char    *server_session_type);

/*
 * RiskSessionEnvelope — a session type's declared traffic envelope, read
 * back out of either registry (see risk_get_session_envelope() /
 * risk_get_server_session_envelope() below). Lets a caller (e.g. gateway.c's
 * data_loop) shape real traffic pacing to match what a session type is
 * actually supposed to look like, instead of a fixed size/rate.
 */
typedef struct {
    int   known;                 /* 0 if session_type is NULL/unregistered */
    long  msg_size_min, msg_size_max;   /* bytes */
    float rate_min_hz, rate_max_hz;     /* messages/sec */
    float direction_ratio;       /* device/server->gateway fraction of bytes,
                                   * depending on which getter was called —
                                   * see each registry's own _comment field */
    float dss_score;
} RiskSessionEnvelope;

/*
 * risk_get_session_envelope / risk_get_server_session_envelope — look up a
 * session type's envelope in the device registry / server (mirror)
 * registry, without registering or scoring a session. Returns 0 and fills
 * *out when the type is known, -1 (with *out still zeroed/fallback-filled)
 * when it's NULL or unregistered.
 */
int risk_get_session_envelope(const char *session_type, RiskSessionEnvelope *out);
int risk_get_server_session_envelope(const char *server_session_type, RiskSessionEnvelope *out);

/*
 * risk_redeclare_session_type — Phase 4: a session later declares a
 * (possibly different) session_type. DSS may only go UP: if the new
 * type's DSS exceeds the session's current dss_score, it replaces it
 * (session_type_known updated too); otherwise the redeclaration is
 * ignored and logged (RISK_SYSTEM.md §5.4 item 2 — a device cannot
 * downgrade its own declared sensitivity mid-session).
 *
 * No-op if session_id is unknown, session_type is NULL, or dss_enabled is
 * false. Not currently called from gateway.c — same wire-protocol gap as
 * risk_evaluate_ex (see its doc comment).
 */
void risk_redeclare_session_type(const uint8_t *session_id, const char *session_type);

/*
 * risk_report_app_msg — Phase 4 part 3: report one application-layer
 * message for the declared-vs-observed traffic-envelope check
 * (declaration_mismatch, RISK_SYSTEM.md §4.3b).
 *
 * Call from the gateway data loop for each application message, in
 * addition to (not instead of) risk_report_tx(). direction: 0 = device to
 * gateway, 1 = gateway to device. app_msg_type is reserved for a future
 * per-message-type envelope and may be 0 if the protocol doesn't carry one
 * yet — this build ignores it. Accumulates into small O(1) running
 * counters (never an unbounded list), reset every scoring cycle.
 *
 * Not currently called from gateway.c — no wire field carries a message
 * boundary/direction distinct from what risk_report_tx() already reports,
 * pending the same protocol discussion as risk_evaluate_ex.
 */
void risk_report_app_msg(const uint8_t *session_id, int direction, long len,
                         int app_msg_type);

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
 * risk_register_socket — register a session's TCP socket fd so the engine
 * can read per-connection TCP_INFO instead of host-wide /proc/net/snmp for
 * the behavioral anomaly channel (Phase 3, gap #9).
 *
 * Call once, right after accept()/connect() succeeds for this session (as
 * soon as fd and session_id are both known — before or after risk_evaluate,
 * either order is fine). The engine only reads from fd; it never closes it
 * or duplicates it — the caller owns its lifetime. risk_session_close()
 * drops the reference (does not close the fd).
 *
 * If this is never called for a session, or the registered fd later fails
 * getsockopt(TCP_INFO) (e.g. EBADF because the caller closed it), the
 * engine falls back to the host-wide /proc path for that session's anomaly
 * score and flags it via RiskDecision.anomaly_source =
 * RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED — it never crashes.
 *
 * No-op if session_id is unknown or fd < 0.
 */
void risk_register_socket(const uint8_t *session_id, int fd);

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
