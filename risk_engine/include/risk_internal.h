#ifndef RISK_INTERNAL_H
#define RISK_INTERNAL_H

/*
 * risk_internal.h — Internal structs for the Risk Assessment Module.
 * Only included by risk_engine source files, not by other teams.
 */

#include "risk_engine.h"

/* Max concurrent sessions the prototype supports (REVIEW LATER) */
#define MAX_SESSIONS 2048   /* a router gateway: every device session plus two connections per server */

/* Max length of a Linux interface name, IFNAMSIZ = 16 (REVIEW LATER) */
#define IFACE_NAME_MAX 16

/* Max number of crypto modes the engine tracks */
#define MAX_CRYPTO_MODES 3

/* -------------------------------------------------------------------------
 * SocketTcpInfo — a per-socket TCP_INFO snapshot (Phase 3), decoupled from
 * <netinet/tcp.h>'s struct tcp_info so this header stays free of kernel
 * headers. Populated by risk_collect_socket_tcp_info() in risk_collect.c.
 * All four fields are cumulative kernel counters/estimates except rtt/
 * rttvar, which are instantaneous (not deltas).
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t total_retrans; /* tcpi_total_retrans — cumulative retransmitted segments */
    uint32_t lost;          /* tcpi_lost — cumulative RFC3517 loss estimate */
    uint32_t rtt_us;        /* tcpi_rtt — instantaneous smoothed RTT, microseconds */
    uint32_t rttvar_us;     /* tcpi_rttvar — instantaneous RTT variance, microseconds */
} SocketTcpInfo;

/* -------------------------------------------------------------------------
 * SessionState — one entry per active session.
 * Stored in a flat array in risk_session.c, keyed by session_id string.
 * Created on risk_session_start, cleared on risk_session_end.
 * ------------------------------------------------------------------------- */
typedef struct {
    uint8_t session_id[16]; /* binary key — matches sess.session_id in session_ctx_t */
    char device_id[128];    /* stable device identifier (REVIEW LATER) */
    char device_ip[46];     /* current device IP, IPv4 or IPv6 (REVIEW LATER) */
    BoundaryID boundary_id; /* which network boundary this session crosses */
    long start_time;        /* unix timestamp of session establishment */

    /* Category 1: Session Age (demoted to a minor freshness term in Phase 2 —
     * see Category 1b, key wear, for the dominant HNDL/key-exposure signal) */
    float score_session_age; /* last session age sub-score [0, 100] */

    /* Category 1b: Key Wear (Phase 2) — bytes/messages encrypted under the
     * CURRENT key, reset by risk_notify_rekeyed() on every real rekey.
     * Accumulated in risk_report_tx(), independent of tx_app_packets/
     * tx_app_bytes above (which reset every scoring cycle for tx-pattern
     * baselining; these never reset except on rekey). 64-bit and saturating
     * (never wraps) — see risk_report_tx() in risk_api.c. */
    uint64_t bytes_under_current_key;
    uint64_t messages_under_current_key;
    float score_key_wear; /* last key-wear sub-score [0, 100] */

    /* Category 2: Behavioral Anomaly Signal */
    float score_behavioral_anomaly; /* last anomaly sub-score [0, 100] */

    /* Phase 3: per-socket TCP_INFO, preferred anomaly measurement path.
     * registered_fd = -1 means no socket registered (risk_register_socket
     * never called, or risk_session_close already dropped it) — falls back
     * to host-wide /proc/net/snmp. The engine never closes this fd. */
    int registered_fd;
    SocketTcpInfo tcp_info_prev;   /* previous cumulative snapshot, for deltas */
    int tcp_info_seeded;           /* 1 once tcp_info_prev holds a real first read */
    float score_socket_anomaly;    /* last per-socket anomaly sub-score [0, 100] */
    risk_anomaly_source_t anomaly_source; /* which path produced the last anomaly score */

    /* Category 3: Transmission Pattern */
    float baseline_packet_rate; /* packets/sec mean from learning window */
    float baseline_packet_size_avg; /* bytes/packet mean from learning window */
    float baseline_packet_rate_stddev; /* packets/sec stddev from learning window (0 if <2 samples) */
    float baseline_packet_size_stddev; /* bytes/packet stddev from learning window (0 if <2 samples) */
    int learning_window_complete;   /* 1 once a real sample exists past learning_window_seconds */
    long tx_app_packets;  /* app-reported packets accumulated since last scoring cycle */
    long tx_app_bytes;    /* app-reported bytes accumulated since last scoring cycle */
    long learning_window_end_time;  /* unix time when learning window closed */
    float learning_rate_sum;        /* running sum for incremental mean */
    float learning_size_sum;        /* running sum for incremental mean */
    float learning_rate_sumsq;      /* running sum of squares, for variance */
    float learning_size_sumsq;      /* running sum of squares, for variance */
    int learning_sample_count;      /* real-traffic samples collected so far */
    float score_tx_pattern;         /* last tx pattern sub-score [0, 100] */

    /* Phase 4 — Data Sensitivity Score (DSS) and t=0 floor.
     * Set once, at handshake, by risk_evaluate_ex(); only ever raised
     * afterward by risk_redeclare_session_type() — never lowered
     * mid-session (RISK_SYSTEM.md §5.4 item 2, §6 no-downgrade rule). */
    char session_type[64]; /* must match DSS_SESSION_TYPE_MAX in risk_dss.h —
                             * duplicated here rather than including risk_dss.h,
                             * to avoid a circular include (risk_dss.h includes
                             * this file for GatewayConfig). */
    int session_type_known;   /* 0 if session_type was NULL/unregistered at last (re)declaration */
    float dss_score;          /* [0, 100], 0 if dss_enabled is false */

    /* Phase 4 part 3 — application packet tracing (declared vs. observed).
     * Bounded, O(1) running counters (no ring buffer needed) — reset every
     * scoring cycle, mirroring tx_app_packets/tx_app_bytes's pattern. Fed
     * by risk_report_app_msg(). */
    long app_msg_count;          /* messages this scoring interval */
    long app_msg_bytes;          /* total bytes this scoring interval */
    long app_msg_bytes_dev_to_gw; /* subset of app_msg_bytes flowing device->gateway */
    float score_declaration_mismatch; /* last sub-score [0, 100] */

    /* Category 4: Network Boundary Context */
    float boundary_weight_applied;  /* boundary multiplier used in last scoring cycle */

    /* Scoring output, updated each scoring interval */
    float last_crs_score;             /* last composite risk score [0, 100] */
    risk_kem_mode_t last_recommended_mode; /* last recommended crypto mode */
    int rekey_required;               /* 1 if rekey is needed this cycle */
    long last_scored;                 /* unix time of last completed scoring cycle */
    int full_score_requested;         /* set by fast-watch loop when spike detected */
    risk_override_reason_t override_reason; /* saturation override reason from last cycle, if any */

    int active; /* 1 if this slot is in use, 0 if free */
} SessionState;

/* -------------------------------------------------------------------------
 * InterfaceStats — raw counter snapshots for a network interface.
 * One per interface, populated from /proc/net/dev and /proc/net/snmp.
 * ------------------------------------------------------------------------- */
typedef struct {
    char interface_name[IFACE_NAME_MAX]; /* Linux interface name, e.g. "eth0" */

    /* previous poll snapshot from /proc/net/dev */
    unsigned long long rx_packets_prev;
    unsigned long long rx_errors_prev;
    unsigned long long rx_drop_prev;
    unsigned long long tx_packets_prev;

    /* previous TCP retransmit count from /proc/net/snmp RetransSegs */
    unsigned long long retransmit_prev;

    /* current poll snapshot */
    unsigned long long rx_packets_curr;
    unsigned long long rx_errors_curr;
    unsigned long long rx_drop_curr;
    unsigned long long tx_packets_curr;
    unsigned long long tx_bytes_curr;

    /* previous tx snapshot (for delta computation in tx_pattern scoring) */
    unsigned long long tx_bytes_prev;

    /* current TCP retransmit count */
    unsigned long long retransmit_curr;

    long last_poll_time; /* unix time of the most recent poll */
} InterfaceStats;

/* -------------------------------------------------------------------------
 * DeviceIfaceState — per-device traffic counters from iptables.
 * One entry per active session, keyed by device_ip. (REVIEW LATER)
 * ------------------------------------------------------------------------- */
typedef struct {
    char device_ip[46];

    unsigned long long packets_prev;
    unsigned long long bytes_prev;

    unsigned long long packets_curr;
    unsigned long long bytes_curr;

    long last_read_time;
} DeviceIfaceState;

/* -------------------------------------------------------------------------
 * GatewayConfig — loaded from risk_config.json at startup, read-only after.
 * ------------------------------------------------------------------------- */
typedef struct {
    char tb1_interface[IFACE_NAME_MAX]; /* Linux interface name for TB1 */
    char tb2_interface[IFACE_NAME_MAX]; /* Linux interface name for TB2 */

    float boundary_risk_weight_tb1;
    float boundary_risk_weight_tb2;

    int learning_window_seconds;
    int profile_min_sessions;

    float w_session_age;  /* ERS weight, must sum to 1.0 with the others.
                            * Phase 2: demoted to a small re-auth-freshness
                            * term — key_wear now carries the load age used
                            * to carry (RISK_SYSTEM.md §4.2). */
    float w_anomaly;
    float w_tx_pattern;
    float w_key_wear;      /* ERS weight, Phase 2. Dominant HNDL/key-exposure
                             * signal — bytes/messages under the current key. */
    float w_declaration_mismatch; /* ERS weight, Phase 4 part 3. */

    /* ── Phase 4: Data Sensitivity Score (DSS) — RISK_SYSTEM.md §5 ────────
     * dss_enabled gates ALL of this: false (default) preserves the exact
     * pre-Phase-4 behavior (crs_score = ers, no floor, no fail-closed-on-
     * unknown-session_type) so existing deployments don't flip unexpectedly
     * — see risk_evaluate_ex() in risk_api.c. */
    int dss_enabled;
    float alpha; /* CRS = alpha*DSS + beta*ERS, linear model only (logit folds DSS in directly) */
    float beta;
    float dss_pq_required_floor; /* DSS >= this -> initial posture is PQ_REQUIRED, t=0, sticky */
    char session_registry_path[256];
    /* Mirror registry for the OTHER declaring direction (Server -> Gateway,
     * since GatewayHello is sent BY the Server -- see gateway.c's header
     * comment). Same schema/formula, loaded into a second DssRegistry
     * instance (risk_api.c's g_server_dss_registry) alongside the device
     * one; see risk_get_server_session_envelope() in risk_engine.h. */
    char server_session_registry_path[256];

    /* DSS formula's three axis tables (risk_dss.c), config-driven per the
     * redesign prompt's "nothing stays hardcoded" rule. Indexed by
     * dss_horizon_t (4), dss_reversibility_t (4), dss_aggregation_t (2). */
    float dss_horizon_base[4];
    float dss_reversibility_modifier[4];
    float dss_aggregation_addend[2];

    /* Phase 4 part 3 — declaration_mismatch scoring (risk_scores.c).
     * PLACEHOLDER sub-weights (must sum to 1.0) and tolerances. */
    float w_decl_rate;
    float w_decl_size;
    float w_decl_direction;
    float declaration_mismatch_tolerance_frac; /* distance outside [min,max], as a
                                                 * fraction of range width, that saturates */
    float declaration_direction_tolerance;     /* |observed - declared| direction_ratio that saturates */

    float threshold_classical; /* ERS <= this → CLASSICAL; above → PQ */

    /* ── Phase 2: key-wear limits (RISK_SYSTEM.md §4.2) ───────────────────
     * Hard ceilings come from published AEAD usage limits (cited in
     * risk_scores.c::score_key_wear() and RISK_SYSTEM.md §7); these config
     * values are POLICY PLACEHOLDERS set well below those ceilings, not the
     * ceilings themselves. */
    uint64_t key_wear_bytes_limit;
    uint64_t key_wear_msgs_limit;

    /* ── Phase 1: log-odds ERS model (RISK_SYSTEM.md §7) ──────────────────
     * "linear" (default, existing weighted-sum formula) or "logit". The
     * default stays "linear" until a later phase's gate approves the
     * switch — see CLAUDE_CODE_RISK_REDESIGN_PROMPT.md Phase 1 step 4. */
    char ers_model[16];

    /* Per-boundary log-odds weight blocks. Both blocks currently hold
     * identical PLACEHOLDER values (see RISK_SYSTEM.md §7 for derivation);
     * boundary_logit_bias_tb1/tb2 below carry the per-boundary difference
     * instead, in place of the linear model's multiplicative boundary
     * weight. This is the first step toward genuinely different per-
     * boundary scoring (RISK_SYSTEM.md §8, Requirement 2). */
    float ers_logit_tb1_w0;
    float ers_logit_tb1_w_age;
    float ers_logit_tb1_w_anomaly;
    float ers_logit_tb1_w_tx;
    float ers_logit_tb1_w_key_wear; /* Phase 2 */
    float ers_logit_tb1_w_declaration_mismatch; /* Phase 4 */
    float ers_logit_tb1_w_dss; /* Phase 4 — DSS folded in directly, per the
                                 * redesign prompt's "add DSS as another
                                 * log-odds term instead of a raw weighted
                                 * sum" instruction (logit model only). */

    float ers_logit_tb2_w0;
    float ers_logit_tb2_w_age;
    float ers_logit_tb2_w_anomaly;
    float ers_logit_tb2_w_tx;
    float ers_logit_tb2_w_key_wear; /* Phase 2 */
    float ers_logit_tb2_w_declaration_mismatch; /* Phase 4 */
    float ers_logit_tb2_w_dss; /* Phase 4 */

    /* Additive log-odds bias per boundary — logit-model analogue of
     * boundary_risk_weight_tb1/tb2. PLACEHOLDER, derived as ln(weight) so
     * the existing (also unvalidated) linear multiplier is preserved
     * exactly in odds-space; see RISK_SYSTEM.md §7. */
    float boundary_logit_bias_tb1;
    float boundary_logit_bias_tb2;

    /* If any single ERS sub-score (session age / anomaly / tx pattern,
     * each 0-100) reaches this, the decision escalates to PQ regardless of
     * the combined score (Phase 1 "saturation override"). Applies under
     * both ers_model settings. PLACEHOLDER — not calibrated. */
    float saturation_override_threshold;

    /* Minimum rx packets in a scoring interval before anomaly rates are
     * trusted. Below this, a percentage is too noisy to be meaningful (e.g.
     * 1 retransmit out of 3 packets = 33%) — anomaly score is held at 0.
     * Reused as the per-socket path's sample gate too (Phase 3) — same
     * "too few samples to trust a rate" reasoning applies either way. */
    int anomaly_min_packet_sample;

    /* ── Phase 3: per-socket TCP_INFO anomaly scoring (RISK_SYSTEM.md §4.3) ─
     * PLACEHOLDER maxes/weights — distinct from the host-wide path's
     * error_max/drop_max/retransmit_max (score_behavioral_anomaly) because
     * these are different physical quantities (segment-level retransmit/
     * loss ratios and an RTT-jitter ratio, not interface error/drop rates).
     * Must sum to 1.0 (validated), same invariant as w_session_age/etc. */
    float socket_w_retransmit;
    float socket_w_loss;
    float socket_w_rtt_spike;
    float socket_retransmit_max;  /* retransmit_delta/pkt_delta ratio that saturates the sub-score */
    float socket_loss_max;        /* loss_delta/pkt_delta ratio that saturates the sub-score */
    float socket_rtt_spike_max;   /* rttvar_us/rtt_us ratio that saturates the sub-score */

    /* Scoring loop timing */
    int fast_watch_interval_seconds;  /* how often the fast-watch thread polls */
    int full_score_interval_seconds;  /* how often the full scoring loop runs */

    /* Fast-watch spike thresholds — if either delta exceeds these, a full
     * score is triggered immediately instead of waiting for the next cycle */
    int fast_watch_pkt_threshold;     /* packet delta that triggers immediate full score */
    int fast_watch_err_threshold;     /* error delta that triggers immediate full score */

    risk_mode_t available_modes[MAX_CRYPTO_MODES];
    int available_modes_count;

    char db_path[256];
} GatewayConfig;

#endif /* RISK_INTERNAL_H */
