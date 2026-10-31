#ifndef RISK_SCORES_H
#define RISK_SCORES_H

/* risk_scores.h — Individual risk scoring functions. */

#include "risk_internal.h"
#include "risk_dss.h" /* DssRegistryEntry, for score_declaration_mismatch */

/* Rates derived from interface counter deltas over one scoring interval.
 * Each field is a fraction: delta_count / rx_packet_delta.
 * Populated by compute_anomaly_inputs() in risk_ers.c. */
typedef struct {
    float error_rate; /* rx_error_delta / rx_packet_delta */
    float drop_rate; /* rx_drop_delta / rx_packet_delta */
    float retransmit_rate; /* retransmit_delta / rx_packet_delta */
} AnomalyInputs;

/* Traffic measurements for the current scoring interval.
 * Populated by compute_tx_inputs() in risk_ers.c. */
typedef struct {
    float current_packet_rate; /* packets per second this interval */
    float current_packet_size_avg; /* bytes per packet this interval */
} TxPatternInputs;

/* Score grows with session length, asymptotically approaches 100.
 * Returns 0.0 for age <= 0.
 * Phase 2: demoted to a minor re-auth-freshness term — see score_key_wear
 * for the dominant HNDL/key-exposure signal. */
float score_session_age(long session_age_seconds);

/* Category 1b (Phase 2) — Key Wear.
 * score_key_wear(bytes, messages, config) =
 *   100 * clamp(max(bytes / key_wear_bytes_limit, messages / key_wear_msgs_limit), 0, 1)
 * Linear to the configured policy limit (not exponential/saturating like
 * session age): these limits are hard usage ceilings, not a decaying-hazard
 * curve, so "50" should mean "half the policy budget used," not an
 * early-saturating proxy. See RISK_SYSTEM.md §7 for the cited source of the
 * default limits (NIST SP 800-38D §8.3, RFC 8446 §5.5) and how far below
 * the actual hard ceilings the defaults are set.
 * Returns 0.0 if config is NULL or either limit is <= 0 (misconfigured —
 * treated as "no policy limit set" for that channel, not a division guard
 * to route around). */
float score_key_wear(uint64_t bytes_under_key, uint64_t messages_under_key,
                     const GatewayConfig *config);

/* Scores error, drop, and retransmit rates against fixed thresholds.
 * Returns 0.0 if inputs is NULL.
 * Phase 3: this is now the HOST-WIDE FALLBACK path only (gap #9) — used
 * when no socket is registered or TCP_INFO is unreadable. See
 * score_socket_anomaly for the preferred per-socket path. */
float score_behavioral_anomaly(const AnomalyInputs *inputs);

/* Per-socket anomaly measurements (Phase 3) — a different physical basis
 * than AnomalyInputs (host-wide error/drop rates): segment-level
 * retransmit/loss ratios and an RTT-jitter ratio, all derived from one
 * session's own TCP_INFO, not shared with any other session. */
typedef struct {
    float retransmit_rate; /* retransmit_delta / pkt_delta, this scoring interval */
    float loss_rate;       /* loss_delta / pkt_delta, this scoring interval */
    float rtt_spike_ratio; /* rttvar_us / max(rtt_us, 1) — instantaneous, not a delta */
} SocketAnomalyInputs;

/* Scores per-socket TCP_INFO-derived anomaly inputs (Phase 3's preferred,
 * per-session anomaly path). Returns 0.0 if inputs or config is NULL. */
float score_socket_anomaly(const SocketAnomalyInputs *inputs, const GatewayConfig *config);

/* Phase 4 part 3 — observed traffic measurements for the current scoring
 * interval, from risk_report_app_msg(). */
typedef struct {
    float observed_rate_hz;        /* app_msg_count / time_delta_seconds */
    float observed_size_avg;       /* app_msg_bytes / app_msg_count, 0 if count == 0 */
    float observed_direction_ratio; /* app_msg_bytes_dev_to_gw / app_msg_bytes, 0 if bytes == 0 */
    int   have_data;               /* 0 if app_msg_count == 0 this interval — nothing to compare */
} DeclarationObserved;

/* Scores how far `observed` falls outside the registry entry's declared
 * envelope (message size range, rate range, direction ratio) — same
 * tolerance-style approach as score_tx_pattern's flat-tolerance fallback,
 * applied against a fixed declared prior instead of a learned baseline.
 * Returns 0.0 if observed is NULL, !observed->have_data, entry is NULL
 * (unknown session_type — no envelope to check against), or config is NULL. */
float score_declaration_mismatch(const DeclarationObserved *observed,
                                 const DssRegistryEntry *entry,
                                 const GatewayConfig *config);

/* Scores how much current traffic deviates from the intra-session baseline.
 * Returns 0.0 if current is NULL or no baseline exists yet (Case 3).
 * // REVIEW LATER: device profile (cross-session history) removed for now
 * // will be added back in a later phase to improve tx pattern scoring */
float score_tx_pattern(const TxPatternInputs *current,
                       const SessionState *session);

/* Returns a boundary multiplier from config: boundary_risk_weight_tb1/tb2.
 * Applied at the end of ERS computation, not a 0-100 score. */
float get_boundary_weight(BoundaryID boundary, const GatewayConfig *config);

/* Returns the additive log-odds bias for a boundary, from config:
 * boundary_logit_bias_tb1/tb2. Used by the logit ERS model in place of
 * get_boundary_weight's multiplier. */
float get_boundary_logit_bias(BoundaryID boundary, const GatewayConfig *config);

#endif /* RISK_SCORES_H */
