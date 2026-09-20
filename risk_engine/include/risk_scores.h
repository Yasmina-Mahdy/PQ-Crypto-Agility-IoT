#ifndef RISK_SCORES_H
#define RISK_SCORES_H

/* risk_scores.h — Individual risk scoring functions. */

#include "risk_internal.h"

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
 * Returns 0.0 for age <= 0. */
float score_session_age(long session_age_seconds);

/* Scores error, drop, and retransmit rates against fixed thresholds.
 * Returns 0.0 if inputs is NULL. */
float score_behavioral_anomaly(const AnomalyInputs *inputs);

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
