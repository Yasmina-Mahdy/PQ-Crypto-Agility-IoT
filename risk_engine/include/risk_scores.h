#ifndef RISK_SCORES_H
#define RISK_SCORES_H

/*
 * risk_scores.h — Individual risk scoring functions.
 *
 * Every function declared here is pure: given the same inputs it always
 * returns the same output with no global state, no I/O, and no side effects.
 * This makes them unit-testable without any infrastructure.
 */

#include "risk_internal.h"

/* ── Input aggregates ────────────────────────────────────────────────────── */

/* Rates derived from interface counter deltas over one scoring interval.
 * Each field is a dimensionless fraction: delta_count / rx_packet_delta.
 * Populated by compute_anomaly_inputs() in risk_ers.c from raw counters. */
typedef struct {
    float error_rate;       /* rx_error_delta     / rx_packet_delta */
    float drop_rate;        /* rx_drop_delta      / rx_packet_delta */
    float retransmit_rate;  /* retransmit_delta   / rx_packet_delta */
} AnomalyInputs;

/* Traffic measurements for the current scoring interval.
 * Populated by compute_tx_inputs() in risk_ers.c from raw counters. */
typedef struct {
    float current_packet_rate;      /* packets per second in this interval */
    float current_packet_size_avg;  /* bytes per packet in this interval */
} TxPatternInputs;

/* ── Score function declarations ─────────────────────────────────────────── */

/*
 * score_session_age — Category 1: Session Age [0.0, 100.0]
 * Returns 0.0 for age <= 0.
 */
float score_session_age(long session_age_seconds);

/*
 * score_behavioral_anomaly — Category 2: Behavioral Anomaly Signal [0.0, 100.0]
 * Returns 0.0 if inputs is NULL.
 */
float score_behavioral_anomaly(const AnomalyInputs *inputs);

/*
 * score_tx_pattern — Category 3: Transmission Pattern [0.0, 100.0]
 * Returns 0.0 if current is NULL.
 * Priority: cross-session profile > intra-session baseline > 0.0.
 */
float score_tx_pattern(const TxPatternInputs *current,
                        const DeviceProfile  *profile,
                        const session_ctx_t  *session);

/*
 * get_boundary_weight — Category 4: Network Boundary Context
 * Returns a multiplier (NOT a 0-100 score).  TB1 = 1.0, TB2 = 1.3.
 */
float get_boundary_weight(BoundaryID boundary);

#endif /* RISK_SCORES_H */
