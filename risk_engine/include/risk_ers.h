#ifndef RISK_ERS_H
#define RISK_ERS_H

/*
 * risk_ers.h — ERS computation.
 * compute_ers combines the four scoring categories into one score.
 * Pure: no global state, no I/O, no side effects.
 */

#include "risk_scores.h"

/* All component scores plus the final ERS.
 * Returned as a struct so callers can log each component without recomputing. */
typedef struct {
    float session_age_score; /* Category 1 output [0, 100] */
    float anomaly_score;     /* Category 2 output [0, 100] */
    float tx_pattern_score;  /* Category 3 output [0, 100] */
    float boundary_weight;   /* Category 4 multiplier (1.0 or 1.3) */
    float ers;               /* final clamped ERS [0, 100] */
} ERSResult;

/*
 * compute_ers — assemble ERS from pre-computed inputs.
 *
 * session_age_seconds: current_time - session->start_time (caller computes)
 * anomaly:  rates derived from interface counter deltas
 * tx:       traffic measurements for this interval
 * session:  current session context (used for boundary_id and intra-session
 *           baseline; may be NULL, in which case TB1 weight and no baseline)
 * config:   gateway config supplying w_* weights
 *
 * Returns a populated ERSResult. Does not read system files or write any state.
 */
ERSResult compute_ers(long session_age_seconds,
                      const AnomalyInputs *anomaly,
                      const TxPatternInputs *tx,
                      const SessionState *session,
                      const GatewayConfig *config);

/*
 * compute_anomaly_inputs — derive AnomalyInputs from raw counter deltas.
 * Returns a zeroed struct when rx_packet_delta <= 0.
 * REVIEW LATER: called by data collection layer in next phase.
 */
AnomalyInputs compute_anomaly_inputs(long rx_packet_delta,
                                     long rx_error_delta,
                                     long rx_drop_delta,
                                     long retransmit_delta);

/*
 * compute_tx_inputs — derive TxPatternInputs from raw counter deltas.
 * Returns a zeroed struct on division-by-zero guards.
 * REVIEW LATER: called by data collection layer in next phase.
 */
TxPatternInputs compute_tx_inputs(long packet_delta,
                                  long bytes_delta,
                                  long time_delta_seconds);

#endif /* RISK_ERS_H */
