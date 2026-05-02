#ifndef RISK_ERS_H
#define RISK_ERS_H

/*
 * risk_ers.h — ERS (Exposure Risk Score) computation.
 *
 * compute_ers assembles the four scoring categories into a single composite
 * score. It is pure: no global state, no I/O, no side effects.
 */

#include "risk_scores.h"

/* All component scores plus the final ERS — returned as a single struct
 * so callers can log each component without re-computing. */
typedef struct {
    float session_age_score;  /* raw Category 1 output [0, 100] */
    float anomaly_score;      /* raw Category 2 output [0, 100] */
    float tx_pattern_score;   /* raw Category 3 output [0, 100] */
    float boundary_weight;    /* Category 4 multiplier (1.0 or 1.3) */
    float ers;                /* final clamped ERS [0, 100] */
} ERSResult;

/*
 * compute_ers — assemble ERS from pre-computed inputs.
 *
 * session_age_seconds: current_time - session->re_start_time (caller computes)
 * anomaly:  pointer to rates derived from interface counter deltas
 * tx:       pointer to traffic measurements for this interval
 * profile:  device's cross-session profile (may be NULL)
 * session:  current session context (used for boundary_id and intra-session
 *           baseline; may be NULL, in which case TB1 weight and no baseline)
 * config:   gateway config supplying w_* weights
 *
 * Returns a populated ERSResult. Does NOT read from any system files
 * or write any state. Caller is responsible for state updates after return.
 */
ERSResult compute_ers(long                    session_age_seconds,
                      const AnomalyInputs    *anomaly,
                      const TxPatternInputs  *tx,
                      const DeviceProfile    *profile,
                      const session_ctx_t    *session,
                      const GatewayConfig    *config);

/*
 * compute_anomaly_inputs — derive AnomalyInputs from raw counter deltas.
 * Guards against division by zero when rx_packet_delta == 0.
 * REVIEW LATER: called by data collection layer in next phase.
 */
AnomalyInputs compute_anomaly_inputs(long rx_packet_delta,
                                      long rx_error_delta,
                                      long rx_drop_delta,
                                      long retransmit_delta);

/*
 * compute_tx_inputs — derive TxPatternInputs from raw counter deltas.
 * Guards against division by zero.
 * REVIEW LATER: called by data collection layer in next phase.
 */
TxPatternInputs compute_tx_inputs(long packet_delta,
                                   long bytes_delta,
                                   long time_delta_seconds);

#endif /* RISK_ERS_H */
