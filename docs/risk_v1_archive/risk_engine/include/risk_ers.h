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
    float session_age_score; /* Category 1 output [0, 100] (freshness only, Phase 2) */
    float anomaly_score;     /* Category 2 output [0, 100] */
    float tx_pattern_score;  /* Category 3 output [0, 100] */
    float key_wear_score;    /* Category 1b output [0, 100] (Phase 2) */
    float declaration_mismatch_score; /* Category 3b output [0, 100] (Phase 4) */
    float boundary_weight;   /* Category 4 multiplier (1.0 or 1.3) */
    float ers;               /* final clamped ERS [0, 100] (== CRS for the logit model when
                               * dss_enabled — see compute_ers's doc comment) */
    risk_anomaly_source_t anomaly_source; /* which path produced anomaly_score (Phase 3) */
} ERSResult;

/* Assemble ERS from pre-computed inputs. session may be NULL (uses TB1 weight, no baseline). */
ERSResult compute_ers(long session_age_seconds,
                      const AnomalyInputs *anomaly,
                      const TxPatternInputs *tx,
                      const SessionState *session,
                      const GatewayConfig *config);

/* Derive AnomalyInputs from raw counter deltas. Returns zeroed struct when
 * rx_packet_delta <= 0, or below min_packet_sample (rates from too few
 * packets are statistically noisy — e.g. 1 retransmit out of 3 packets
 * reads as 33%). Pass min_packet_sample <= 0 to disable the sample gate. */
AnomalyInputs compute_anomaly_inputs(long rx_packet_delta,
                                     long rx_error_delta,
                                     long rx_drop_delta,
                                     long retransmit_delta,
                                     long min_packet_sample);

/* Derive TxPatternInputs from raw counter deltas. Returns zeroed struct on guard conditions. */
TxPatternInputs compute_tx_inputs(long packet_delta,
                                  long bytes_delta,
                                  long time_delta_seconds);

#endif /* RISK_ERS_H */
