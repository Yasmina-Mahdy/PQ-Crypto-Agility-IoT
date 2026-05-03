#include "risk_ers.h"

static float clampf(float v, float lo, float hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/*
 * compute_ers — assemble the four scoring categories into a single ERS.
 *
 * This function is pure: it calls score functions, applies weights and the
 * boundary multiplier, clamps, and returns. It does not read from any system
 * files and does not write any state. The caller owns all state updates.
 */
ERSResult compute_ers(long                   session_age_seconds,
                      const AnomalyInputs    *anomaly,
                      const TxPatternInputs  *tx,
                      const DeviceProfile    *profile,
                      const SessionState     *session,
                      const GatewayConfig    *config)
{
    ERSResult r = {0};

    /* ── Compute each sub-score ── */
    r.session_age_score = score_session_age(session_age_seconds);
    r.anomaly_score     = score_behavioral_anomaly(anomaly);
    r.tx_pattern_score  = score_tx_pattern(tx, profile, session);

    /* ── Boundary weight: default TB1 (1.0) when no session provided ── */
    r.boundary_weight = session
                        ? get_boundary_weight(session->boundary_id)
                        : 1.0f;

    /* ── Weighted sum then boundary amplification ── */
    float weighted = config->w_session_age * r.session_age_score
                   + config->w_anomaly     * r.anomaly_score
                   + config->w_tx_pattern  * r.tx_pattern_score;

    r.ers = clampf(weighted * r.boundary_weight, 0.0f, 100.0f);
    return r;
}

/*
 * compute_anomaly_inputs — derive AnomalyInputs from raw counter deltas.
 * All three rates are expressed as a fraction of rx_packet_delta.
 * Returns a zeroed struct when rx_packet_delta <= 0 (guards division by zero).
 */
AnomalyInputs compute_anomaly_inputs(long rx_packet_delta,
                                      long rx_error_delta,
                                      long rx_drop_delta,
                                      long retransmit_delta)
{
    AnomalyInputs a = {0};
    if (rx_packet_delta <= 0) return a;

    a.error_rate      = (float)rx_error_delta   / (float)rx_packet_delta;
    a.drop_rate       = (float)rx_drop_delta     / (float)rx_packet_delta;
    a.retransmit_rate = (float)retransmit_delta  / (float)rx_packet_delta;
    return a;
}

/*
 * compute_tx_inputs — derive TxPatternInputs from raw counter deltas.
 * Returns a zeroed struct on division-by-zero guards.
 */
TxPatternInputs compute_tx_inputs(long packet_delta,
                                   long bytes_delta,
                                   long time_delta_seconds)
{
    TxPatternInputs t = {0};
    if (time_delta_seconds <= 0 || packet_delta <= 0) return t;

    t.current_packet_rate     = (float)packet_delta / (float)time_delta_seconds;
    t.current_packet_size_avg = (float)bytes_delta  / (float)packet_delta;
    return t;
}
