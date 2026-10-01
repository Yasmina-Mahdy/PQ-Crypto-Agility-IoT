#include <math.h>
#include <string.h>

#include "risk_ers.h"

static float clampf(float v, float lo, float hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/* Numerically stable sigmoid — avoids overflow in expf() for large |x|,
 * unlike the textbook 1/(1+e^-x) form. */
static float sigmoidf(float x)
{
    if (x >= 0.0f) {
        float z = expf(-x);
        return 1.0f / (1.0f + z);
    } else {
        float z = expf(x);
        return z / (1.0f + z);
    }
}

/* Selects the per-boundary log-odds weight block. Both blocks currently
 * hold identical PLACEHOLDER values (RISK_SYSTEM.md §7); boundary_logit_bias
 * carries the per-boundary difference instead. */
static void get_logit_weights(BoundaryID boundary, const GatewayConfig *config,
                              float *w0, float *w_age, float *w_anomaly, float *w_tx,
                              float *w_key_wear, float *w_declaration_mismatch, float *w_dss)
{
    if (boundary == TB2) {
        *w0          = config->ers_logit_tb2_w0;
        *w_age       = config->ers_logit_tb2_w_age;
        *w_anomaly   = config->ers_logit_tb2_w_anomaly;
        *w_tx        = config->ers_logit_tb2_w_tx;
        *w_key_wear  = config->ers_logit_tb2_w_key_wear;
        *w_declaration_mismatch = config->ers_logit_tb2_w_declaration_mismatch;
        *w_dss       = config->ers_logit_tb2_w_dss;
    } else {
        *w0          = config->ers_logit_tb1_w0;
        *w_age       = config->ers_logit_tb1_w_age;
        *w_anomaly   = config->ers_logit_tb1_w_anomaly;
        *w_tx        = config->ers_logit_tb1_w_tx;
        *w_key_wear  = config->ers_logit_tb1_w_key_wear;
        *w_declaration_mismatch = config->ers_logit_tb1_w_declaration_mismatch;
        *w_dss       = config->ers_logit_tb1_w_dss;
    }
}

/*
 * compute_ers — assembles the scoring categories into a single ERS.
 *
 * Two models, selected by config->ers_model:
 *   "linear" (default) — the original weighted-sum × boundary-multiplier.
 *                         DSS is NOT folded in here — the linear model's
 *                         CRS = alpha·DSS + beta·ERS blend happens in
 *                         compute_decision(), a raw weighted sum of two
 *                         already-0-100 scores.
 *   "logit"            — log-odds combination: ERS = 100 · sigmoid(logit_p),
 *                         logit_p = w0 + w_age·z_age + w_anom·z_anom
 *                                   + w_tx·z_tx + w_key_wear·z_key_wear
 *                                   + w_declaration_mismatch·z_decl
 *                                   + w_dss·z_dss (only if config->dss_enabled)
 *                                   + boundary_logit_bias,
 *                         with z = sub-score / 100. Per
 *                         CLAUDE_CODE_RISK_REDESIGN_PROMPT.md Phase 4 part 2
 *                         step 3, DSS is "another log-odds term instead of
 *                         a raw weighted sum" for this model — so for the
 *                         logit model, this function's own output IS CRS,
 *                         and compute_decision() does not blend DSS again.
 *                         Fails closed (ERS=100) if logit_p is ever NaN/Inf.
 */
ERSResult compute_ers(long session_age_seconds,
                      const AnomalyInputs *anomaly,
                      const TxPatternInputs *tx,
                      const SessionState *session,
                      const GatewayConfig *config)
{
    ERSResult r = {0};

    BoundaryID boundary = session ? session->boundary_id : TB1;

    r.session_age_score = score_session_age(session_age_seconds);
    r.tx_pattern_score = score_tx_pattern(tx, session);

    /* Phase 3: prefer the per-socket TCP_INFO score the caller (risk_api.c's
     * collect_and_compute) already computed into session->score_socket_anomaly,
     * when it actually ran this cycle. Falls back to the host-wide path
     * otherwise — including for every existing test's zero-initialized
     * SessionState, and for session == NULL, since
     * RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED is the enum's zero value. */
    if (session && session->anomaly_source == RISK_ANOMALY_SOURCE_PER_SOCKET) {
        r.anomaly_score = session->score_socket_anomaly;
    } else {
        r.anomaly_score = score_behavioral_anomaly(anomaly);
    }
    r.anomaly_source = session ? session->anomaly_source : RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED;
    r.key_wear_score = score_key_wear(session ? session->bytes_under_current_key : 0,
                                      session ? session->messages_under_current_key : 0,
                                      config);
    /* Phase 4: like key_wear/anomaly, the caller (risk_api.c) precomputes
     * this into session->score_declaration_mismatch each cycle. */
    r.declaration_mismatch_score = session ? session->score_declaration_mismatch : 0.0f;

    /* Default to TB1 (1.0) when no session is provided */
    r.boundary_weight = get_boundary_weight(boundary, config);

    if (strcmp(config->ers_model, "logit") == 0) {
        float w0, w_age, w_anomaly, w_tx, w_key_wear, w_decl, w_dss;
        get_logit_weights(boundary, config, &w0, &w_age, &w_anomaly, &w_tx, &w_key_wear,
                          &w_decl, &w_dss);
        float bias = get_boundary_logit_bias(boundary, config);

        float z_age      = r.session_age_score  / 100.0f;
        float z_anom     = r.anomaly_score      / 100.0f;
        float z_tx       = r.tx_pattern_score   / 100.0f;
        float z_key_wear = r.key_wear_score     / 100.0f;
        float z_decl     = r.declaration_mismatch_score / 100.0f;

        float logit_p = w0 + w_age * z_age + w_anomaly * z_anom + w_tx * z_tx
                       + w_key_wear * z_key_wear + w_decl * z_decl + bias;

        if (config->dss_enabled && session) {
            float z_dss = session->dss_score / 100.0f;
            logit_p += w_dss * z_dss;
        }

        /* Security-sensitive default: fail closed toward PQ, never Classical. */
        r.ers = isfinite(logit_p) ? clampf(100.0f * sigmoidf(logit_p), 0.0f, 100.0f)
                                  : 100.0f;
    } else {
        float weighted = config->w_session_age * r.session_age_score
                       + config->w_anomaly * r.anomaly_score
                       + config->w_tx_pattern * r.tx_pattern_score
                       + config->w_key_wear * r.key_wear_score
                       + config->w_declaration_mismatch * r.declaration_mismatch_score;

        r.ers = clampf(weighted * r.boundary_weight, 0.0f, 100.0f);
    }

    return r;
}

/*
 * compute_anomaly_inputs — derive AnomalyInputs from raw counter deltas.
 * All three rates are expressed as a fraction of rx_packet_delta.
 * Returns a zeroed struct when rx_packet_delta <= 0, or below
 * min_packet_sample — a rate computed from too few packets is noise, not
 * signal (see risk_config_validate: anomaly_min_packet_sample).
 */
AnomalyInputs compute_anomaly_inputs(long rx_packet_delta,
                                     long rx_error_delta,
                                     long rx_drop_delta,
                                     long retransmit_delta,
                                     long min_packet_sample)
{
    AnomalyInputs a = {0};
    if (rx_packet_delta <= 0) return a;
    if (min_packet_sample > 0 && rx_packet_delta < min_packet_sample) return a;

    a.error_rate = (float)rx_error_delta / (float)rx_packet_delta;
    a.drop_rate = (float)rx_drop_delta / (float)rx_packet_delta;
    a.retransmit_rate = (float)retransmit_delta / (float)rx_packet_delta;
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

    t.current_packet_rate = (float)packet_delta / (float)time_delta_seconds;
    t.current_packet_size_avg = (float)bytes_delta / (float)packet_delta;
    return t;
}
