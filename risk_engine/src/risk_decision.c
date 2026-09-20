#include <string.h>
#include <stdio.h>

#include "risk_decision.h"

/* Returns 1 if mode is in config->available_modes[], 0 otherwise.
 * When available_modes_count == 0 all modes are considered available —
 * this lets scoring tests run without requiring Crypto Engine integration. */
static int mode_available(const GatewayConfig *config, risk_kem_mode_t mode)
{
    if (config->available_modes_count == 0) return 1;
    for (int i = 0; i < config->available_modes_count; i++) {
        if (config->available_modes[i] == mode) return 1;
    }
    return 0;
}

/*
 * compute_decision — maps an ERSResult to a RiskDecision.
 * Does NOT write to session or any other state.
 * The scoring loop updates session state after calling this.
 */
RiskDecision compute_decision(const uint8_t *session_id,
                              const ERSResult *ers_result,
                              const SessionState *session,
                              const GatewayConfig *config)
{
    RiskDecision d;
    memset(&d, 0, sizeof(d));

    if (!ers_result || !config) {
        return d;
    }

    if (session_id)
        memcpy(d.session_id, session_id, 16);

    float ers = ers_result->ers;

    /* Saturation override (Phase 1): a single channel pinned at or above
     * saturation_override_threshold forces PQ regardless of the combined
     * score, independent of ers_model. Checked in a fixed order (age,
     * then anomaly, then tx) — only the first saturated channel is
     * recorded when more than one saturates simultaneously. */
    risk_override_reason_t override_reason = RISK_OVERRIDE_NONE;
    if (ers_result->session_age_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_SESSION_AGE;
    else if (ers_result->anomaly_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_ANOMALY;
    else if (ers_result->tx_pattern_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_TX_PATTERN;
    else if (ers_result->key_wear_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_KEY_WEAR;

    risk_kem_mode_t recommended;
    if (override_reason != RISK_OVERRIDE_NONE)     recommended = CRYPTO_MODE_PQ;
    else if (ers <= config->threshold_classical)   recommended = CRYPTO_MODE_CLASSICAL;
    else                                            recommended = CRYPTO_MODE_PQ;

    /* No-downgrade rule: once a session has been upgraded to PQ it stays there.
     * De-escalation only happens at session restart, never mid-session. */
    if (session != NULL && session->last_recommended_mode == CRYPTO_MODE_PQ)
        recommended = CRYPTO_MODE_PQ;

    /* Downgrade if hardware doesn't support the recommended mode */
    if (config->available_modes_count > 0) {
        while (!mode_available(config, recommended)) {
            if (recommended == CRYPTO_MODE_PQ) {
                recommended = CRYPTO_MODE_CLASSICAL;
            } else {
                /* REVIEW LATER: correct fallback if even CLASSICAL is unavailable. */
                fprintf(stderr,
                        "compute_decision: CLASSICAL unavailable — using CLASSICAL anyway\n");
                break;
            }
        }
    }

    /* Rekey logic: fire only when the mode actually upgrades (Classical → PQ).
     * If already in PQ there is no higher mode to move to, so no rekey is needed.
     * Skip on the first scoring cycle (last_scored == 0) — no prior mode to compare. */
    d.rekey_required = 0;
    if (session != NULL && session->last_scored > 0) {
        d.rekey_required = (recommended > session->last_recommended_mode);
    }

    d.crs_score = ers;
    d.recommended_mode = recommended;
    d.component_session_age = ers_result->session_age_score;
    d.component_anomaly = ers_result->anomaly_score;
    d.component_tx_pattern = ers_result->tx_pattern_score;
    d.component_key_wear = ers_result->key_wear_score;
    d.boundary_weight_applied = ers_result->boundary_weight;
    d.override_reason = override_reason;
    d.anomaly_source = ers_result->anomaly_source;
    /* score_timestamp is set by the caller — only the scoring loop has the clock */

    return d;
}
