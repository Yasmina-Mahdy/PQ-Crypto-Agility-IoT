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

    /* Mode mapping — HYBRID is a stretch goal and is not active.
     * Anything above threshold_pq stays at PQ until HYBRID is enabled. */
    risk_kem_mode_t recommended = CRYPTO_MODE_CLASSICAL;
    if (ers <= config->threshold_classical) recommended = CRYPTO_MODE_CLASSICAL;
    else                                    recommended = CRYPTO_MODE_PQ;
    /* REVIEW LATER: add CRYPTO_MODE_HYBRID branch here when hardware team
     * confirms HYBRID support. Threshold: ers > config->threshold_pq. */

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
    d.boundary_weight_applied = ers_result->boundary_weight;
    /* score_timestamp is set by the caller — only the scoring loop has the clock */

    return d;
}
