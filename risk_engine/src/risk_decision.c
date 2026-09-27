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

    /*
     * CRS (Phase 4): for the logit model, ers_result->ers already IS CRS —
     * compute_ers() folds DSS in directly when dss_enabled (see its doc
     * comment). For the linear model, blend here:
     *   crs = alpha*DSS + beta*ERS          if dss_enabled
     *   crs = ERS                           otherwise (pre-Phase-4 behavior,
     *                                        the "crs_score = ers" placeholder
     *                                        this phase replaces — but only
     *                                        once dss_enabled is actually
     *                                        turned on, per the gating rule)
     * dss_score defaults to 0 when no session or dss_enabled is false, so
     * this reduces to crs = beta*ERS in that case if someone enables the
     * blend without dss_enabled — guarded against by only blending when
     * dss_enabled is true.
     */
    float dss_score = session ? session->dss_score : 0.0f;
    int session_type_known = session ? session->session_type_known : 0;

    int use_logit = (strcmp(config->ers_model, "logit") == 0);
    float crs;
    if (config->dss_enabled && !use_logit) {
        crs = config->alpha * dss_score + config->beta * ers_result->ers;
        crs = crs < 0.0f ? 0.0f : crs > 100.0f ? 100.0f : crs;
    } else {
        crs = ers_result->ers;
    }

    /* t=0 policy floor (Phase 4): DSS at or above dss_pq_required_floor
     * forces PQ from the very first scoring cycle, independent of ERS/CRS.
     * dss_score only ever increases mid-session (risk_redeclare_session_type),
     * so floor_applied is naturally sticky without extra state. */
    int floor_applied = config->dss_enabled && (dss_score >= config->dss_pq_required_floor);

    /* Saturation override (Phase 1): a single channel pinned at or above
     * saturation_override_threshold forces PQ regardless of the combined
     * score, independent of ers_model. Checked in a fixed order — only the
     * first saturated channel is recorded when more than one saturates
     * simultaneously. */
    risk_override_reason_t override_reason = RISK_OVERRIDE_NONE;
    if (ers_result->session_age_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_SESSION_AGE;
    else if (ers_result->anomaly_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_ANOMALY;
    else if (ers_result->tx_pattern_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_TX_PATTERN;
    else if (ers_result->key_wear_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_KEY_WEAR;
    else if (ers_result->declaration_mismatch_score >= config->saturation_override_threshold)
        override_reason = RISK_OVERRIDE_DECLARATION_MISMATCH;

    /* mode = PQ if (DSS floor hit) OR (saturation override) OR (CRS > threshold) */
    risk_kem_mode_t recommended;
    if (floor_applied)                             recommended = CRYPTO_MODE_PQ;
    else if (override_reason != RISK_OVERRIDE_NONE) recommended = CRYPTO_MODE_PQ;
    else if (crs <= config->threshold_classical)   recommended = CRYPTO_MODE_CLASSICAL;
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

    d.crs_score = crs;
    d.recommended_mode = recommended;
    d.component_session_age = ers_result->session_age_score;
    d.component_anomaly = ers_result->anomaly_score;
    d.component_tx_pattern = ers_result->tx_pattern_score;
    d.component_key_wear = ers_result->key_wear_score;
    d.component_declaration_mismatch = ers_result->declaration_mismatch_score;
    d.boundary_weight_applied = ers_result->boundary_weight;
    d.override_reason = override_reason;
    d.anomaly_source = ers_result->anomaly_source;
    d.dss_score = dss_score;
    d.session_type_known = session_type_known;
    d.floor_applied = floor_applied;
    /* score_timestamp is set by the caller — only the scoring loop has the clock */

    return d;
}
