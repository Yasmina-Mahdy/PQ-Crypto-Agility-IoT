#include <string.h>
#include <stdio.h>

#include "risk_decision.h"

/* Returns 1 if mode is in config->available_modes[], 0 otherwise.
 * When available_modes_count == 0 all modes are considered available —
 * this lets scoring tests run without requiring Crypto Engine integration. */
static int mode_available(const GatewayConfig *config, CryptoMode mode)
{
    if (config->available_modes_count == 0) return 1;
    for (int i = 0; i < config->available_modes_count; i++) {
        if (config->available_modes[i] == mode) return 1;
    }
    return 0;
}

/*
 * compute_decision — maps an ERSResult to a RiskDecision.
 *
 * IMPORTANT: this function does NOT write to session or any other state.
 * The scoring loop is responsible for updating re_last_crs_score,
 * re_recommended_mode, and re_rekey_required after calling this function.
 * Keeping this pure makes it independently unit-testable.
 */
RiskDecision compute_decision(const char          *session_id,
                               const ERSResult    *ers_result,
                               const SessionState  *session,
                               const GatewayConfig *config)
{
    RiskDecision d;
    memset(&d, 0, sizeof(d));

    if (session_id) {
        strncpy(d.session_id, session_id, sizeof(d.session_id) - 1);
        d.session_id[sizeof(d.session_id) - 1] = '\0';
    }

    float ers = ers_result->ers;

    /* ── Mode mapping ──────────────────────────────────────────────────── */
    CryptoMode recommended;
    if      (ers <= config->threshold_classical) recommended = CRYPTO_MODE_CLASSICAL;
    else if (ers <= config->threshold_pq)        recommended = CRYPTO_MODE_PQ;
    else                                          recommended = CRYPTO_MODE_HYBRID;

    /* ── Availability downgrade ────────────────────────────────────────── */
    if (config->available_modes_count > 0) {
        while (!mode_available(config, recommended)) {
            if (recommended == CRYPTO_MODE_HYBRID) {
                recommended = CRYPTO_MODE_PQ;
            } else if (recommended == CRYPTO_MODE_PQ) {
                recommended = CRYPTO_MODE_CLASSICAL;
            } else {
                /* REVIEW LATER: what is the correct fallback if even CLASSICAL
                 * is unavailable? Currently: log and use CLASSICAL anyway.
                 * Should never happen if hardware is correctly configured. */
                fprintf(stderr,
                        "compute_decision: CLASSICAL unavailable — using CLASSICAL anyway\n");
                break;
            }
        }
    }

    /* ── Rekey logic ───────────────────────────────────────────────────── */
    /* Skip both triggers on the first scoring cycle (re_last_scored == 0):
     * there is no prior state to compute a meaningful delta against, and
     * the absolute-crossing check from 0 → any-high-value would fire
     * spuriously. The second cycle (10 s later) will catch any real threat. */
    d.rekey_required = 0;
    if (session != NULL && session->last_scored > 0) {
        float last_score = session->last_crs_score;

        /* Trigger 1 — score delta since last cycle exceeds threshold */
        float delta       = ers - last_score;
        int delta_trigger = (delta >= config->rekey_delta_threshold);

        /* Trigger 2 — score crosses the absolute threshold upward (once only) */
        int crossing_trigger = (ers       >= config->rekey_absolute_threshold) &&
                               (last_score <  config->rekey_absolute_threshold);

        /* REVIEW LATER: we deliberately do not trigger rekey on score decrease
         * (de-escalation). Confirm with Session Manager team whether downward
         * mode switching should happen mid-session or only on session restart.
         * Current assumption: only escalate mid-session, never de-escalate. */
        d.rekey_required = delta_trigger || crossing_trigger;
    }

    /* ── Populate result ───────────────────────────────────────────────── */
    d.crs_score             = ers;
    d.recommended_mode      = recommended;
    d.component_session_age = ers_result->session_age_score;
    d.component_anomaly     = ers_result->anomaly_score;
    d.component_tx_pattern  = ers_result->tx_pattern_score;
    d.boundary_weight_applied = ers_result->boundary_weight;
    /* score_timestamp is set by the caller — only the scoring loop has the clock */

    return d;
}
