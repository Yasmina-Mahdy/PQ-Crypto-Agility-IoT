#include <math.h>
#include <stdio.h>

#include "risk_scores.h"

/* ── Utility ─────────────────────────────────────────────────────────────── */
static float clampf(float v, float lo, float hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Category 1 — Session Age
 * ═══════════════════════════════════════════════════════════════════════════ */

/*
 * Asymptotic growth is intentional over linear:
 * A linear model hits 100 at a fixed ceiling time and stops differentiating
 * sessions beyond that point. The exponential asymptote keeps growing
 * (a 24-hour session is riskier than a 1-hour session) while slowing
 * down naturally — avoiding artificial cliffs in the scoring curve.
 * At scale=3600: score(1h) ≈ 63.2, score(3h) ≈ 95.0.
 */
float score_session_age(long session_age_seconds)
{
    if (session_age_seconds <= 0) return 0.0f;
    const float scale = 3600.0f;
    float score = 100.0f * (1.0f - expf(-(float)session_age_seconds / scale));
    return clampf(score, 0.0f, 100.0f);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Category 2 — Behavioral Anomaly Signal
 * ═══════════════════════════════════════════════════════════════════════════ */

/*
 * REVIEW LATER: error_max / drop_max / retransmit_max thresholds and
 * sub-weights need tuning against real IoT traffic captures on the target
 * network. Current values are initial engineering estimates.
 */
float score_behavioral_anomaly(const AnomalyInputs *inputs)
{
    if (!inputs) return 0.0f;

    /* Rates above these fractions saturate their component to 100 */
    const float error_max      = 0.05f;   /* 5 % */
    const float drop_max       = 0.05f;   /* 5 % */
    const float retransmit_max = 0.10f;   /* 10 % */

    /* Sub-weights (must sum to 1.0) */
    const float w_error      = 0.30f;
    const float w_drop       = 0.30f;
    const float w_retransmit = 0.40f;

    float e = inputs->error_rate      / error_max      * 100.0f;
    float d = inputs->drop_rate       / drop_max       * 100.0f;
    float r = inputs->retransmit_rate / retransmit_max * 100.0f;

    e = clampf(e, 0.0f, 100.0f);
    d = clampf(d, 0.0f, 100.0f);
    r = clampf(r, 0.0f, 100.0f);

    return clampf(w_error * e + w_drop * d + w_retransmit * r, 0.0f, 100.0f);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Category 3 — Transmission Pattern
 * ═══════════════════════════════════════════════════════════════════════════ */

/* deviation_score: how far `current` exceeds `upper`, as a 0-100 value.
 * Returns 0 if current <= upper or upper == 0 (no reference). */
static float deviation_score(float current, float upper)
{
    if (upper <= 0.0f || current <= upper) return 0.0f;
    return clampf((current - upper) / upper * 100.0f, 0.0f, 100.0f);
}

float score_tx_pattern(const TxPatternInputs *current,
                        const DeviceProfile  *profile,
                        const session_ctx_t  *session)
{
    if (!current) return 0.0f;

    float rate_dev = 0.0f;
    float size_dev = 0.0f;

    if (profile && profile->profile_established) {
        /* Case 1 — Cross-session profile established (highest priority).
         * Use historical per-device bounds. */
        rate_dev = deviation_score(current->current_packet_rate,
                                   profile->packet_rate_upper);
        size_dev = deviation_score(current->current_packet_size_avg,
                                   profile->packet_size_upper);

    } else if (session && session->re_learning_window_complete) {
        /* Case 2 — No profile but intra-session baseline is ready.
         * Apply ±50% tolerance in the absence of historical variance data. */
        float rate_upper = session->re_baseline_packet_rate     * 1.5f;
        float size_upper = session->re_baseline_packet_size_avg * 1.5f;

        rate_dev = deviation_score(current->current_packet_rate,      rate_upper);
        size_dev = deviation_score(current->current_packet_size_avg,  size_upper);

    } else {
        /* Case 3 — No baseline of any kind available.
         * Return 0 intentionally: we do not penalise a session before we have
         * a reference to compare against. The anomaly score (Category 2)
         * handles obvious misbehaviour in this window. */
        return 0.0f;
    }

    return clampf(0.6f * rate_dev + 0.4f * size_dev, 0.0f, 100.0f);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Category 4 — Network Boundary Context  (multiplier, not a 0-100 score)
 * ═══════════════════════════════════════════════════════════════════════════ */

/*
 * REVIEW LATER: TB2 weight of 1.3 is an initial engineering estimate.
 * Should be revisited once we have real traffic data from both boundaries
 * to quantify the actual differential risk.
 */
float get_boundary_weight(BoundaryID boundary)
{
    switch (boundary) {
        case TB1: return 1.0f;
        case TB2: return 1.3f;
        default:
            /* This branch should never fire — all call sites pass a known enum. */
            fprintf(stderr,
                    "get_boundary_weight: unknown boundary %d, defaulting to 1.0\n",
                    (int)boundary);
            return 1.0f;
    }
}
