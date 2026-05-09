#include <math.h>
#include <stdio.h>

#include "risk_scores.h"

static float clampf(float v, float lo, float hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/* Category 1 — Session Age */

/* Exponential growth: 1 hour → ~63, 2 hours → ~87. */
float score_session_age(long session_age_seconds)
{
    if (session_age_seconds <= 0) return 0.0f;
    const float scale = 3600.0f;
    float score = 100.0f * (1.0f - expf(-(float)session_age_seconds / scale));
    return clampf(score, 0.0f, 100.0f);
}

/* Category 2 — Behavioral Anomaly Signal */

/* REVIEW LATER: thresholds and sub-weights need tuning against real IoT traffic captures. */
float score_behavioral_anomaly(const AnomalyInputs *inputs)
{
    if (!inputs) return 0.0f;

    const float error_max = 0.05f;
    const float drop_max = 0.05f;
    const float retransmit_max = 0.10f;

    const float w_error = 0.30f;
    const float w_drop = 0.30f;
    const float w_retransmit = 0.40f;

    float e = clampf(inputs->error_rate / error_max * 100.0f, 0.0f, 100.0f);
    float d = clampf(inputs->drop_rate / drop_max * 100.0f, 0.0f, 100.0f);
    float r = clampf(inputs->retransmit_rate / retransmit_max * 100.0f, 0.0f, 100.0f);

    return clampf(w_error * e + w_drop * d + w_retransmit * r, 0.0f, 100.0f);
}

/* Category 3 — Transmission Pattern */

/* Returns how far current exceeds upper as a 0-100 score; 0 if current <= upper. */
static float deviation_score(float current, float upper)
{
    if (upper <= 0.0f || current <= upper) return 0.0f;
    return clampf((current - upper) / upper * 100.0f, 0.0f, 100.0f);
}

// REVIEW LATER: device profile (cross-session history) removed for now
// will be added back in a later phase to improve tx pattern scoring
float score_tx_pattern(const TxPatternInputs *current,
                       const SessionState *session)
{
    if (!current) return 0.0f;

    float rate_dev = 0.0f;
    float size_dev = 0.0f;

    if (session && session->learning_window_complete) {
        /* Case 2 — intra-session baseline ready, ±50% tolerance. */
        float rate_upper = session->baseline_packet_rate * 1.5f;
        float size_upper = session->baseline_packet_size_avg * 1.5f;

        rate_dev = deviation_score(current->current_packet_rate, rate_upper);
        size_dev = deviation_score(current->current_packet_size_avg, size_upper);
    } else {
        /* Case 3 — no baseline yet; anomaly score covers misbehaviour instead. */
        return 0.0f;
    }

    return clampf(0.6f * rate_dev + 0.4f * size_dev, 0.0f, 100.0f);
}

/* Category 4 — Network Boundary Context (multiplier, not a 0-100 score) */

/* REVIEW LATER: TB2 weight of 1.3 needs validation against real traffic data. */
float get_boundary_weight(BoundaryID boundary)
{
    switch (boundary) {
        case TB1: return 1.0f;
        case TB2: return 1.3f;
        default:
            fprintf(stderr,
                    "get_boundary_weight: unknown boundary %d, defaulting to 1.0\n",
                    (int)boundary);
            return 1.0f;
    }
}
