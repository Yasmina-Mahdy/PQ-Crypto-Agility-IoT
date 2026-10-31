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

/* Category 1b — Key Wear (Phase 2).
 *
 * Cited sources for the config limits' hard ceilings (risk_config.c defaults,
 * RISK_SYSTEM.md §7 — the config values themselves are policy PLACEHOLDERS
 * set well below these, not the ceilings):
 *   - NIST SP 800-38D §8.3 ("RBG-based construction"): a random 96-bit GCM
 *     IV limits a single key to 2^32 invocations (~4.29e9 messages) across
 *     all uses of that key.
 *   - RFC 8446 §5.5 ("Limits on Key Usage"): AES-GCM should rekey by
 *     2^24.5 full-size (2^14-byte) records per connection (~23.7e6 records,
 *     ~2^38.5 bytes ≈ 389 GB), keeping a ~2^-57 AE-security safety margin.
 *     This TLS 1.3 record-count limit is far tighter than SP 800-38D's raw
 *     IV-collision bound and is the binding constraint for messages.
 *   RFC 9147 (DTLS 1.3) is not cited here: this gateway's data phase runs
 *   over a persistent TCP connection (framed, not datagram), so DTLS's
 *   datagram/epoch-specific limits don't apply to it the way TLS 1.3's do. */
float score_key_wear(uint64_t bytes_under_key, uint64_t messages_under_key,
                     const GatewayConfig *config)
{
    if (!config) return 0.0f;
    if (config->key_wear_bytes_limit == 0 && config->key_wear_msgs_limit == 0)
        return 0.0f;

    double byte_frac = (config->key_wear_bytes_limit > 0)
        ? (double)bytes_under_key / (double)config->key_wear_bytes_limit
        : 0.0;
    double msg_frac = (config->key_wear_msgs_limit > 0)
        ? (double)messages_under_key / (double)config->key_wear_msgs_limit
        : 0.0;

    double frac = byte_frac > msg_frac ? byte_frac : msg_frac;
    return clampf((float)(100.0 * frac), 0.0f, 100.0f);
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

/* Category 2, per-socket path (Phase 3) — see score_behavioral_anomaly for
 * the host-wide fallback this replaces as the preferred measurement. */
float score_socket_anomaly(const SocketAnomalyInputs *inputs, const GatewayConfig *config)
{
    if (!inputs || !config) return 0.0f;

    float rt  = clampf(inputs->retransmit_rate / config->socket_retransmit_max * 100.0f,
                       0.0f, 100.0f);
    float ls  = clampf(inputs->loss_rate       / config->socket_loss_max       * 100.0f,
                       0.0f, 100.0f);
    float jit = clampf(inputs->rtt_spike_ratio / config->socket_rtt_spike_max  * 100.0f,
                       0.0f, 100.0f);

    return clampf(config->socket_w_retransmit * rt
                 + config->socket_w_loss       * ls
                 + config->socket_w_rtt_spike  * jit,
                 0.0f, 100.0f);
}

/* Phase 4 part 3 — declaration_mismatch: how far observed traffic falls
 * outside the registry entry's declared envelope. Same tolerance-style
 * approach as score_tx_pattern's flat-tolerance fallback (distance beyond
 * a bound, scaled to 0-100), applied per-channel then combined. */
static float range_mismatch(float observed, float lo, float hi, float tolerance_frac)
{
    if (hi <= lo || tolerance_frac <= 0.0f) return 0.0f; /* envelope not configured */
    if (observed >= lo && observed <= hi) return 0.0f;

    float width = hi - lo;
    float distance = (observed < lo) ? (lo - observed) : (observed - hi);
    return clampf(distance / (width * tolerance_frac) * 100.0f, 0.0f, 100.0f);
}

float score_declaration_mismatch(const DeclarationObserved *observed,
                                 const DssRegistryEntry *entry,
                                 const GatewayConfig *config)
{
    if (!observed || !observed->have_data || !entry || !config) return 0.0f;

    float rate_mismatch = range_mismatch(observed->observed_rate_hz,
                                         entry->envelope_rate_min_hz,
                                         entry->envelope_rate_max_hz,
                                         config->declaration_mismatch_tolerance_frac);
    float size_mismatch = range_mismatch(observed->observed_size_avg,
                                         (float)entry->envelope_msg_size_min,
                                         (float)entry->envelope_msg_size_max,
                                         config->declaration_mismatch_tolerance_frac);

    float direction_mismatch = 0.0f;
    if (config->declaration_direction_tolerance > 0.0f) {
        float diff = observed->observed_direction_ratio - entry->envelope_direction_ratio;
        if (diff < 0.0f) diff = -diff;
        direction_mismatch = clampf(diff / config->declaration_direction_tolerance * 100.0f,
                                    0.0f, 100.0f);
    }

    return clampf(config->w_decl_rate * rate_mismatch
                 + config->w_decl_size * size_mismatch
                 + config->w_decl_direction * direction_mismatch,
                 0.0f, 100.0f);
}

/* Category 3 — Transmission Pattern */

/* Number of standard deviations above the mean considered normal.
 * REVIEW LATER: needs calibration against real traffic captures. */
#define TX_DEVIATION_K_SIGMA 2.0f

/* Statistical path: boundary = mean + k*stddev. Deviation is expressed as
 * excess sigma beyond k, scaled to 0-100 and saturating at 2k total sigma. */
static float zscore_deviation(float current, float mean, float stddev)
{
    if (stddev <= 0.0f) return 0.0f;
    float z = (current - mean) / stddev;
    if (z <= TX_DEVIATION_K_SIGMA) return 0.0f;
    return clampf((z - TX_DEVIATION_K_SIGMA) / TX_DEVIATION_K_SIGMA * 100.0f, 0.0f, 100.0f);
}

/* Fallback path used when the learning window didn't collect enough samples
 * (<2) to compute a meaningful stddev: flat +50% tolerance around the mean. */
static float flat_tolerance_deviation(float current, float mean)
{
    float upper = mean * 1.5f;
    if (upper <= 0.0f || current <= upper) return 0.0f;
    return clampf((current - upper) / upper * 100.0f, 0.0f, 100.0f);
}

// REVIEW LATER: device profile (cross-session history) removed for now
// will be added back in a later phase to improve tx pattern scoring
float score_tx_pattern(const TxPatternInputs *current,
                       const SessionState *session)
{
    if (!current) return 0.0f;

    if (!session || !session->learning_window_complete) {
        /* No baseline yet; anomaly score covers misbehaviour instead. */
        return 0.0f;
    }

    int have_stats = session->learning_sample_count >= 2;

    float rate_dev = have_stats && session->baseline_packet_rate_stddev > 0.0f
        ? zscore_deviation(current->current_packet_rate,
                            session->baseline_packet_rate,
                            session->baseline_packet_rate_stddev)
        : flat_tolerance_deviation(current->current_packet_rate,
                                    session->baseline_packet_rate);

    float size_dev = have_stats && session->baseline_packet_size_stddev > 0.0f
        ? zscore_deviation(current->current_packet_size_avg,
                            session->baseline_packet_size_avg,
                            session->baseline_packet_size_stddev)
        : flat_tolerance_deviation(current->current_packet_size_avg,
                                    session->baseline_packet_size_avg);

    return clampf(0.6f * rate_dev + 0.4f * size_dev, 0.0f, 100.0f);
}

/* Category 4 — Network Boundary Context (multiplier, not a 0-100 score) */

/* REVIEW LATER: TB2 weight of 1.3 (config default) needs validation against real traffic data. */
float get_boundary_weight(BoundaryID boundary, const GatewayConfig *config)
{
    if (!config) return 1.0f;

    switch (boundary) {
        case TB1: return config->boundary_risk_weight_tb1;
        case TB2: return config->boundary_risk_weight_tb2;
        default:
            fprintf(stderr,
                    "get_boundary_weight: unknown boundary %d, defaulting to 1.0\n",
                    (int)boundary);
            return 1.0f;
    }
}

/* Logit-model analogue of get_boundary_weight: an additive log-odds bias
 * instead of a multiplier. PLACEHOLDER values — see RISK_SYSTEM.md §7. */
float get_boundary_logit_bias(BoundaryID boundary, const GatewayConfig *config)
{
    if (!config) return 0.0f;

    switch (boundary) {
        case TB1: return config->boundary_logit_bias_tb1;
        case TB2: return config->boundary_logit_bias_tb2;
        default:
            fprintf(stderr,
                    "get_boundary_logit_bias: unknown boundary %d, defaulting to 0.0\n",
                    (int)boundary);
            return 0.0f;
    }
}
