#include <stdio.h>
#include <string.h>
#include <math.h>

#include "risk_scores.h"
#include "test_utils.h"

/* ── Test helpers ────────────────────────────────────────────────────────── */

static DeviceProfile make_profile(float rate_upper, float size_upper)
{
    DeviceProfile p;
    memset(&p, 0, sizeof(p));
    p.profile_established = 1;
    p.packet_rate_upper   = rate_upper;
    p.packet_size_upper   = size_upper;
    p.packet_rate_lower   = rate_upper * 0.5f;
    p.packet_size_lower   = size_upper * 0.5f;
    return p;
}

static session_ctx_t make_session_with_baseline(float rate, float size,
                                                  int window_complete)
{
    session_ctx_t s;
    memset(&s, 0, sizeof(s));
    s.re_baseline_packet_rate     = rate;
    s.re_baseline_packet_size_avg = size;
    s.re_learning_window_complete = window_complete;
    return s;
}

/* ══════════════════════════════════════════════════════════════════════════
 * 4.1 — Session Age
 * ════════════════════════════════════════════════════════════════════════ */

TEST(age_zero_returns_zero)
{
    ASSERT_EQ_FLOAT(score_session_age(0), 0.0f, 1e-6f);
}

TEST(age_negative_returns_zero)
{
    ASSERT_EQ_FLOAT(score_session_age(-1), 0.0f, 1e-6f);
}

TEST(age_one_hour_approx_63)
{
    /* 100 * (1 - exp(-1)) = 63.212... */
    ASSERT_EQ_FLOAT(score_session_age(3600), 63.2f, 0.5f);
}

TEST(age_two_hours_approx_86)
{
    /* 100 * (1 - exp(-2)) = 86.466... */
    ASSERT_EQ_FLOAT(score_session_age(7200), 86.5f, 0.5f);
}

TEST(age_very_large_approaches_but_never_exceeds_100)
{
    /* 36000s = 10 hours: exp(-10) ≈ 4.5e-5, well above float epsilon (~1.2e-7).
     * score ≈ 99.995 — sub-100 and representable in float.
     * age=100000 would underflow exp() to 0.0f in single precision,
     * making 1.0f - 0.0f = 1.0f exactly and breaking the < 100 check. */
    float s = score_session_age(36000L);
    ASSERT_EQ_INT(s < 100.0f, 1);
    ASSERT_EQ_INT(s >  99.0f, 1);
}

/* ══════════════════════════════════════════════════════════════════════════
 * 4.2 — Behavioral Anomaly
 * ════════════════════════════════════════════════════════════════════════ */

TEST(anomaly_null_input_returns_zero)
{
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(NULL), 0.0f, 1e-6f);
}

TEST(anomaly_all_zero_rates_returns_zero)
{
    AnomalyInputs in = {0.0f, 0.0f, 0.0f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 0.0f, 1e-6f);
}

TEST(anomaly_error_rate_at_max_gives_30)
{
    /* error at 5% (max) = 100 component; w_error=0.30 → 30.0 */
    AnomalyInputs in = {0.05f, 0.0f, 0.0f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 30.0f, 0.5f);
}

TEST(anomaly_retransmit_at_max_gives_40)
{
    /* retransmit at 10% (max) = 100 component; w_retransmit=0.40 → 40.0 */
    AnomalyInputs in = {0.0f, 0.0f, 0.10f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 40.0f, 0.5f);
}

TEST(anomaly_all_at_max_gives_100)
{
    AnomalyInputs in = {0.05f, 0.05f, 0.10f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 100.0f, 0.5f);
}

TEST(anomaly_above_max_clamped_to_100)
{
    /* 2x every threshold — components would be 200 each if not clamped */
    AnomalyInputs in = {0.10f, 0.10f, 0.20f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 100.0f, 0.5f);
}

TEST(anomaly_partial_rates_proportional)
{
    /* error at 50% of max → e=50, w=0.30 → 15.0 */
    AnomalyInputs in = {0.025f, 0.0f, 0.0f};
    ASSERT_EQ_FLOAT(score_behavioral_anomaly(&in), 15.0f, 0.5f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * 4.3 — Transmission Pattern
 * ════════════════════════════════════════════════════════════════════════ */

TEST(tx_null_current_returns_zero)
{
    DeviceProfile p = make_profile(100.0f, 500.0f);
    ASSERT_EQ_FLOAT(score_tx_pattern(NULL, &p, NULL), 0.0f, 1e-6f);
}

TEST(tx_no_profile_learning_incomplete_returns_zero)
{
    TxPatternInputs cur = {500.0f, 1000.0f};   /* wildly high — still 0 */
    session_ctx_t   s   = make_session_with_baseline(100.0f, 500.0f, 0);
    ASSERT_EQ_FLOAT(score_tx_pattern(&cur, NULL, &s), 0.0f, 1e-6f);
}

TEST(tx_no_profile_baseline_complete_within_bounds_is_zero)
{
    /* baseline=100 pps, upper=150; current=130 → within bounds → 0 */
    TxPatternInputs cur = {130.0f, 400.0f};
    session_ctx_t   s   = make_session_with_baseline(100.0f, 500.0f, 1);
    ASSERT_EQ_FLOAT(score_tx_pattern(&cur, NULL, &s), 0.0f, 1e-6f);
}

TEST(tx_no_profile_baseline_complete_3x_rate_gives_nonzero)
{
    /* baseline=100 pps, upper=150; current=300 → rate_dev=(300-150)/150*100=100
     * size within bounds → size_dev=0
     * score = 0.6*100 + 0.4*0 = 60 */
    TxPatternInputs cur = {300.0f, 400.0f};
    session_ctx_t   s   = make_session_with_baseline(100.0f, 500.0f, 1);
    float score = score_tx_pattern(&cur, NULL, &s);
    ASSERT_EQ_INT(score > 0.0f, 1);
    ASSERT_EQ_FLOAT(score, 60.0f, 1.0f);
}

TEST(tx_profile_established_within_bounds_is_zero)
{
    DeviceProfile   p   = make_profile(150.0f, 600.0f);
    TxPatternInputs cur = {120.0f, 500.0f};    /* below both uppers */
    ASSERT_EQ_FLOAT(score_tx_pattern(&cur, &p, NULL), 0.0f, 1e-6f);
}

TEST(tx_profile_established_2x_upper_rate_gives_nonzero)
{
    /* upper=100, current=200 → rate_dev=(200-100)/100*100=100
     * score = 0.6*100 = 60 */
    DeviceProfile   p   = make_profile(100.0f, 500.0f);
    TxPatternInputs cur = {200.0f, 400.0f};
    float score = score_tx_pattern(&cur, &p, NULL);
    ASSERT_EQ_INT(score > 0.0f, 1);
    ASSERT_EQ_FLOAT(score, 60.0f, 1.0f);
}

TEST(tx_profile_takes_priority_over_session_baseline)
{
    /* Profile: rate_upper=120 → for current=160:
     *   profile:  rate_dev=(160-120)/120*100=33.3 → score=0.6*33.3=20.0
     *   baseline: rate_upper=100*1.5=150 → rate_dev=(160-150)/150*100=6.7 → score=0.6*6.7=4.0
     * The two cases produce different scores; profile must win. */
    DeviceProfile   p = make_profile(120.0f, 600.0f);
    TxPatternInputs cur = {160.0f, 400.0f};
    session_ctx_t   s = make_session_with_baseline(100.0f, 500.0f, 1);

    float profile_score  = score_tx_pattern(&cur, &p, &s);
    float baseline_score = score_tx_pattern(&cur, NULL, &s);

    /* Verify profile path was taken (score matches profile calculation) */
    ASSERT_EQ_FLOAT(profile_score, 20.0f, 1.5f);
    /* Verify it is different from what the baseline path would give */
    ASSERT_EQ_INT(profile_score != baseline_score, 1);
}

/* ══════════════════════════════════════════════════════════════════════════
 * 4.4 — Boundary Weight
 * ════════════════════════════════════════════════════════════════════════ */

TEST(boundary_tb1_returns_1_0)
{
    ASSERT_EQ_FLOAT(get_boundary_weight(TB1), 1.0f, 1e-6f);
}

TEST(boundary_tb2_returns_1_3)
{
    ASSERT_EQ_FLOAT(get_boundary_weight(TB2), 1.3f, 1e-6f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (__builtin_strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;
    }

    printf("=== test_scores ===\n");

    RUN_TEST(age_zero_returns_zero);
    RUN_TEST(age_negative_returns_zero);
    RUN_TEST(age_one_hour_approx_63);
    RUN_TEST(age_two_hours_approx_86);
    RUN_TEST(age_very_large_approaches_but_never_exceeds_100);

    RUN_TEST(anomaly_null_input_returns_zero);
    RUN_TEST(anomaly_all_zero_rates_returns_zero);
    RUN_TEST(anomaly_error_rate_at_max_gives_30);
    RUN_TEST(anomaly_retransmit_at_max_gives_40);
    RUN_TEST(anomaly_all_at_max_gives_100);
    RUN_TEST(anomaly_above_max_clamped_to_100);
    RUN_TEST(anomaly_partial_rates_proportional);

    RUN_TEST(tx_null_current_returns_zero);
    RUN_TEST(tx_no_profile_learning_incomplete_returns_zero);
    RUN_TEST(tx_no_profile_baseline_complete_within_bounds_is_zero);
    RUN_TEST(tx_no_profile_baseline_complete_3x_rate_gives_nonzero);
    RUN_TEST(tx_profile_established_within_bounds_is_zero);
    RUN_TEST(tx_profile_established_2x_upper_rate_gives_nonzero);
    RUN_TEST(tx_profile_takes_priority_over_session_baseline);

    RUN_TEST(boundary_tb1_returns_1_0);
    RUN_TEST(boundary_tb2_returns_1_3);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
