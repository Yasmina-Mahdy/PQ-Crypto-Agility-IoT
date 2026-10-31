#include <stdio.h>
#include <string.h>

#include "risk_ers.h"
#include "test_utils.h"

/* Functions under test — defined in src/risk_config.c */
void risk_config_set_defaults(GatewayConfig *config);

/* ── Test helpers ────────────────────────────────────────────────────────── */

static GatewayConfig default_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    return cfg;
}

/* session with incomplete learning window — tx_pattern always returns 0 */
static SessionState session_tb1(void)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    s.boundary_id              = (int)TB1;
    s.learning_window_complete = 0;
    return s;
}

static SessionState session_tb2(void)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    s.boundary_id              = (int)TB2;
    s.learning_window_complete = 0;
    return s;
}

static AnomalyInputs zero_anomaly(void) { return (AnomalyInputs){0.0f, 0.0f, 0.0f}; }
static AnomalyInputs max_anomaly(void)  { return (AnomalyInputs){0.05f, 0.05f, 0.10f}; }

/* ══════════════════════════════════════════════════════════════════════════
 * ERS computation
 * ════════════════════════════════════════════════════════════════════════ */

/* Baseline: age=0, no anomaly, no profile, TB1 → only zeros in, ERS = 0.0 */
TEST(ers_new_session_all_zero_is_zero)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb1();
    AnomalyInputs a   = zero_anomaly();

    ERSResult r = compute_ers(0, &a, NULL, &s, &cfg);

    ASSERT_EQ_FLOAT(r.session_age_score, 0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(r.anomaly_score,     0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(r.tx_pattern_score,  0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(r.boundary_weight,   1.0f, 1e-5f);
    ASSERT_EQ_FLOAT(r.ers,               0.0f, 1e-5f);
}

/* age=3600, zero anomaly, no profile, TB1 → ERS = 0.25 * 63.2 ≈ 15.8 */
TEST(ers_age_only_tb1)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb1();
    AnomalyInputs a   = zero_anomaly();

    ERSResult r = compute_ers(3600, &a, NULL, &s, &cfg);

    ASSERT_EQ_FLOAT(r.session_age_score, 63.2f, 0.5f);
    ASSERT_EQ_FLOAT(r.ers, 19.0f, 1.0f);
}

/* age=0, max anomaly, no profile, TB1 → ERS = 0.40 * 100 = 40.0 */
TEST(ers_anomaly_only_tb1)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb1();
    AnomalyInputs a   = max_anomaly();

    ERSResult r = compute_ers(0, &a, NULL, &s, &cfg);

    ASSERT_EQ_FLOAT(r.anomaly_score, 100.0f, 0.5f);
    ASSERT_EQ_FLOAT(r.ers, 35.0f, 1.0f);
}

/* age=3600, max anomaly, no profile, TB1 → ERS = (15.8 + 40.0) = 55.8 */
TEST(ers_age_and_anomaly_tb1)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb1();
    AnomalyInputs a   = max_anomaly();

    ERSResult r = compute_ers(3600, &a, NULL, &s, &cfg);

    ASSERT_EQ_FLOAT(r.ers, 54.0f, 1.0f);
}

/* Same inputs as above but TB2 → ERS = 55.8 * 1.3 ≈ 72.5 */
TEST(ers_age_and_anomaly_tb2_amplified)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb2();
    AnomalyInputs a   = max_anomaly();

    ERSResult r = compute_ers(3600, &a, NULL, &s, &cfg);

    ASSERT_EQ_FLOAT(r.boundary_weight, 1.3f, 1e-5f);
    ASSERT_EQ_FLOAT(r.ers, 70.2f, 1.0f);
}

/* TB2 score must be strictly higher than TB1 for identical non-zero inputs */
TEST(ers_tb2_always_higher_than_tb1_for_nonzero)
{
    GatewayConfig cfg = default_config();
    AnomalyInputs a   = max_anomaly();
    SessionState s1  = session_tb1();
    SessionState s2  = session_tb2();

    ERSResult r1 = compute_ers(3600, &a, NULL, &s1, &cfg);
    ERSResult r2 = compute_ers(3600, &a, NULL, &s2, &cfg);

    ASSERT_EQ_INT(r2.ers > r1.ers, 1);
}

/* Result must never exceed 100.0 regardless of inputs */
TEST(ers_never_exceeds_100)
{
    GatewayConfig cfg = default_config();
    AnomalyInputs a   = max_anomaly();

    /* age=36000 ≈ 99.9, anomaly=100, tx needs a big deviation; TB2 * weighted > 100 pre-clamp */
    SessionState s_baseline = session_tb2();
    s_baseline.learning_window_complete = 1;
    s_baseline.baseline_packet_rate     = 10.0f;
    s_baseline.baseline_packet_size_avg = 100.0f;

    TxPatternInputs tx = {10000.0f, 10000.0f};  /* massively above baseline */

    ERSResult r = compute_ers(36000, &a, &tx, &s_baseline, &cfg);

    ASSERT_EQ_INT(r.ers <= 100.0f, 1);
}

/* Result must never go below 0.0 regardless of inputs */
TEST(ers_never_below_zero)
{
    GatewayConfig cfg = default_config();
    SessionState s   = session_tb1();
    AnomalyInputs a   = zero_anomaly();

    ERSResult r = compute_ers(0, &a, NULL, &s, &cfg);

    ASSERT_EQ_INT(r.ers >= 0.0f, 1);
}

/* NULL session defaults to TB1 boundary weight (1.0) */
TEST(ers_null_session_uses_tb1_weight)
{
    GatewayConfig cfg = default_config();
    AnomalyInputs a   = max_anomaly();

    ERSResult r = compute_ers(3600, &a, NULL, NULL, &cfg);

    ASSERT_EQ_FLOAT(r.boundary_weight, 1.0f, 1e-5f);
    ASSERT_EQ_FLOAT(r.ers, 54.0f, 1.0f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * compute_anomaly_inputs helper
 * ════════════════════════════════════════════════════════════════════════ */

TEST(anomaly_inputs_correct_rates)
{
    /* 100 packets: 5 errors, 2 drops, 10 retransmits; sample gate disabled */
    AnomalyInputs a = compute_anomaly_inputs(100, 5, 2, 10, 0);
    ASSERT_EQ_FLOAT(a.error_rate,      0.05f, 1e-5f);
    ASSERT_EQ_FLOAT(a.drop_rate,       0.02f, 1e-5f);
    ASSERT_EQ_FLOAT(a.retransmit_rate, 0.10f, 1e-5f);
}

TEST(anomaly_inputs_zero_rx_returns_zero)
{
    AnomalyInputs a = compute_anomaly_inputs(0, 10, 10, 10, 0);
    ASSERT_EQ_FLOAT(a.error_rate,      0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(a.drop_rate,       0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(a.retransmit_rate, 0.0f, 1e-5f);
}

TEST(anomaly_inputs_negative_rx_returns_zero)
{
    AnomalyInputs a = compute_anomaly_inputs(-50, 5, 2, 10, 0);
    ASSERT_EQ_FLOAT(a.error_rate, 0.0f, 1e-5f);
}

TEST(anomaly_inputs_below_min_sample_returns_zero)
{
    /* 3 packets, 1 retransmit = 33% — real signal, but too few packets to
     * trust the percentage. Gate set to 20 should suppress it. */
    AnomalyInputs a = compute_anomaly_inputs(3, 0, 0, 1, 20);
    ASSERT_EQ_FLOAT(a.retransmit_rate, 0.0f, 1e-5f);
}

TEST(anomaly_inputs_at_min_sample_is_trusted)
{
    /* Exactly at the gate: 20 packets, 4 retransmits = 20% — should compute normally. */
    AnomalyInputs a = compute_anomaly_inputs(20, 0, 0, 4, 20);
    ASSERT_EQ_FLOAT(a.retransmit_rate, 0.20f, 1e-5f);
}

TEST(anomaly_inputs_gate_disabled_when_zero)
{
    /* min_packet_sample <= 0 disables the gate entirely, even for tiny samples */
    AnomalyInputs a = compute_anomaly_inputs(3, 0, 0, 1, 0);
    ASSERT_EQ_FLOAT(a.retransmit_rate, 1.0f / 3.0f, 1e-4f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * compute_tx_inputs helper
 * ════════════════════════════════════════════════════════════════════════ */

TEST(tx_inputs_correct_rate_and_size)
{
    /* 100 packets, 50000 bytes, over 10 seconds → 10 pps, 500 bytes/pkt */
    TxPatternInputs t = compute_tx_inputs(100, 50000, 10);
    ASSERT_EQ_FLOAT(t.current_packet_rate,     10.0f,  1e-4f);
    ASSERT_EQ_FLOAT(t.current_packet_size_avg, 500.0f, 1e-4f);
}

TEST(tx_inputs_zero_time_returns_zero)
{
    TxPatternInputs t = compute_tx_inputs(100, 50000, 0);
    ASSERT_EQ_FLOAT(t.current_packet_rate,     0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(t.current_packet_size_avg, 0.0f, 1e-5f);
}

TEST(tx_inputs_zero_packets_returns_zero)
{
    TxPatternInputs t = compute_tx_inputs(0, 50000, 10);
    ASSERT_EQ_FLOAT(t.current_packet_rate,     0.0f, 1e-5f);
    ASSERT_EQ_FLOAT(t.current_packet_size_avg, 0.0f, 1e-5f);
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

    printf("=== test_ers ===\n");

    RUN_TEST(ers_new_session_all_zero_is_zero);
    RUN_TEST(ers_age_only_tb1);
    RUN_TEST(ers_anomaly_only_tb1);
    RUN_TEST(ers_age_and_anomaly_tb1);
    RUN_TEST(ers_age_and_anomaly_tb2_amplified);
    RUN_TEST(ers_tb2_always_higher_than_tb1_for_nonzero);
    RUN_TEST(ers_never_exceeds_100);
    RUN_TEST(ers_never_below_zero);
    RUN_TEST(ers_null_session_uses_tb1_weight);

    RUN_TEST(anomaly_inputs_correct_rates);
    RUN_TEST(anomaly_inputs_zero_rx_returns_zero);
    RUN_TEST(anomaly_inputs_negative_rx_returns_zero);
    RUN_TEST(anomaly_inputs_below_min_sample_returns_zero);
    RUN_TEST(anomaly_inputs_at_min_sample_is_trusted);
    RUN_TEST(anomaly_inputs_gate_disabled_when_zero);

    RUN_TEST(tx_inputs_correct_rate_and_size);
    RUN_TEST(tx_inputs_zero_time_returns_zero);
    RUN_TEST(tx_inputs_zero_packets_returns_zero);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
