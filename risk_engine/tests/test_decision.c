#include <stdio.h>
#include <string.h>

#include "risk_decision.h"
#include "test_utils.h"

void risk_config_set_defaults(GatewayConfig *config);

/* ── Test helpers ────────────────────────────────────────────────────────── */

/* Config with all three modes available and default thresholds:
 * classical ≤ 40, pq ≤ 70, hybrid > 70
 * rekey_delta = 15, rekey_absolute = 70 */
static GatewayConfig all_modes_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    cfg.available_modes[0]    = CRYPTO_MODE_CLASSICAL;
    cfg.available_modes[1]    = CRYPTO_MODE_PQ;
    cfg.available_modes[2]    = CRYPTO_MODE_HYBRID;
    cfg.available_modes_count = 3;
    return cfg;
}

/* Config with only specific modes available */
static GatewayConfig modes_config(CryptoMode *modes, int count)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    for (int i = 0; i < count; i++)
        cfg.available_modes[i] = modes[i];
    cfg.available_modes_count = count;
    return cfg;
}

/* ERSResult with just the ERS score set (components zeroed) */
static ERSResult make_ers(float score)
{
    ERSResult r = {0};
    r.ers            = score;
    r.boundary_weight = 1.0f;
    return r;
}

/* Session with a given last_crs_score (for rekey delta tests).
 * re_last_scored is set non-zero to indicate at least one prior cycle —
 * rekey triggers are skipped on the very first cycle (re_last_scored == 0). */
static SessionState session_with_last_score(float last)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    s.last_crs_score = last;
    s.boundary_id    = (int)TB1;
    s.last_scored    = 1;
    return s;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Mode mapping
 * ════════════════════════════════════════════════════════════════════════ */

TEST(score_20_maps_to_classical)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers     = make_ers(20.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(score_40_boundary_maps_to_classical)
{
    /* threshold_classical = 40.0 — exactly at boundary is still CLASSICAL */
    GatewayConfig cfg = all_modes_config();
    ERSResult ers     = make_ers(40.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
}

TEST(score_55_maps_to_pq)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers     = make_ers(55.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(score_70_boundary_maps_to_pq)
{
    /* threshold_pq = 70.0 — exactly at boundary is still PQ */
    GatewayConfig cfg = all_modes_config();
    ERSResult ers     = make_ers(70.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
}

TEST(score_85_maps_to_hybrid)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers     = make_ers(85.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_HYBRID);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Availability downgrade
 * ════════════════════════════════════════════════════════════════════════ */

TEST(hybrid_unavailable_downgrades_to_pq)
{
    CryptoMode m[]    = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
    GatewayConfig cfg = modes_config(m, 2);
    ERSResult ers     = make_ers(85.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
}

TEST(hybrid_and_pq_unavailable_downgrades_to_classical)
{
    CryptoMode m[]    = {CRYPTO_MODE_CLASSICAL};
    GatewayConfig cfg = modes_config(m, 1);
    ERSResult ers     = make_ers(85.0f);
    RiskDecision d    = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
}

TEST(zero_available_modes_means_no_constraint)
{
    /* available_modes_count == 0 → all modes permitted */
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    /* leave available_modes_count at 0 */
    ERSResult ers  = make_ers(85.0f);
    RiskDecision d = compute_decision("s", &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_HYBRID);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Rekey — delta trigger (threshold = 15.0)
 * ════════════════════════════════════════════════════════════════════════ */

TEST(rekey_delta_trigger_fires_when_delta_gte_threshold)
{
    /* last=40, new=56 → delta=16 ≥ 15 → rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(40.0f);
    ERSResult ers     = make_ers(56.0f);
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 1);
}

TEST(rekey_delta_trigger_does_not_fire_when_delta_lt_threshold)
{
    /* last=40, new=54 → delta=14 < 15 → no rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(40.0f);
    ERSResult ers     = make_ers(54.0f);
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(rekey_delta_exactly_at_threshold_fires)
{
    /* delta == threshold is >= so it triggers */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(40.0f);
    ERSResult ers     = make_ers(55.0f);   /* delta = 15.0 exactly */
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 1);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Rekey — absolute threshold crossing (threshold = 70.0)
 * ════════════════════════════════════════════════════════════════════════ */

TEST(rekey_absolute_fires_on_upward_crossing)
{
    /* last=65 (below 70), new=75 (above 70) → crossing upward → rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(65.0f);
    ERSResult ers     = make_ers(75.0f);
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 1);
}

TEST(rekey_absolute_does_not_fire_when_already_above)
{
    /* last=75 (already above 70), new=85 → not a new crossing → no rekey
     * (delta=10 < 15 so delta trigger also silent) */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(75.0f);
    ERSResult ers     = make_ers(85.0f);
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Rekey — score decrease must never trigger rekey
 * ════════════════════════════════════════════════════════════════════════ */

TEST(rekey_not_triggered_on_score_decrease)
{
    /* last=80 → new=50: score dropped 30 points → no rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(80.0f);
    ERSResult ers     = make_ers(50.0f);
    RiskDecision d    = compute_decision("s", &ers, &s, &cfg);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Purity — session must be unchanged after compute_decision
 * ════════════════════════════════════════════════════════════════════════ */

TEST(decision_does_not_modify_session)
{
    GatewayConfig cfg = all_modes_config();
    SessionState s   = session_with_last_score(30.0f);

    /* Snapshot every risk field before the call */
    float saved_crs          = s.last_crs_score;
    int   saved_mode         = s.last_recommended_mode;
    int   saved_rekey        = s.rekey_required;
    long  saved_scored       = s.last_scored;
    float saved_age_score    = s.score_session_age;
    float saved_anomaly      = s.score_behavioral_anomaly;
    float saved_tx           = s.score_tx_pattern;

    ERSResult ers = make_ers(55.0f);
    compute_decision("s", &ers, &s, &cfg);

    ASSERT_EQ_FLOAT(s.last_crs_score,         saved_crs,       1e-6f);
    ASSERT_EQ_INT  (s.last_recommended_mode,        saved_mode);
    ASSERT_EQ_INT  (s.rekey_required,          saved_rekey);
    ASSERT_EQ_INT  ((int)s.last_scored,        (int)saved_scored);
    ASSERT_EQ_FLOAT(s.score_session_age,       saved_age_score, 1e-6f);
    ASSERT_EQ_FLOAT(s.score_behavioral_anomaly,saved_anomaly,   1e-6f);
    ASSERT_EQ_FLOAT(s.score_tx_pattern,        saved_tx,        1e-6f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Decision output fields populated correctly
 * ════════════════════════════════════════════════════════════════════════ */

TEST(decision_output_fields_populated)
{
    GatewayConfig cfg  = all_modes_config();
    ERSResult ers      = {10.0f, 20.0f, 30.0f, 1.3f, 55.0f};
    RiskDecision d     = compute_decision("test-session", &ers, NULL, &cfg);

    ASSERT_EQ_STR  (d.session_id,            "test-session");
    ASSERT_EQ_FLOAT(d.crs_score,              55.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_session_age,  10.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_anomaly,      20.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_tx_pattern,   30.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.boundary_weight_applied, 1.3f, 1e-5f);
    ASSERT_EQ_INT  (d.recommended_mode, (int)CRYPTO_MODE_PQ);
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

    printf("=== test_decision ===\n");

    RUN_TEST(score_20_maps_to_classical);
    RUN_TEST(score_40_boundary_maps_to_classical);
    RUN_TEST(score_55_maps_to_pq);
    RUN_TEST(score_70_boundary_maps_to_pq);
    RUN_TEST(score_85_maps_to_hybrid);

    RUN_TEST(hybrid_unavailable_downgrades_to_pq);
    RUN_TEST(hybrid_and_pq_unavailable_downgrades_to_classical);
    RUN_TEST(zero_available_modes_means_no_constraint);

    RUN_TEST(rekey_delta_trigger_fires_when_delta_gte_threshold);
    RUN_TEST(rekey_delta_trigger_does_not_fire_when_delta_lt_threshold);
    RUN_TEST(rekey_delta_exactly_at_threshold_fires);

    RUN_TEST(rekey_absolute_fires_on_upward_crossing);
    RUN_TEST(rekey_absolute_does_not_fire_when_already_above);

    RUN_TEST(rekey_not_triggered_on_score_decrease);

    RUN_TEST(decision_does_not_modify_session);
    RUN_TEST(decision_output_fields_populated);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
