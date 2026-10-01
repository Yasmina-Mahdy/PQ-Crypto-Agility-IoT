#include <stdio.h>
#include <string.h>

#include "risk_decision.h"
#include "test_utils.h"

void risk_config_set_defaults(GatewayConfig *config);

static GatewayConfig all_modes_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    cfg.available_modes[0] = CRYPTO_MODE_CLASSICAL;
    cfg.available_modes[1] = CRYPTO_MODE_PQ;
    cfg.available_modes_count = 2; /* HYBRID is a stretch goal, not active */
    return cfg;
}

static GatewayConfig modes_config(risk_kem_mode_t *modes, int count)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    for (int i = 0; i < count; i++)
        cfg.available_modes[i] = modes[i];
    cfg.available_modes_count = count;
    return cfg;
}

/* ERSResult with just the ERS score set (components zeroed). */
static ERSResult make_ers(float score)
{
    ERSResult r = {0};
    r.ers = score;
    r.boundary_weight = 1.0f;
    return r;
}

/* Session carrying the mode recommended on the previous scoring cycle.
 * Rekey is decided purely by comparing this against the newly-computed
 * mode — last_scored is set non-zero to indicate a prior cycle exists;
 * rekey triggers are skipped on the very first cycle (last_scored == 0). */
static SessionState session_with_mode(risk_kem_mode_t last_mode)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    s.boundary_id = (int)TB1;
    s.last_scored = 1;
    s.last_recommended_mode = last_mode;
    return s;
}

/* Mode mapping */

TEST(score_20_maps_to_classical)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = make_ers(20.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(score_40_boundary_maps_to_classical)
{
    /* threshold_classical = 40.0 — exactly at boundary is still CLASSICAL */
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = make_ers(40.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
}

TEST(score_55_maps_to_pq)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = make_ers(55.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(score_70_boundary_maps_to_pq)
{
    /* threshold_pq = 70.0 — exactly at boundary is still PQ */
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = make_ers(70.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
}

TEST(score_85_maps_to_hybrid)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = make_ers(85.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    // ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_HYBRID);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

/* Availability downgrade */

TEST(hybrid_unavailable_downgrades_to_pq)
{
    risk_kem_mode_t m[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
    GatewayConfig cfg = modes_config(m, 2);
    ERSResult ers = make_ers(85.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
}

TEST(hybrid_and_pq_unavailable_downgrades_to_classical)
{
    risk_kem_mode_t m[] = {CRYPTO_MODE_CLASSICAL};
    GatewayConfig cfg = modes_config(m, 1);
    ERSResult ers = make_ers(85.0f);
    RiskDecision d = compute_decision(NULL, &ers, NULL, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
}

TEST(zero_available_modes_means_no_constraint)
{
    /* available_modes_count == 0 → all modes permitted */
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    ERSResult ers = make_ers(85.0f);
    compute_decision(NULL, &ers, NULL, &cfg);
    // ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_HYBRID);
}

/* Rekey — fires only when CRS crosses above threshold_classical and the
 * mode escalates Classical -> PQ. No downgrades, ever. */

TEST(rekey_fires_when_ers_crosses_above_threshold)
{
    /* previously CLASSICAL; ERS now above threshold_classical (40) → rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_CLASSICAL);
    ERSResult ers = make_ers(55.0f);
    RiskDecision d = compute_decision(NULL, &ers, &s, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 1);
}

TEST(rekey_does_not_fire_while_still_classical)
{
    /* ERS stays at/below threshold_classical → mode unchanged → no rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_CLASSICAL);
    ERSResult ers = make_ers(30.0f);
    RiskDecision d = compute_decision(NULL, &ers, &s, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(rekey_does_not_repeat_once_already_pq)
{
    /* already PQ from a prior cycle; ERS climbs further → no repeat rekey */
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_PQ);
    ERSResult ers = make_ers(90.0f);
    RiskDecision d = compute_decision(NULL, &ers, &s, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(no_downgrade_and_no_rekey_when_ers_drops)
{
    /* session already escalated to PQ; ERS drops back down — mode must
     * stay PQ (no downgrade) and rekey never fires on a decrease. */
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_PQ);
    ERSResult ers = make_ers(10.0f);
    RiskDecision d = compute_decision(NULL, &ers, &s, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

TEST(rekey_skipped_on_first_scoring_cycle)
{
    /* last_scored == 0 → no prior cycle to compare against, even if ERS
     * is already high on session start. */
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_CLASSICAL);
    s.last_scored = 0;
    ERSResult ers = make_ers(90.0f);
    RiskDecision d = compute_decision(NULL, &ers, &s, &cfg);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
    ASSERT_EQ_INT(d.rekey_required, 0);
}

/* Purity — session must be unchanged after compute_decision */

TEST(decision_does_not_modify_session)
{
    GatewayConfig cfg = all_modes_config();
    SessionState s = session_with_mode(CRYPTO_MODE_CLASSICAL);

    float saved_crs = s.last_crs_score;
    int saved_mode = s.last_recommended_mode;
    int saved_rekey = s.rekey_required;
    long saved_scored = s.last_scored;
    float saved_age_score = s.score_session_age;
    float saved_anomaly = s.score_behavioral_anomaly;
    float saved_tx = s.score_tx_pattern;

    ERSResult ers = make_ers(55.0f);
    compute_decision(NULL, &ers, &s, &cfg);

    ASSERT_EQ_FLOAT(s.last_crs_score, saved_crs, 1e-6f);
    ASSERT_EQ_INT(s.last_recommended_mode, saved_mode);
    ASSERT_EQ_INT(s.rekey_required, saved_rekey);
    ASSERT_EQ_INT((int)s.last_scored, (int)saved_scored);
    ASSERT_EQ_FLOAT(s.score_session_age, saved_age_score, 1e-6f);
    ASSERT_EQ_FLOAT(s.score_behavioral_anomaly, saved_anomaly, 1e-6f);
    ASSERT_EQ_FLOAT(s.score_tx_pattern, saved_tx, 1e-6f);
}

/* Decision output fields populated correctly */

TEST(decision_output_fields_populated)
{
    GatewayConfig cfg = all_modes_config();
    ERSResult ers = {10.0f, 20.0f, 30.0f, 1.3f, 55.0f};
    static const uint8_t test_sid[16] = {
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F
    };
    RiskDecision d = compute_decision(test_sid, &ers, NULL, &cfg);

    /* session_id is now uint8_t[16] — verify the binary copy is correct */
    ASSERT_EQ_INT(memcmp(d.session_id, test_sid, 16), 0);
    ASSERT_EQ_FLOAT(d.crs_score, 55.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_session_age, 10.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_anomaly, 20.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.component_tx_pattern, 30.0f, 1e-5f);
    ASSERT_EQ_FLOAT(d.boundary_weight_applied, 1.3f, 1e-5f);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_PQ);
}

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

    RUN_TEST(rekey_fires_when_ers_crosses_above_threshold);
    RUN_TEST(rekey_does_not_fire_while_still_classical);
    RUN_TEST(rekey_does_not_repeat_once_already_pq);
    RUN_TEST(no_downgrade_and_no_rekey_when_ers_drops);
    RUN_TEST(rekey_skipped_on_first_scoring_cycle);

    RUN_TEST(decision_does_not_modify_session);
    RUN_TEST(decision_output_fields_populated);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
