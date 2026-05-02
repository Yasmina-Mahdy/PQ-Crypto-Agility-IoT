#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "risk_internal.h"
#include "test_utils.h"

/* Functions under test — defined in src/risk_config.c */
int  risk_config_load(const char *path, GatewayConfig *config);
int  risk_config_validate(const GatewayConfig *config);
void risk_config_set_defaults(GatewayConfig *config);

/* ── Helper: write a JSON string to a temp file, return the path ─────────── */
static const char *write_tmp_json(const char *name, const char *content)
{
    static char path[256];
    snprintf(path, sizeof(path), "/tmp/risk_test_%s.json", name);
    FILE *f = fopen(path, "w");
    if (!f) return NULL;
    fputs(content, f);
    fclose(f);
    return path;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test cases
 * ════════════════════════════════════════════════════════════════════════ */

/* A valid config file loads without error and passes validation */
TEST(valid_config_loads_and_validates)
{
    const char *json =
        "{\n"
        "  \"tb1_interface\":             \"eth0\",\n"
        "  \"tb2_interface\":             \"eth1\",\n"
        "  \"boundary_risk_weight_tb1\":  1.0,\n"
        "  \"boundary_risk_weight_tb2\":  1.3,\n"
        "  \"learning_window_seconds\":   300,\n"
        "  \"scoring_interval_seconds\":  10,\n"
        "  \"profile_min_sessions\":      3,\n"
        "  \"w_session_age\":             0.25,\n"
        "  \"w_anomaly\":                 0.40,\n"
        "  \"w_tx_pattern\":              0.35,\n"
        "  \"threshold_classical\":       40.0,\n"
        "  \"threshold_pq\":              70.0,\n"
        "  \"rekey_delta_threshold\":     15.0,\n"
        "  \"rekey_absolute_threshold\":  70.0\n"
        "}\n";

    const char *path = write_tmp_json("valid", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);
    ASSERT_EQ_INT(risk_config_validate(&cfg),   0);

    /* Spot-check a few parsed values */
    ASSERT_EQ_STR(cfg.tb1_interface, "eth0");
    ASSERT_EQ_STR(cfg.tb2_interface, "eth1");
    ASSERT_EQ_FLOAT(cfg.w_session_age, 0.25f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.w_anomaly,     0.40f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.w_tx_pattern,  0.35f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.threshold_classical, 40.0f, 1e-4f);
    ASSERT_EQ_FLOAT(cfg.threshold_pq,        70.0f, 1e-4f);
    ASSERT_EQ_INT(cfg.scoring_interval_seconds, 10);
    ASSERT_EQ_INT(cfg.profile_min_sessions,      3);
}

/* Weights that do not sum to 1.0 must fail validation */
TEST(weights_not_sum_to_1_fail)
{
    const char *json =
        "{\n"
        "  \"tb1_interface\":  \"eth0\",\n"
        "  \"tb2_interface\":  \"eth1\",\n"
        "  \"w_session_age\":  0.30,\n"
        "  \"w_anomaly\":      0.40,\n"
        "  \"w_tx_pattern\":   0.40\n"
        "}\n";
    /* sum = 1.10 — well outside the 0.001 tolerance */

    const char *path = write_tmp_json("bad_weights", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);   /* load succeeds */
    ASSERT_EQ_INT(risk_config_validate(&cfg),  -1);   /* validate must reject */
}

/* An empty tb1_interface string must fail validation */
TEST(missing_interface_name_fails)
{
    const char *json =
        "{\n"
        "  \"tb1_interface\":  \"\",\n"
        "  \"tb2_interface\":  \"eth1\",\n"
        "  \"w_session_age\":  0.25,\n"
        "  \"w_anomaly\":      0.40,\n"
        "  \"w_tx_pattern\":   0.35\n"
        "}\n";

    const char *path = write_tmp_json("no_iface", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);
    ASSERT_EQ_INT(risk_config_validate(&cfg),  -1);
}

/* Thresholds out of order (classical >= pq) must fail validation */
TEST(thresholds_out_of_order_fail)
{
    const char *json =
        "{\n"
        "  \"tb1_interface\":       \"eth0\",\n"
        "  \"tb2_interface\":       \"eth1\",\n"
        "  \"w_session_age\":       0.25,\n"
        "  \"w_anomaly\":           0.40,\n"
        "  \"w_tx_pattern\":        0.35,\n"
        "  \"threshold_classical\": 75.0,\n"
        "  \"threshold_pq\":        50.0\n"
        "}\n";
    /* classical (75) > pq (50) — invalid */

    const char *path = write_tmp_json("bad_thresholds", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);
    ASSERT_EQ_INT(risk_config_validate(&cfg),  -1);
}

/* profile_min_sessions < 3 must fail validation */
TEST(profile_min_sessions_too_low_fails)
{
    const char *json =
        "{\n"
        "  \"tb1_interface\":       \"eth0\",\n"
        "  \"tb2_interface\":       \"eth1\",\n"
        "  \"w_session_age\":       0.25,\n"
        "  \"w_anomaly\":           0.40,\n"
        "  \"w_tx_pattern\":        0.35,\n"
        "  \"profile_min_sessions\": 2\n"
        "}\n";

    const char *path = write_tmp_json("low_min_sessions", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);
    ASSERT_EQ_INT(risk_config_validate(&cfg),  -1);
}

/* risk_config_set_defaults produces a valid config with correct values */
TEST(defaults_applied_correctly)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);

    /* Validate that defaults pass validation without any JSON file */
    ASSERT_EQ_INT(risk_config_validate(&cfg), 0);

    /* Spot-check expected default values */
    ASSERT_EQ_STR(cfg.tb1_interface, "eth0");
    ASSERT_EQ_STR(cfg.tb2_interface, "eth1");
    ASSERT_EQ_FLOAT(cfg.boundary_risk_weight_tb1, 1.0f,  1e-5f);
    ASSERT_EQ_FLOAT(cfg.boundary_risk_weight_tb2, 1.3f,  1e-5f);
    ASSERT_EQ_INT(cfg.learning_window_seconds,  300);
    ASSERT_EQ_INT(cfg.scoring_interval_seconds,  10);
    ASSERT_EQ_INT(cfg.profile_min_sessions,       3);
    ASSERT_EQ_FLOAT(cfg.w_session_age,   0.25f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.w_anomaly,       0.40f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.w_tx_pattern,    0.35f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.threshold_classical, 40.0f, 1e-4f);
    ASSERT_EQ_FLOAT(cfg.threshold_pq,        70.0f, 1e-4f);
    ASSERT_EQ_FLOAT(cfg.rekey_delta_threshold,    15.0f, 1e-4f);
    ASSERT_EQ_FLOAT(cfg.rekey_absolute_threshold, 70.0f, 1e-4f);
    ASSERT_EQ_INT(cfg.available_modes_count, 0);
}

/* Loading a non-existent file returns -1 */
TEST(load_missing_file_returns_error)
{
    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load("/tmp/does_not_exist_risk_abc123.json", &cfg), -1);
}

/* Keys absent from the JSON file retain their default values */
TEST(missing_keys_keep_defaults)
{
    /* Only override w_anomaly; everything else should stay at defaults */
    const char *json =
        "{\n"
        "  \"w_anomaly\": 0.40\n"
        "}\n";

    const char *path = write_tmp_json("partial", json);
    ASSERT_NOT_NULL(path);

    GatewayConfig cfg;
    ASSERT_EQ_INT(risk_config_load(path, &cfg), 0);

    /* explicitly overridden */
    ASSERT_EQ_FLOAT(cfg.w_anomaly, 0.40f, 1e-5f);

    /* not in file — must equal defaults */
    ASSERT_EQ_STR(cfg.tb1_interface, "eth0");
    ASSERT_EQ_FLOAT(cfg.w_session_age,  0.25f, 1e-5f);
    ASSERT_EQ_FLOAT(cfg.w_tx_pattern,   0.35f, 1e-5f);
    ASSERT_EQ_INT(cfg.scoring_interval_seconds, 10);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;
    }

    printf("=== test_config ===\n");

    RUN_TEST(valid_config_loads_and_validates);
    RUN_TEST(weights_not_sum_to_1_fail);
    RUN_TEST(missing_interface_name_fails);
    RUN_TEST(thresholds_out_of_order_fail);
    RUN_TEST(profile_min_sessions_too_low_fails);
    RUN_TEST(defaults_applied_correctly);
    RUN_TEST(load_missing_file_returns_error);
    RUN_TEST(missing_keys_keep_defaults);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
