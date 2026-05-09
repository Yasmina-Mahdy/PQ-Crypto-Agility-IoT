/*
 * test_integration.c — End-to-end pipeline test for the Risk Engine.
 *
 * Exercises the full path: init → session_start → get_decision → session_end
 * without requiring root. Uses injectable /proc paths and iptables test mode.
 *
 * Each mock helper writes to its OWN fixed /tmp path so that multiple helpers
 * called in sequence do not stomp each other's path pointer (a shared static
 * buffer would cause all previously-returned pointers to alias the newest path).
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include "risk_engine.h"
#include "risk_collect.h"
#include "risk_internal.h"

void risk_session_store_init(void);
SessionState *risk_session_get(const char *);

#include "test_utils.h"

/* ── Fixed /tmp paths — one per mock file type ───────────────────────────── */
#define ZERO_DEV_PATH  "/tmp/ri_zero_dev.txt"
#define ZERO_SNMP_PATH "/tmp/ri_zero_snmp.txt"
#define NORM_DEV_PATH  "/tmp/ri_norm_dev.txt"
#define NORM_SNMP_PATH "/tmp/ri_norm_snmp.txt"
#define HIGH_DEV_PATH  "/tmp/ri_high_dev.txt"
#define HIGH_SNMP_PATH "/tmp/ri_high_snmp.txt"

static void write_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "w");
    if (f) { fputs(content, f); fclose(f); }
}

/* ── Mock file generators ────────────────────────────────────────────────── */

static void make_zero_dev(void)
{
    write_file(ZERO_DEV_PATH,
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
        "packets errs drop fifo colls carrier compressed\n"
        "   lo:       0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n"
        " eth0:       0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n"
        " eth1:       0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n");
}

static void make_zero_snmp(void)
{
    write_file(ZERO_SNMP_PATH,
        "Ip: Forwarding DefaultTTL InReceives\n"
        "Ip: 2 64 0\n"
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n"
        "Tcp: 1 200 120000 -1 0 0 0 0 0 0 0 0 0 0 0\n");
}

static void make_normal_dev(void)
{
    write_file(NORM_DEV_PATH,
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
        "packets errs drop fifo colls carrier compressed\n"
        "   lo:        0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n"
        " eth0: 10000000   10000    0    0    0     0          0         0  8000000"
        "    9000    0    0    0     0       0          0\n"
        " eth1: 10000000   10000    0    0    0     0          0         0  8000000"
        "    9000    0    0    0     0       0          0\n");
}

static void make_normal_snmp(void)
{
    write_file(NORM_SNMP_PATH,
        "Ip: Forwarding DefaultTTL InReceives\n"
        "Ip: 2 64 12345\n"
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n"
        "Tcp: 1 200 120000 -1 10 5 0 0 2 12345 11000 100 0 0 0\n");
}

static void make_high_error_dev(void)
{
    write_file(HIGH_DEV_PATH,
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
        "packets errs drop fifo colls carrier compressed\n"
        "   lo:        0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n"
        " eth0: 90000000  100000 5000 5000    0     0          0         0 70000000"
        "   90000    0    0    0     0       0          0\n"
        " eth1: 90000000  100000 5000 5000    0     0          0         0 70000000"
        "   90000    0    0    0     0       0          0\n");
}

static void make_high_retx_snmp(void)
{
    write_file(HIGH_SNMP_PATH,
        "Ip: Forwarding DefaultTTL InReceives\n"
        "Ip: 2 64 99999\n"
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n"
        "Tcp: 1 200 120000 -1 10 5 0 0 2 12345 11000 15100 0 0 0\n");
}

/* Normal traffic mock — no anomaly, used as default starting state. */
static void setup_normal_mock(void)
{
    make_normal_dev();
    make_normal_snmp();
    risk_collect_set_proc_net_dev_path(NORM_DEV_PATH);
    risk_collect_set_proc_net_snmp_path(NORM_SNMP_PATH);
    risk_collect_set_test_mode(1);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 1 — Full session lifecycle
 * ════════════════════════════════════════════════════════════════════════ */
TEST(full_session_lifecycle)
{
    setup_normal_mock();
    ASSERT_EQ_INT(risk_engine_init("config/risk_config.json"), 0);

    long now = (long)time(NULL);
    ASSERT_EQ_INT(risk_session_start("sess-integ-001",
                                      "device-abc-0001",
                                      "192.168.1.50",
                                      TB2, now), 0);

    RiskDecision d = risk_get_decision("sess-integ-001");

    ASSERT_EQ_INT((d.crs_score >= 0.0f && d.crs_score <= 100.0f), 1);
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(d.rekey_required, 0);

    ASSERT_EQ_INT(risk_session_end("sess-integ-001", "test"), 0);
    ASSERT_NULL(risk_session_get("sess-integ-001"));
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 2 — TB2 scores strictly higher than TB1 with identical age
 *
 * Sessions started 1 hour ago → age_score ≈ 63.2 (deterministic).
 *   ERS_TB1 = 0.25 * 63.2 * 1.0 ≈ 15.8
 *   ERS_TB2 = 0.25 * 63.2 * 1.3 ≈ 20.5
 * ════════════════════════════════════════════════════════════════════════ */
TEST(tb2_scores_higher_than_tb1)
{
    setup_normal_mock();
    ASSERT_EQ_INT(risk_engine_init("config/risk_config.json"), 0);

    long one_hour_ago = (long)time(NULL) - 3600;
    ASSERT_EQ_INT(risk_session_start("sess-tb1-00001", "dev-tb1",
                                      "10.0.0.1", TB1, one_hour_ago), 0);
    ASSERT_EQ_INT(risk_session_start("sess-tb2-00001", "dev-tb2",
                                      "10.0.0.2", TB2, one_hour_ago), 0);

    RiskDecision d1 = risk_get_decision("sess-tb1-00001");
    RiskDecision d2 = risk_get_decision("sess-tb2-00001");

    ASSERT_EQ_INT(d2.crs_score > d1.crs_score, 1);

    risk_session_end("sess-tb1-00001", "test");
    risk_session_end("sess-tb2-00001", "test");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 3 — High anomaly drives mode escalation (TB2)
 *
 * Prev set from zero-traffic files → delta = full high-error read.
 * Session started 1 hour ago → age_score ≈ 63.2.
 *   anomaly = 100 (all rates maxed)
 *   ERS_TB2 = (0.25*63.2 + 0.40*100) * 1.3 = 72.5 → PQ
 * ════════════════════════════════════════════════════════════════════════ */
TEST(high_anomaly_escalates_mode)
{
    /* Seed prev with zero counters for unambiguous deltas */
    make_zero_dev();
    make_zero_snmp();
    risk_collect_set_proc_net_dev_path(ZERO_DEV_PATH);
    risk_collect_set_proc_net_snmp_path(ZERO_SNMP_PATH);
    risk_collect_set_test_mode(1);

    ASSERT_EQ_INT(risk_engine_init("config/risk_config.json"), 0);

    long one_hour_ago = (long)time(NULL) - 3600;
    ASSERT_EQ_INT(risk_session_start("sess-anomaly-01",
                                      "device-bbb-0001",
                                      "192.168.1.51",
                                      TB2, one_hour_ago), 0);

    /* curr = high-error, prev = 0 → rx_delta=100000, err=5000, drop=5000, retx=15100
     * error_rate=0.05 → 100%, drop_rate=0.05 → 100%, retx_rate=0.151 → 100%
     * anomaly_score = 100 */
    make_high_error_dev();
    make_high_retx_snmp();
    risk_collect_set_proc_net_dev_path(HIGH_DEV_PATH);
    risk_collect_set_proc_net_snmp_path(HIGH_SNMP_PATH);

    RiskDecision d = risk_get_decision("sess-anomaly-01");

    ASSERT_EQ_INT(d.crs_score > 40.0f, 1);
    ASSERT_EQ_INT(d.recommended_mode != (int)CRYPTO_MODE_CLASSICAL, 1);

    risk_session_end("sess-anomaly-01", "test");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 4 — Session not found returns safe CLASSICAL default
 * ════════════════════════════════════════════════════════════════════════ */
TEST(unknown_session_returns_classical_default)
{
    setup_normal_mock();
    ASSERT_EQ_INT(risk_engine_init("config/risk_config.json"), 0);

    RiskDecision d = risk_get_decision("sess-not-found!");

    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(d.rekey_required,   0);
    ASSERT_EQ_FLOAT(d.crs_score,      0.0f, 1e-5f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 5 — risk_set_available_modes limits recommendations
 * ════════════════════════════════════════════════════════════════════════ */
TEST(available_modes_limits_recommendation)
{
    /* Seed with zero so high-error gives max delta */
    make_zero_dev();
    make_zero_snmp();
    risk_collect_set_proc_net_dev_path(ZERO_DEV_PATH);
    risk_collect_set_proc_net_snmp_path(ZERO_SNMP_PATH);
    risk_collect_set_test_mode(1);

    ASSERT_EQ_INT(risk_engine_init("config/risk_config.json"), 0);

    kem_mode_t classical_only[] = {CRYPTO_MODE_CLASSICAL};
    ASSERT_EQ_INT(risk_set_available_modes(classical_only, 1), 0);

    long one_hour_ago = (long)time(NULL) - 3600;
    ASSERT_EQ_INT(risk_session_start("sess-modes-0001",
                                      "device-ccc-0001",
                                      "192.168.1.52",
                                      TB2, one_hour_ago), 0);

    make_high_error_dev();
    make_high_retx_snmp();
    risk_collect_set_proc_net_dev_path(HIGH_DEV_PATH);
    risk_collect_set_proc_net_snmp_path(HIGH_SNMP_PATH);

    RiskDecision d = risk_get_decision("sess-modes-0001");

    /* Score should be high but only CLASSICAL is available */
    ASSERT_EQ_INT(d.recommended_mode, (int)CRYPTO_MODE_CLASSICAL);

    risk_session_end("sess-modes-0001", "test");

    kem_mode_t both[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
    risk_set_available_modes(both, 2);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */
int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        if (__builtin_strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;

    printf("=== test_integration ===\n");

    RUN_TEST(full_session_lifecycle);
    RUN_TEST(tb2_scores_higher_than_tb1);
    RUN_TEST(high_anomaly_escalates_mode);
    RUN_TEST(unknown_session_returns_classical_default);
    RUN_TEST(available_modes_limits_recommendation);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
