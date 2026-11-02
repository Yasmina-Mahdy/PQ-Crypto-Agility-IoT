/*
 * test_risk.c — Risk Engine test suite
 *
 * Covers four scenarios that drive ERS into PQ territory:
 *
 *   Test 1 — Session Age
 *     Pure scoring function: shows how score_session_age grows with time.
 *     A 2-hour session on a TB2 (Cloud) boundary crosses the 25-point
 *     threshold_classical used in risk_test_config.json.
 *
 *   Test 2 — High Anomaly (lots of errors / drops / retransmits)
 *     Pure scoring function: simulates burst of rx errors and TCP
 *     retransmits. Anomaly alone can push ERS above 40 (default config).
 *
 *   Test 3 — High Packet Burst (TX pattern deviation)
 *     Pure scoring function: after the learning window closes the baseline
 *     is established. A 5× packet-rate spike drives tx_pattern to 100.
 *     TX pattern alone pushes ERS above 40 even with a fresh session.
 *
 *   Test 4 — Engine Integration (background scoring loop)
 *     Full pipeline: risk_engine_init → risk_evaluate → background loop
 *     scores every 3 s.  Uses:
 *       - fake /proc/net/dev with high error counters (injected between
 *         scoring cycles to create a large delta → max anomaly score)
 *       - session_created 2 hours in the past (→ high session-age score)
 *       - TB2 boundary (×1.3 multiplier)
 *     Expected: ERS rises above rekey_absolute_threshold (45) and the
 *     background loop logs "*** REKEY ***".
 *
 * Build (from repo root):
 *   make test_risk
 *
 * Run:
 *   ./test_risk
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <math.h>

#include "risk_engine/include/risk_engine.h"
#include "risk_engine/include/risk_internal.h"
#include "risk_engine/include/risk_scores.h"
#include "risk_engine/include/risk_ers.h"
#include "risk_engine/include/risk_decision.h"
#include "risk_engine/include/risk_collect.h"

/* ── Test helpers ────────────────────────────────────────────────────────── */

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                              \
    if (cond) {                                                  \
        printf("  PASS  " fmt "\n", ##__VA_ARGS__);             \
        g_pass++;                                                \
    } else {                                                     \
        printf("  FAIL  " fmt "\n", ##__VA_ARGS__);             \
        g_fail++;                                                \
    }                                                            \
} while (0)

static void banner(const char *title) {
    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  %-52s║\n", title);
    printf("╚══════════════════════════════════════════════════════╝\n");
}

static void section(const char *s) {
    printf("\n── %s\n", s);
}

/* ── Fake /proc files for integration test ───────────────────────────────── */

static void write_proc_dev(const char *path,
                            unsigned long long pkts,
                            unsigned long long errs,
                            unsigned long long drops)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(1); }
    /* Two mandatory header lines */
    fprintf(f, "Inter-|   Receive                                                "
               "|  Transmit\n");
    fprintf(f, " face |bytes    packets errs drop fifo frame compressed multicast"
               "|bytes    packets errs drop fifo colls carrier compressed\n");
    /* lo interface with supplied counters */
    fprintf(f, "   lo: %llu %llu %llu %llu 0 0 0 0 %llu %llu 0 0 0 0 0 0\n",
            pkts * 512ULL, pkts, errs, drops,
            pkts * 512ULL, pkts);
    fclose(f);
}

static void write_proc_snmp(const char *path,
                             unsigned long long retrans)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(1); }
    /* Minimal /proc/net/snmp: only the Tcp block is needed */
    fprintf(f, "Ip: Forwarding DefaultTTL InReceives InHdrErrors\n");
    fprintf(f, "Ip: 1 64 999 0\n");
    fprintf(f,
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n");
    fprintf(f, "Tcp: 1 200 120000 -1 50 20 2 1 1 200000 100000 %llu 0 5 0\n",
            retrans);
    fclose(f);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 1 — Session Age scoring
 * ══════════════════════════════════════════════════════════════════════════ */
static void test_session_age(void)
{
    banner("Test 1: Session Age Scoring");

    /* score_session_age uses exponential growth: 100*(1 - exp(-age/3600)) */
    struct { long age_s; float expect_min; float expect_max; const char *label; } cases[] = {
        {      0,  0.0f,  1.0f, "0 s (fresh)"},
        {   3600, 60.0f, 65.0f, "1 hour"},
        {   7200, 84.0f, 88.0f, "2 hours"},
        {  14400, 96.0f, 99.0f, "4 hours"},
        {  86400, 99.9f,100.0f, "24 hours"},
    };

    for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
        float s = score_session_age(cases[i].age_s);
        printf("  age=%-12s  score=%5.1f\n", cases[i].label, s);
        CHECK(s >= cases[i].expect_min && s <= cases[i].expect_max,
              "age=%s: %.1f in [%.1f, %.1f]",
              cases[i].label, s, cases[i].expect_min, cases[i].expect_max);
    }

    section("ERS from age alone on TB2 boundary (w=0.25, bw=1.3)"
            " — same score, different threshold → different decision");
    /* Shows that threshold_classical is the only thing that changes the outcome.
     * Default config uses 40; test config uses 25 (lower = triggers PQ sooner). */
    float ages[] = {3600, 7200, 14400};
    for (int i = 0; i < 3; i++) {
        float age_score = score_session_age(ages[i]);
        float ers = age_score * 0.25f * 1.3f;
        printf("  age=%.0fh  ERS=%5.1f  |  thresh=40 → %-10s  |  thresh=25 → %s\n",
               ages[i]/3600.0f, ers,
               ers > 40.0f ? "PQ" : "Classical",
               ers > 25.0f ? "PQ" : "Classical");
    }

    CHECK(score_session_age(7200) * 0.25f * 1.3f > 25.0f,
          "2h session on TB2 exceeds test-config threshold_classical (25)");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 2 — Anomaly scoring (high errors / drops / retransmits)
 * ══════════════════════════════════════════════════════════════════════════ */
static void test_anomaly(void)
{
    banner("Test 2: High Anomaly Scoring (lots of errors/drops/retransmits)");

    section("Clean traffic (no errors)");
    {
        AnomalyInputs a = compute_anomaly_inputs(100000, 0, 0, 0, 0);
        float s = score_behavioral_anomaly(&a);
        printf("  error_rate=0  drop_rate=0  retransmit_rate=0  score=%.1f\n", s);
        CHECK(s < 1.0f, "Clean traffic: anomaly < 1 (got %.1f)", s);
    }

    section("Moderate errors (error_rate=0.02, drop_rate=0.02, retrans_rate=0.05)");
    {
        /* 2000 errors, 2000 drops, 5000 retransmits out of 100000 packets */
        AnomalyInputs a = compute_anomaly_inputs(100000, 2000, 2000, 5000, 0);
        float s = score_behavioral_anomaly(&a);
        printf("  error_rate=%.3f  drop_rate=%.3f  retrans_rate=%.3f  score=%.1f\n",
               a.error_rate, a.drop_rate, a.retransmit_rate, s);
        CHECK(s > 30.0f && s < 70.0f, "Moderate anomaly: 30 < %.1f < 70", s);
    }

    section("Severe errors (error_rate=0.35, drop_rate=0.27, retrans_rate=0.47) — packet burst attack");
    {
        /* Simulates: 30000 new pkts, 10500 errors, 8000 drops, 14000 retransmits */
        AnomalyInputs a = compute_anomaly_inputs(30000, 10500, 8000, 14000, 0);
        float s = score_behavioral_anomaly(&a);
        printf("  error_rate=%.3f  drop_rate=%.3f  retrans_rate=%.3f  score=%.1f\n",
               a.error_rate, a.drop_rate, a.retransmit_rate, s);
        CHECK(s >= 99.0f, "Max anomaly: %.1f >= 99", s);

        /* ERS from anomaly alone on TB1 (no boundary boost) */
        float ers_tb1 = s * 0.40f * 1.0f;
        float ers_tb2 = s * 0.40f * 1.3f;
        printf("  ERS (anomaly only) TB1=%.1f  TB2=%.1f\n", ers_tb1, ers_tb2);
        /* TB1: 0.40×100×1.0 = 40.0 — exactly at the boundary; decision maps ≤40 → Classical */
        CHECK(ers_tb1 >= 40.0f, "Severe anomaly on TB1 reaches default threshold (%.1f >= 40)", ers_tb1);
        CHECK(ers_tb2 > 40.0f, "Severe anomaly on TB2 exceeds default threshold (%.1f > 40)", ers_tb2);
    }
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 3 — TX Pattern scoring (high packet burst)
 * ══════════════════════════════════════════════════════════════════════════ */
static void test_tx_pattern(void)
{
    banner("Test 3: TX Pattern Scoring (packet burst after learning window)");

    /* Build a synthetic SessionState with a completed learning window */
    SessionState sess;
    memset(&sess, 0, sizeof(sess));
    sess.active                    = 1;
    sess.learning_window_complete  = 1;
    sess.baseline_packet_rate      = 100.0f;   /* 100 pps baseline */
    sess.baseline_packet_size_avg  = 500.0f;   /* 500 B/pkt baseline */

    section("Normal traffic (rate=100 pps, size=500 B) — at baseline");
    {
        TxPatternInputs t = compute_tx_inputs(100 * 5, 500 * 100 * 5, 5); /* 5-second interval */
        float s = score_tx_pattern(&t, &sess);
        printf("  rate=%.0f pps  size=%.0f B/pkt  score=%.1f\n",
               t.current_packet_rate, t.current_packet_size_avg, s);
        CHECK(s < 1.0f, "At-baseline tx: score < 1 (got %.1f)", s);
    }

    section("2× burst (rate=200 pps, size=500 B) — just above 1.5× tolerance");
    {
        TxPatternInputs t = compute_tx_inputs(200 * 5, 500 * 200 * 5, 5);
        float s = score_tx_pattern(&t, &sess);
        printf("  rate=%.0f pps  size=%.0f B/pkt  score=%.1f\n",
               t.current_packet_rate, t.current_packet_size_avg, s);
        CHECK(s > 20.0f, "2× burst: tx_pattern > 20 (got %.1f)", s);
    }

    section("5× burst (rate=500 pps, size=1200 B) — major spike");
    {
        /* 500 pps × 5 s = 2500 pkts, avg size 1200 B */
        TxPatternInputs t = compute_tx_inputs(2500, 2500 * 1200, 5);
        float s = score_tx_pattern(&t, &sess);
        printf("  rate=%.0f pps  size=%.0f B/pkt  score=%.1f\n",
               t.current_packet_rate, t.current_packet_size_avg, s);
        CHECK(s > 80.0f, "5× burst: tx_pattern > 80 (got %.1f)", s);

        /* Full ERS from tx_pattern alone on TB2 */
        AnomalyInputs clean = {0};
        GatewayConfig cfg; memset(&cfg, 0, sizeof(cfg));
        cfg.w_session_age = 0.25f; cfg.w_anomaly = 0.40f; cfg.w_tx_pattern = 0.35f;
        cfg.boundary_risk_weight_tb2 = 1.3f;
        cfg.threshold_classical = 25.0f;   /* test config threshold */
        cfg.available_modes_count = 0;
        sess.boundary_id = TB2;

        ERSResult ers = compute_ers(0 /* fresh session */, &clean, &t, &sess, &cfg);
        RiskDecision d = compute_decision(sess.session_id, &ers, &sess, &cfg);

        printf("  ERS=%.1f (age=%.1f  anomaly=%.1f  tx=%.1f  bw=%.2f)  → %s\n",
               ers.ers, ers.session_age_score, ers.anomaly_score,
               ers.tx_pattern_score, ers.boundary_weight,
               d.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical");
        CHECK(d.recommended_mode == CRYPTO_MODE_PQ,
              "5× packet burst drives PQ recommendation");
    }
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test 4 — Engine integration (background scoring loop)
 * ══════════════════════════════════════════════════════════════════════════ */
static void test_engine_integration(void)
{
    banner("Test 4: Engine Integration (background loop, fake proc files)");

    /* --- Phase A: write baseline /proc files (lo, no errors) ------------ */
    const char *dev_base  = "/tmp/risk_test_net_dev_base";
    const char *dev_spike = "/tmp/risk_test_net_dev_spike";
    const char *snmp_base = "/tmp/risk_test_net_snmp_base";
    const char *snmp_spike= "/tmp/risk_test_net_snmp_spike";

    write_proc_dev(dev_base,  100000,     0,    0);
    write_proc_dev(dev_spike, 130000, 10500, 8000);   /* +30000 pkts, +10500 errs, +8000 drops */
    write_proc_snmp(snmp_base,  0);
    write_proc_snmp(snmp_spike, 14000);               /* +14000 retransmits */

    /* --- Engine setup --------------------------------------------------- */
    risk_collect_set_test_mode(1);                    /* skip iptables */
    risk_collect_set_proc_net_dev_path(dev_base);
    risk_collect_set_proc_net_snmp_path(snmp_base);

    if (risk_engine_init("risk_engine/config/risk_test_config.json") != 0) {
        printf("  FAIL  risk_engine_init returned error\n");
        g_fail++; return;
    }
    risk_mode_t modes[] = { CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ };
    risk_set_available_modes(modes, 2);
    risk_register_rekey_callback(NULL);               /* no-op for this test */
    risk_engine_start();

    /* --- Register session created 2 hours ago, on TB2 (Cloud) ----------- */
    uint8_t sid[16];
    for (int i = 0; i < 16; i++) sid[i] = (uint8_t)(0xA0 + i);
    time_t two_hours_ago = time(NULL) - 7200;

    section("Initial risk_evaluate (session age = 2h, TB2)");
    int init_mode = risk_evaluate(sid, 1 /* TB2 */, two_hours_ago, NULL);
    printf("  risk_evaluate returned: %s\n",
           init_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical");

    /* First score is available immediately after risk_evaluate */
    RiskDecision d;
    if (risk_get_session_score(sid, &d) == 0) {
        printf("  ERS=%.1f  age=%.1f  anomaly=%.1f  tx=%.1f  bw=%.2f  → %s\n",
               d.crs_score, d.component_session_age, d.component_anomaly,
               d.component_tx_pattern, d.boundary_weight_applied,
               d.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical");
        CHECK(d.recommended_mode == CRYPTO_MODE_PQ,
              "Initial score on 2h session (TB2, test threshold=25): PQ");
    } else {
        printf("  (no score yet after risk_evaluate)\n");
    }

    /* --- Inject spike proc files before next scoring cycle -------------- */
    section("Injecting high-error spike (simulates DDoS / congestion burst)");
    risk_collect_set_proc_net_dev_path(dev_spike);
    risk_collect_set_proc_net_snmp_path(snmp_spike);
    printf("  Waiting 7 s for two full scoring cycles...\n");
    sleep(7);

    section("Score after spike (high anomaly delta)");
    if (risk_get_session_score(sid, &d) == 0) {
        printf("  ERS=%.1f  age=%.1f  anomaly=%.1f  tx=%.1f  bw=%.2f  → %s%s\n",
               d.crs_score, d.component_session_age, d.component_anomaly,
               d.component_tx_pattern, d.boundary_weight_applied,
               d.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical",
               d.rekey_required ? "  *** REKEY ***" : "");
        CHECK(d.recommended_mode == CRYPTO_MODE_PQ,
              "After spike: mode is PQ (ERS=%.1f)", d.crs_score);
        CHECK(d.crs_score > 25.0f,
              "After spike: ERS=%.1f > test threshold (25)", d.crs_score);
    } else {
        printf("  FAIL  could not read session score\n");
        g_fail++;
    }

    /* --- Cleanup -------------------------------------------------------- */
    risk_session_close(sid);
    risk_engine_stop();
    remove(dev_base);  remove(dev_spike);
    remove(snmp_base); remove(snmp_spike);
    printf("  Temporary /tmp files removed.\n");
}

/* ══════════════════════════════════════════════════════════════════════════
 * main
 * ══════════════════════════════════════════════════════════════════════════ */
int main(void)
{
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║         Risk Engine Test Suite                       ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");
    printf("Thresholds (test config): classical=25  rekey_abs=45\n");
    printf("ERS formula: (0.25×age + 0.40×anomaly + 0.35×tx) × boundary_weight\n");

    test_session_age();
    test_anomaly();
    test_tx_pattern();
    test_engine_integration();

    printf("\n══════════════════════════════════════════════════════\n");
    printf("  Results: %d passed,  %d failed\n", g_pass, g_fail);
    printf("══════════════════════════════════════════════════════\n");
    return g_fail ? 1 : 0;
}
