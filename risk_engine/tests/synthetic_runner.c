/*
 * synthetic_runner.c — Scenario simulation for the Risk Engine.
 *
 * Not a pass/fail test. Prints a timestamped table for each scenario
 * to visually verify scoring and decision math before wiring up real network data.
 *
 * Run: make synthetic
 *
 * Columns: time, lw, age, anm, tx, ERS, mode, rekey
 */

#include <stdio.h>
#include <string.h>
#include <math.h>

#include "risk_decision.h"

void risk_config_set_defaults(GatewayConfig *config);

#define SIM_BASE 1000000L
#define STEP     60L

typedef struct {
    float pkt_rate, pkt_size;
    float error_rate, drop_rate, retransmit_rate;
} Traffic;

typedef struct {
    float peak_ers;
    int rekey_count;
    long first_rekey_time;
    int final_mode;
} Stats;

static void stats_init(Stats *s)
{
    s->peak_ers = 0.0f;
    s->rekey_count = 0;
    s->first_rekey_time = -1L;
    s->final_mode = CRYPTO_MODE_CLASSICAL;
}

static const char *mode_label(int m)
{
    switch (m) {
        case CRYPTO_MODE_CLASSICAL: return "CLASSICAL";
        case CRYPTO_MODE_PQ:        return "PQ       ";
        default:                    return "?        ";
    }
}

static GatewayConfig sim_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    cfg.available_modes[0] = CRYPTO_MODE_CLASSICAL;
    cfg.available_modes[1] = CRYPTO_MODE_PQ;
    cfg.available_modes_count = 2; /* HYBRID is a stretch goal, not active */
    return cfg;
}

static SessionState make_session(const char *dev_id, BoundaryID boundary,
                                  float prior_score, long prior_scored)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    strncpy(s.device_id, dev_id, sizeof(s.device_id) - 1);
    s.boundary_id = (int)boundary;
    s.start_time = SIM_BASE;
    s.last_crs_score = prior_score;
    s.last_scored = prior_scored;
    s.active = 1;
    return s;
}

static void update_learning(SessionState *s, float rate, float size,
                             long now, int lw_seconds)
{
    if (s->learning_window_complete) return;
    s->learning_sample_count++;
    s->learning_rate_sum += rate;
    s->learning_size_sum += size;
    if (now - s->start_time >= (long)lw_seconds) {
        s->learning_window_complete = 1;
        if (s->learning_sample_count > 0) {
            s->baseline_packet_rate =
                s->learning_rate_sum / (float)s->learning_sample_count;
            s->baseline_packet_size_avg =
                s->learning_size_sum / (float)s->learning_sample_count;
        }
        printf("  [t=%ldm] learning window closed — baseline: %.0f pps, %.0f B/pkt\n",
               (now - s->start_time) / 60,
               s->baseline_packet_rate, s->baseline_packet_size_avg);
    }
}

static void print_header(void)
{
    printf("  %-6s %-4s | %-6s | %-6s | %-6s | %-6s | %-9s | %s\n",
           "time", "lw", "age", "anm", "tx", "ERS", "mode", "rekey");
    printf("  %-6s %-4s + %-6s + %-6s + %-6s + %-6s + %-9s + %s\n",
           "------", "----", "------", "------", "------", "------",
           "---------", "-----");
}

/* Run one step, print the table row, and advance session state. */
static void sim_step(SessionState *s, GatewayConfig *cfg,
                     long now, Traffic tr, Stats *stats)
{
    long age = now - s->start_time;

    update_learning(s, tr.pkt_rate, tr.pkt_size, now, cfg->learning_window_seconds);

    AnomalyInputs anomaly = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
    TxPatternInputs tx = {tr.pkt_rate, tr.pkt_size};

    ERSResult ers = compute_ers(age, &anomaly, &tx, s, cfg);
    RiskDecision d = compute_decision(s->device_id, &ers, s, cfg);

    if (ers.ers > stats->peak_ers) stats->peak_ers = ers.ers;
    if (d.rekey_required) {
        stats->rekey_count++;
        if (stats->first_rekey_time < 0) stats->first_rekey_time = age;
    }
    stats->final_mode = (int)d.recommended_mode;

    printf("  %3ldm   %s | %6.2f | %6.2f | %6.2f | %6.2f | %s | %d\n",
           age / 60,
           s->learning_window_complete ? "    " : "[lw]",
           ers.session_age_score,
           ers.anomaly_score,
           ers.tx_pattern_score,
           ers.ers,
           mode_label((int)d.recommended_mode),
           d.rekey_required);

    s->last_crs_score = ers.ers;
    s->score_session_age = ers.session_age_score;
    s->score_behavioral_anomaly = ers.anomaly_score;
    s->score_tx_pattern = ers.tx_pattern_score;
    s->last_recommended_mode = (int)d.recommended_mode;
    s->rekey_required = d.rekey_required;
    s->last_scored = now;
}

/* Advance state silently (no print). */
static void silent_step(SessionState *s, GatewayConfig *cfg,
                        long now, Traffic tr, Stats *stats)
{
    update_learning(s, tr.pkt_rate, tr.pkt_size, now, cfg->learning_window_seconds);
    long age = now - s->start_time;
    AnomalyInputs a = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
    TxPatternInputs x = {tr.pkt_rate, tr.pkt_size};
    ERSResult ers = compute_ers(age, &a, &x, s, cfg);
    RiskDecision d = compute_decision(s->device_id, &ers, s, cfg);
    if (ers.ers > stats->peak_ers) stats->peak_ers = ers.ers;
    if (d.rekey_required) {
        stats->rekey_count++;
        if (stats->first_rekey_time < 0) stats->first_rekey_time = age;
    }
    stats->final_mode = (int)d.recommended_mode;
    s->last_crs_score = ers.ers;
    s->last_recommended_mode = (int)d.recommended_mode;
    s->rekey_required = d.rekey_required;
    s->last_scored = now;
}

static void print_summary(const char *name, const Stats *s)
{
    printf("\n  Summary — %s\n", name);
    printf("  Final mode   : %s\n", mode_label(s->final_mode));
    printf("  Peak ERS     : %.2f\n", s->peak_ers);
    printf("  Rekey events : %d\n", s->rekey_count);
    if (s->first_rekey_time >= 0)
        printf("  First rekey  : t=%ldm\n", s->first_rekey_time / 60);
    else
        printf("  First rekey  : none\n");
    printf("\n");
}

/* Scenario 1 — Normal quiet session (30 min, TB1), printed every 5 minutes. */
static void scenario_1(void)
{
    printf("Scenario 1 — Normal quiet session (30 min, TB1)\n");
    printf("  Flat traffic: 100 pps, 500 B/pkt, zero errors/drops/retransmits\n\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s = make_session("device-quiet", TB1, 0.0f, 0L);
    Stats stats; stats_init(&stats);
    Traffic tr = {100.0f, 500.0f, 0.0f, 0.0f, 0.0f};

    for (long dt = 0; dt <= 1800; dt += STEP) {
        long now = SIM_BASE + dt;
        if (dt % 300 == 0)
            sim_step(&s, &cfg, now, tr, &stats);
        else
            silent_step(&s, &cfg, now, tr, &stats);
    }
    print_summary("Scenario 1", &stats);
}

/* Scenario 2 — Mid-session DoS spike (20 min, TB2), printed every minute. */
static void scenario_2(void)
{
    printf("Scenario 2 — Mid-session DoS spike (20 min, TB2)\n");
    printf("  Normal 0–10 min, then: rate=800 pps, err=0.15, drop=0.10, retx=0.20\n\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s = make_session("device-dos", TB2, 0.0f, 0L);
    Stats stats; stats_init(&stats);

    for (long dt = 0; dt <= 1200; dt += STEP) {
        Traffic tr = (dt < 600)
            ? (Traffic){100.0f, 500.0f, 0.00f, 0.00f, 0.00f}
            : (Traffic){800.0f, 500.0f, 0.15f, 0.10f, 0.20f};
        sim_step(&s, &cfg, SIM_BASE + dt, tr, &stats);
    }
    print_summary("Scenario 2", &stats);
}

/* Scenario 3 — Session-start attack, no prior profile (15 min, TB2), printed every minute. */
static void scenario_3(void)
{
    printf("Scenario 3 — Session-start attack, no profile (15 min, TB2)\n");
    printf("  Attack from t=0: rate=1000 pps, err=0.15, drop=0.10, retx=0.20\n");
    printf("  tx score stays 0 — learning window learns the attack as baseline\n\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s = make_session("device-noprof", TB2, 0.0f, SIM_BASE - 1L);
    Stats stats; stats_init(&stats);
    Traffic tr = {1000.0f, 1000.0f, 0.15f, 0.10f, 0.20f};

    for (long dt = 0; dt <= 900; dt += STEP)
        sim_step(&s, &cfg, SIM_BASE + dt, tr, &stats);

    print_summary("Scenario 3", &stats);
}

/* Scenario 4 — Gradual escalation (30 min, TB2), printed every 2 minutes. */
static void scenario_4(void)
{
    printf("Scenario 4 — Gradual escalation (30 min, TB2)\n");
    printf("  0–5 min: normal (learning window)\n");
    printf("  5–25 min: error/drop/retx and packet rate ramp linearly to 2x max\n\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s = make_session("device-gradual", TB2, 0.0f, 0L);
    Stats stats; stats_init(&stats);

    for (long dt = 0; dt <= 1800; dt += STEP) {
        Traffic tr;
        if (dt < 300) {
            tr = (Traffic){100.0f, 500.0f, 0.0f, 0.0f, 0.0f};
        } else {
            float f = (float)(dt - 300) / 1200.0f;
            if (f > 1.0f) f = 1.0f;
            tr.pkt_rate = 100.0f + 150.0f * f;
            tr.pkt_size = 500.0f;
            tr.error_rate = 0.10f * f;
            tr.drop_rate = 0.10f * f;
            tr.retransmit_rate = 0.20f * f;
        }
        if (dt % 120 == 0)
            sim_step(&s, &cfg, SIM_BASE + dt, tr, &stats);
        else
            silent_step(&s, &cfg, SIM_BASE + dt, tr, &stats);
    }
    print_summary("Scenario 4", &stats);
}

int main(void)
{
    printf("Risk Engine — Synthetic Scenario Runner\n");
    printf("Config: w_age=0.25  w_anomaly=0.40  w_tx=0.35\n");
    printf("        classical<=40  pq<=70  |  rekey_delta=15  rekey_abs=70\n");
    printf("        learning_window=300s   |  TB2_weight=1.3x\n\n");
    printf("%-60s\n\n", "============================================================");

    scenario_1();
    scenario_2();
    scenario_3();
    scenario_4();

    printf("=== All scenarios complete ===\n");
    return 0;
}
