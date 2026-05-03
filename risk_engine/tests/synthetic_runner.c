/*
 * synthetic_runner.c — End-to-end scenario simulation for the Risk Engine.
 *
 * Not a pass/fail test. Prints a timestamped trace of five scenarios to let
 * you visually verify that the scoring and decision math behaves sensibly
 * before real network data is wired in.
 *
 * Scenarios
 *   1. Normal quiet session — score rises slowly, stays CLASSICAL
 *   2. Mid-session DoS spike — score jumps to HYBRID, rekey triggered
 *   3. Session-start attack, no prior profile — anomaly fires, tx_pattern=0 during lw
 *   4. Session-start attack, with prior profile — both anomaly AND tx_pattern fire
 *   5. Gradual escalation — CLASSICAL → PQ → HYBRID over ~25 minutes
 *
 * Simulation time uses a base offset (SIM_BASE) so that unix-time values
 * are always > 0. This ensures re_last_scored is non-zero after the first
 * step, which allows rekey triggers to fire correctly from step 2 onward.
 */

#include <stdio.h>
#include <string.h>
#include <math.h>

#include "risk_decision.h"

void risk_config_set_defaults(GatewayConfig *config);

/* ── Constants ───────────────────────────────────────────────────────────── */
#define SIM_BASE     1000000L   /* base unix-time offset for simulation */
#define STEP         60L        /* seconds per simulation step */

/* ── Traffic snapshot for one step ──────────────────────────────────────── */
typedef struct {
    float pkt_rate;
    float pkt_size;
    float error_rate;
    float drop_rate;
    float retransmit_rate;
} Traffic;

/* ── Per-scenario statistics ─────────────────────────────────────────────── */
typedef struct {
    float peak_ers;
    int   rekey_count;
    long  first_rekey_time;   /* age in seconds, -1 if never triggered */
    int   final_mode;
} Stats;

static void stats_init(Stats *s)
{
    s->peak_ers         = 0.0f;
    s->rekey_count      = 0;
    s->first_rekey_time = -1L;
    s->final_mode       = CRYPTO_MODE_CLASSICAL;
}

/* ── Helpers ─────────────────────────────────────────────────────────────── */

static const char *mode_label(int mode)
{
    switch (mode) {
        case CRYPTO_MODE_CLASSICAL: return "CLASSICAL";
        case CRYPTO_MODE_PQ:        return "PQ       ";
        case CRYPTO_MODE_HYBRID:    return "HYBRID   ";
        default:                    return "?        ";
    }
}

static GatewayConfig sim_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    cfg.available_modes[0]    = CRYPTO_MODE_CLASSICAL;
    cfg.available_modes[1]    = CRYPTO_MODE_PQ;
    cfg.available_modes[2]    = CRYPTO_MODE_HYBRID;
    cfg.available_modes_count = 3;
    return cfg;
}

/* Build a session context.
 * prior_score / prior_scored: set both non-zero to simulate a device that
 * has already been through one scoring cycle (enables rekey triggers from
 * the very first step of the new session). */
static SessionState make_session(const char *dev_id, BoundaryID boundary,
                                   float prior_score, long prior_scored)
{
    SessionState s;
    memset(&s, 0, sizeof(s));
    strncpy(s.device_id, dev_id, sizeof(s.device_id) - 1);
    s.boundary_id    = (int)boundary;
    s.start_time     = SIM_BASE;
    s.last_crs_score = prior_score;
    s.last_scored    = prior_scored;
    s.active         = 1;
    return s;
}

/* Update the intra-session learning window accumulators. */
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
            s->baseline_packet_rate     = s->learning_rate_sum
                                             / (float)s->learning_sample_count;
            s->baseline_packet_size_avg = s->learning_size_sum
                                             / (float)s->learning_sample_count;
        }
        printf("  [learning window closed — baseline: %.0f pps, %.0f B/pkt]\n",
               s->baseline_packet_rate, s->baseline_packet_size_avg);
    }
}

/* Run one simulation step; update session state; accumulate stats. */
static void sim_step(SessionState *s, DeviceProfile *profile,
                     GatewayConfig *cfg, long now, Traffic t, Stats *stats)
{
    long age = now - s->start_time;

    update_learning(s, t.pkt_rate, t.pkt_size, now, cfg->learning_window_seconds);

    AnomalyInputs  anomaly = {t.error_rate, t.drop_rate, t.retransmit_rate};
    TxPatternInputs tx     = {t.pkt_rate, t.pkt_size};

    ERSResult    ers = compute_ers(age, &anomaly, &tx, profile, s, cfg);
    RiskDecision d   = compute_decision(s->device_id, &ers, s, cfg);

    /* Accumulate stats */
    if (ers.ers > stats->peak_ers) stats->peak_ers = ers.ers;
    if (d.rekey_required) {
        stats->rekey_count++;
        if (stats->first_rekey_time < 0) stats->first_rekey_time = age;
    }
    stats->final_mode = (int)d.recommended_mode;

    /* Print row */
    printf("  t=%3ldm %s | age=%5.1f | anm=%5.1f | tx=%5.1f | ERS=%5.1f | %s | rekey=%d\n",
           age / 60,
           s->learning_window_complete ? "    " : "[lw]",
           ers.session_age_score,
           ers.anomaly_score,
           ers.tx_pattern_score,
           ers.ers,
           mode_label((int)d.recommended_mode),
           d.rekey_required);

    /* Advance session state — simulates what the scoring loop does */
    s->last_crs_score            = ers.ers;
    s->score_session_age         = ers.session_age_score;
    s->score_behavioral_anomaly  = ers.anomaly_score;
    s->score_tx_pattern          = ers.tx_pattern_score;
    s->last_recommended_mode          = (int)d.recommended_mode;
    s->rekey_required            = d.rekey_required;
    s->last_scored               = now;   /* always > 0 thanks to SIM_BASE */
}

static void print_summary(const char *name, const Stats *s)
{
    printf("\n  ── %s summary ──────────────────────\n", name);
    printf("  Final mode:     %s\n", mode_label(s->final_mode));
    printf("  Peak ERS:       %.1f\n", s->peak_ers);
    printf("  Rekey events:   %d\n",   s->rekey_count);
    if (s->first_rekey_time >= 0)
        printf("  First rekey at: t=%ldm\n", s->first_rekey_time / 60);
    else
        printf("  First rekey at: (none)\n");
}

static void print_header(void)
{
    printf("  %-8s %-4s | %-9s | %-9s | %-9s | %-9s | %-9s | %s\n",
           "time", "lw", "age_score", "anm_score", "tx_score",
           "ERS", "mode", "rekey");
    printf("  %s\n",
           "----------+--+-----------+-----------+-----------+-----------+-----------+------");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 1 — Normal quiet session (30 min, TB1)
 *
 * Flat traffic: 100 pps, 500 B/pkt, zero error/drop/retransmit.
 * Expected: score grows slowly with age only, stays in CLASSICAL throughout.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_1(void)
{
    printf("\n╔══ Scenario 1 — Normal quiet session (30 min, TB1) ══╗\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s   = make_session("device-quiet", TB1, 0.0f, 0L);
    Stats stats;
    stats_init(&stats);

    Traffic tr = {100.0f, 500.0f, 0.0f, 0.0f, 0.0f};

    for (long dt = 0; dt <= 1800; dt += 300) {   /* print every 5 minutes */
        /* advance simulation in 60 s steps but only print at 5 min marks */
        long end = dt + 300 > 1800 ? 1800 : dt + 300;
        for (long t = dt; t < end; t += STEP) {
            long now = SIM_BASE + t;
            update_learning(&s, tr.pkt_rate, tr.pkt_size, now,
                            cfg.learning_window_seconds);
            AnomalyInputs  a = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
            TxPatternInputs x = {tr.pkt_rate, tr.pkt_size};
            ERSResult    ers = compute_ers(now - s.start_time, &a, &x, NULL, &s, &cfg);
            RiskDecision d   = compute_decision(s.device_id, &ers, &s, &cfg);
            if (ers.ers > stats.peak_ers) stats.peak_ers = ers.ers;
            if (d.rekey_required) { stats.rekey_count++; if (stats.first_rekey_time < 0) stats.first_rekey_time = now - s.start_time; }
            stats.final_mode = (int)d.recommended_mode;
            s.last_crs_score = ers.ers; s.last_scored = now;
        }
        /* Print at this 5-minute mark */
        long now = SIM_BASE + (dt + 300 > 1800 ? 1800 : dt + 300);
        sim_step(&s, NULL, &cfg, now, tr, &stats);
    }

    print_summary("Scenario 1", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 2 — Mid-session DoS spike (20 min, TB2)
 *
 * Normal for first 10 minutes; at t=10m packet rate spikes to 800 pps and
 * error/drop/retransmit rates all exceed their max thresholds.
 * Expected: score jumps sharply into HYBRID, rekey triggered.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_2(void)
{
    printf("\n╔══ Scenario 2 — Mid-session DoS spike (20 min, TB2) ══╗\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s   = make_session("device-dos", TB2, 0.0f, 0L);
    Stats stats;
    stats_init(&stats);

    for (long dt = 0; dt <= 1200; dt += STEP) {
        Traffic tr = (dt < 600)
            ? (Traffic){100.0f, 500.0f,  0.00f, 0.00f, 0.00f}   /* normal */
            : (Traffic){800.0f, 500.0f,  0.15f, 0.10f, 0.20f};  /* attack */
        sim_step(&s, NULL, &cfg, SIM_BASE + dt, tr, &stats);
    }

    print_summary("Scenario 2", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 3 — Session-start attack, NO prior profile (15 min, TB2)
 *
 * High traffic and error rates from t=0. No DeviceProfile exists.
 * The learning window learns the attack pattern as the baseline, so
 * tx_pattern score stays 0 even after the window closes.
 *
 * Expected: anomaly score high from t=0 (mode → PQ or HYBRID via anomaly),
 *           tx_pattern score = 0 throughout (intentional — documented as
 *           known limitation of intra-session baseline).
 *
 * REVIEW LATER: this is the known weakness of intra-session baseline.
 * Without a cross-session profile, a session-start attack is only caught
 * by the anomaly score, not the tx_pattern score.
 * The profile store (next phase) addresses this by providing historical bounds.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_3(void)
{
    printf("\n╔══ Scenario 3 — Session-start attack, no profile (15 min, TB2) ══╗\n");
    printf("  NOTE: tx_pattern=0 throughout — learning window learns the attack as baseline.\n");
    print_header();

    GatewayConfig cfg = sim_config();
    /* Device has prior scoring context (non-zero re_last_scored) so that
     * a large delta from previous score triggers rekey on the first step. */
    SessionState s = make_session("device-noprof", TB2, 0.0f, SIM_BASE - 1L);
    Stats stats;
    stats_init(&stats);

    Traffic tr = {1000.0f, 1000.0f, 0.15f, 0.10f, 0.20f};

    for (long dt = 0; dt <= 900; dt += STEP)
        sim_step(&s, NULL, &cfg, SIM_BASE + dt, tr, &stats);

    print_summary("Scenario 3", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 4 — Session-start attack, WITH prior profile (15 min, TB2)
 *
 * Same attack as Scenario 3, but now a DeviceProfile with normal bounds
 * exists. The tx_pattern score immediately flags the anomalous rate.
 *
 * Expected: both anomaly AND tx_pattern contribute from t=0,
 *           ERS immediately in HYBRID range, rekey triggered.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_4(void)
{
    printf("\n╔══ Scenario 4 — Session-start attack, with profile (15 min, TB2) ══╗\n");
    printf("  Profile bounds: rate=[80,120] pps, size=[400,600] B/pkt\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s   = make_session("device-profile", TB2, 0.0f, SIM_BASE - 1L);

    DeviceProfile profile;
    memset(&profile, 0, sizeof(profile));
    strncpy(profile.device_id, "device-profile", sizeof(profile.device_id) - 1);
    profile.profile_established  = 1;
    profile.sessions_recorded    = 5;
    profile.packet_rate_upper    = 120.0f;
    profile.packet_rate_lower    = 80.0f;
    profile.packet_size_upper    = 600.0f;
    profile.packet_size_lower    = 400.0f;

    Stats stats;
    stats_init(&stats);

    Traffic tr = {1000.0f, 1000.0f, 0.15f, 0.10f, 0.20f};

    for (long dt = 0; dt <= 900; dt += STEP)
        sim_step(&s, &profile, &cfg, SIM_BASE + dt, tr, &stats);

    print_summary("Scenario 4", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 5 — Gradual escalation (30 min, TB2)
 *
 * Normal for the first 5 minutes (learning window). Then error, drop, and
 * retransmit rates linearly climb to 2× their max thresholds while packet
 * rate climbs from 100 to 250 pps over the next 20 minutes.
 *
 * Expected: mode transitions CLASSICAL → PQ → HYBRID over time; rekey
 * triggered when ERS first crosses the 70.0 absolute threshold.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_5(void)
{
    printf("\n╔══ Scenario 5 — Gradual escalation (30 min, TB2) ══╗\n");
    print_header();

    GatewayConfig cfg = sim_config();
    SessionState s   = make_session("device-gradual", TB2, 0.0f, 0L);
    Stats stats;
    stats_init(&stats);

    for (long dt = 0; dt <= 1800; dt += STEP) {
        Traffic tr;
        if (dt < 300) {
            /* Learning window: stable normal traffic */
            tr = (Traffic){100.0f, 500.0f, 0.0f, 0.0f, 0.0f};
        } else {
            /* Escalation phase: linearly increase over 20 min (dt=300 → 1500) */
            float frac = (float)(dt - 300) / 1200.0f;
            if (frac > 1.0f) frac = 1.0f;
            tr.pkt_rate        = 100.0f + 150.0f * frac;
            tr.pkt_size        = 500.0f;
            tr.error_rate      = 0.10f * frac;
            tr.drop_rate       = 0.10f * frac;
            tr.retransmit_rate = 0.20f * frac;
        }

        /* Only print every 2 minutes to keep output readable */
        if (dt % 120 == 0)
            sim_step(&s, NULL, &cfg, SIM_BASE + dt, tr, &stats);
        else {
            /* Advance state silently */
            long now = SIM_BASE + dt;
            update_learning(&s, tr.pkt_rate, tr.pkt_size, now, cfg.learning_window_seconds);
            AnomalyInputs  a = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
            TxPatternInputs x = {tr.pkt_rate, tr.pkt_size};
            ERSResult    ers = compute_ers(now - s.start_time, &a, &x, NULL, &s, &cfg);
            RiskDecision d   = compute_decision(s.device_id, &ers, &s, &cfg);
            if (ers.ers > stats.peak_ers) stats.peak_ers = ers.ers;
            if (d.rekey_required) { stats.rekey_count++; if (stats.first_rekey_time < 0) stats.first_rekey_time = now - s.start_time; }
            stats.final_mode = (int)d.recommended_mode;
            s.last_crs_score = ers.ers; s.last_scored = now;
            s.score_session_age = ers.session_age_score;
            s.score_behavioral_anomaly = ers.anomaly_score;
            s.score_tx_pattern = ers.tx_pattern_score;
        }
    }

    print_summary("Scenario 5", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Main
 * ════════════════════════════════════════════════════════════════════════ */
int main(void)
{
    printf("Risk Engine — Synthetic Scenario Runner\n");
    printf("Config: w_age=0.25 w_anomaly=0.40 w_tx=0.35 | "
           "thresholds: classical≤40 pq≤70 hybrid>70 | "
           "rekey_delta=15 rekey_abs=70\n");

    scenario_1();
    scenario_2();
    scenario_3();
    scenario_4();
    scenario_5();

    printf("\n=== All scenarios complete ===\n");
    return 0;
}
