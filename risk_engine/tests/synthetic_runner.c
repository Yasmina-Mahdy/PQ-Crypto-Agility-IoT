/*
 * synthetic_runner.c — Verbose scenario trace for the Risk Engine.
 *
 * Each time step prints every intermediate value used to compute the final
 * score so you can follow the math by hand:
 *
 *   Traffic inputs
 *   [1] Session Age  — raw age → exponential formula → score
 *   [2] Behavioral Anomaly — per-rate normalisation → weighted sum
 *   [3] Transmission Pattern — baseline/learning state → deviation → score
 *   [4] Boundary weight
 *   ERS formula with all terms expanded
 *   Decision logic with threshold comparisons
 *   Rekey delta and absolute-crossing checks
 */

#include <stdio.h>
#include <string.h>
#include <math.h>

#include "risk_decision.h"

void risk_config_set_defaults(GatewayConfig *config);

/* ── Simulation constants ────────────────────────────────────────────────── */
#define SIM_BASE 1000000L
#define STEP     60L

/* ── Score constants — must match values in risk_scores.c ───────────────── */
#define ERR_MAX    0.05f
#define DROP_MAX   0.05f
#define RETX_MAX   0.10f
#define W_ERR      0.30f
#define W_DROP     0.30f
#define W_RETX     0.40f
#define W_RATE_DEV 0.60f
#define W_SIZE_DEV 0.40f
#define LW_TOL     0.50f   /* ±50 % tolerance on intra-session baseline */
#define AGE_SCALE  3600.0f

/* ── Types ───────────────────────────────────────────────────────────────── */
typedef struct {
    float pkt_rate, pkt_size;
    float error_rate, drop_rate, retransmit_rate;
} Traffic;

typedef struct {
    float peak_ers;
    int   rekey_count;
    long  first_rekey_time;
    int   final_mode;
} Stats;

/* ── Helpers ─────────────────────────────────────────────────────────────── */

static float clamp100(float v) { return v < 0.0f ? 0.0f : v > 100.0f ? 100.0f : v; }
static float clamp1  (float v) { return v < 0.0f ? 0.0f : v >   1.0f ?   1.0f : v; }

static void stats_init(Stats *s)
{
    s->peak_ers = 0.0f; s->rekey_count = 0;
    s->first_rekey_time = -1L; s->final_mode = CRYPTO_MODE_CLASSICAL;
}

static const char *mode_label(int m)
{
    switch (m) {
        case CRYPTO_MODE_CLASSICAL: return "CLASSICAL";
        case CRYPTO_MODE_PQ:        return "PQ";
        case CRYPTO_MODE_HYBRID:    return "HYBRID";
        default:                    return "?";
    }
}

static GatewayConfig sim_config(void)
{
    GatewayConfig cfg;
    risk_config_set_defaults(&cfg);
    cfg.available_modes[0] = CRYPTO_MODE_CLASSICAL;
    cfg.available_modes[1] = CRYPTO_MODE_PQ;
    cfg.available_modes[2] = CRYPTO_MODE_HYBRID;
    cfg.available_modes_count = 3;
    return cfg;
}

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

/* Update intra-session learning window and print when it closes. */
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
    }
}

/* ── Verbose step ────────────────────────────────────────────────────────── */

static void verbose_step(SessionState *s, GatewayConfig *cfg,
                         long now, Traffic tr, Stats *stats)
{
    long age           = now - s->start_time;
    int  was_learning  = !s->learning_window_complete;

    update_learning(s, tr.pkt_rate, tr.pkt_size, now, cfg->learning_window_seconds);
    int just_closed = was_learning && s->learning_window_complete;

    AnomalyInputs   anomaly = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
    TxPatternInputs tx      = {tr.pkt_rate, tr.pkt_size};

    ERSResult    ers = compute_ers(age, &anomaly, &tx, s, cfg);
    RiskDecision d   = compute_decision(s->device_id, &ers, s, cfg);

    /* Stats */
    if (ers.ers > stats->peak_ers) stats->peak_ers = ers.ers;
    if (d.rekey_required) {
        stats->rekey_count++;
        if (stats->first_rekey_time < 0) stats->first_rekey_time = age;
    }
    stats->final_mode = (int)d.recommended_mode;

    /* ── Header ── */
    printf("  --- t=%ldm  age=%lds  %s  lw=%s%s\n",
           age / 60, age,
           s->boundary_id == (int)TB2 ? "TB2" : "TB1",
           s->learning_window_complete ? "complete" : "open",
           just_closed ? "  <<< WINDOW JUST CLOSED" : "");

    /* ── Traffic inputs ── */
    printf("  Traffic:  rate=%.0f pps | size=%.0f B/pkt"
           " | err=%.3f | drop=%.3f | retx=%.3f\n",
           tr.pkt_rate, tr.pkt_size,
           tr.error_rate, tr.drop_rate, tr.retransmit_rate);

    /* ── [1] Session Age ── */
    printf("\n  [1] Session Age\n");
    printf("      age=%lds  →  100 * (1 - exp(-%ld/%.0f)) = %.2f\n",
           age, age, AGE_SCALE, ers.session_age_score);

    /* ── [2] Behavioral Anomaly ── */
    printf("\n  [2] Behavioral Anomaly  (max: err=%.2f, drop=%.2f, retx=%.2f)\n",
           ERR_MAX, DROP_MAX, RETX_MAX);
    {
        float er = clamp1(tr.error_rate  / ERR_MAX);
        float dr = clamp1(tr.drop_rate   / DROP_MAX);
        float rr = clamp1(tr.retransmit_rate / RETX_MAX);
        printf("      err:  %.3f / %.3f = %.2f  →  clamp→%.2f  *  w=%.2f  =  %5.1f\n",
               tr.error_rate,      ERR_MAX,  tr.error_rate  / ERR_MAX,  er, W_ERR,  er * W_ERR  * 100.0f);
        printf("      drop: %.3f / %.3f = %.2f  →  clamp→%.2f  *  w=%.2f  =  %5.1f\n",
               tr.drop_rate,       DROP_MAX, tr.drop_rate   / DROP_MAX, dr, W_DROP, dr * W_DROP * 100.0f);
        printf("      retx: %.3f / %.3f = %.2f  →  clamp→%.2f  *  w=%.2f  =  %5.1f\n",
               tr.retransmit_rate, RETX_MAX, tr.retransmit_rate/RETX_MAX,rr,W_RETX,rr * W_RETX * 100.0f);
        printf("      anomaly_score = %.1f\n", ers.anomaly_score);
    }

    /* ── [3] Transmission Pattern ── */
    printf("\n  [3] Transmission Pattern\n");
    if (!s->learning_window_complete) {
        int n = s->learning_sample_count;
        printf("      learning window open (%d sample%s so far", n, n == 1 ? "" : "s");
        if (n > 0)
            printf(", running avg: %.1f pps, %.1f B/pkt",
                   s->learning_rate_sum / n, s->learning_size_sum / n);
        printf(")\n");
        printf("      score = 0.0  (no baseline yet — not penalising)\n");
    } else {
        float ru = s->baseline_packet_rate     * (1.0f + LW_TOL);
        float su = s->baseline_packet_size_avg * (1.0f + LW_TOL);
        printf("      baseline: %.1f pps, %.1f B/pkt"
               "  (±%.0f%% → upper: %.1f pps, %.1f B/pkt)\n",
               s->baseline_packet_rate, s->baseline_packet_size_avg,
               LW_TOL * 100.0f, ru, su);

        float rd = (tr.pkt_rate > ru && ru > 0.0f)
                   ? clamp100((tr.pkt_rate - ru) / ru * 100.0f) : 0.0f;
        float sd = (tr.pkt_size > su && su > 0.0f)
                   ? clamp100((tr.pkt_size - su) / su * 100.0f) : 0.0f;

        if (tr.pkt_rate > ru)
            printf("      rate: %.1f > %.1f → dev=(%.1f-%.1f)/%.1f*100=%.1f → clamp=%.1f"
                   " * %.2f = %.1f\n",
                   tr.pkt_rate, ru, tr.pkt_rate, ru, ru,
                   (tr.pkt_rate - ru) / ru * 100.0f, rd, W_RATE_DEV, rd * W_RATE_DEV);
        else
            printf("      rate: %.1f <= %.1f → dev=0.0 * %.2f = 0.0\n",
                   tr.pkt_rate, ru, W_RATE_DEV);

        if (tr.pkt_size > su)
            printf("      size: %.1f > %.1f → dev=(%.1f-%.1f)/%.1f*100=%.1f → clamp=%.1f"
                   " * %.2f = %.1f\n",
                   tr.pkt_size, su, tr.pkt_size, su, su,
                   (tr.pkt_size - su) / su * 100.0f, sd, W_SIZE_DEV, sd * W_SIZE_DEV);
        else
            printf("      size: %.1f <= %.1f → dev=0.0 * %.2f = 0.0\n",
                   tr.pkt_size, su, W_SIZE_DEV);

        printf("      tx_score = %.1f\n", ers.tx_pattern_score);
    }

    /* ── [4] Boundary ── */
    printf("\n  [4] Boundary: %s  →  weight = %.2f\n",
           s->boundary_id == (int)TB2 ? "TB2" : "TB1", ers.boundary_weight);

    /* ── ERS formula ── */
    float a_term  = cfg->w_session_age * ers.session_age_score;
    float b_term  = cfg->w_anomaly     * ers.anomaly_score;
    float c_term  = cfg->w_tx_pattern  * ers.tx_pattern_score;
    float weighted = a_term + b_term + c_term;
    printf("\n  ERS = (%.2f*%.2f + %.2f*%.2f + %.2f*%.2f) * %.2f\n",
           cfg->w_session_age, ers.session_age_score,
           cfg->w_anomaly,     ers.anomaly_score,
           cfg->w_tx_pattern,  ers.tx_pattern_score,
           ers.boundary_weight);
    printf("      = (%.2f + %.2f + %.2f) * %.2f = %.2f * %.2f = %.2f\n",
           a_term, b_term, c_term,
           ers.boundary_weight, weighted, ers.boundary_weight, ers.ers);

    /* ── Mode decision ── */
    printf("\n  Mode:  ERS=%.2f ", ers.ers);
    if (ers.ers <= cfg->threshold_classical)
        printf("<= classical_threshold=%.0f  ->  CLASSICAL\n", cfg->threshold_classical);
    else if (ers.ers <= cfg->threshold_pq)
        printf("> %.0f, <= pq_threshold=%.0f  ->  PQ\n",
               cfg->threshold_classical, cfg->threshold_pq);
    else
        printf("> pq_threshold=%.0f  ->  HYBRID\n", cfg->threshold_pq);

    /* ── Rekey logic ── */
    float last  = s->last_crs_score;
    float delta = ers.ers - last;
    int has_prior = (s->last_scored > 0);

    printf("  Rekey: ");
    if (!has_prior) {
        printf("(first cycle — triggers skipped)\n");
    } else {
        int dt_fire = (delta >= cfg->rekey_delta_threshold);
        int cx_fire = (ers.ers >= cfg->rekey_absolute_threshold)
                   && (last     <  cfg->rekey_absolute_threshold);
        printf("delta=%.2f-%.2f=%.2f %s %.0f -> %s",
               ers.ers, last, delta,
               dt_fire ? ">=" : "<",
               cfg->rekey_delta_threshold,
               dt_fire ? "DELTA TRIGGER" : "no delta");
        if (cx_fire)
            printf("  |  crossing: %.2f>=%.0f and last=%.2f<%.0f -> CROSSING",
                   ers.ers, cfg->rekey_absolute_threshold,
                   last,    cfg->rekey_absolute_threshold);
        printf("\n");
    }

    /* ── Summary line ── */
    printf("\n  >>> %-9s | ERS=%6.2f | rekey=%d\n",
           mode_label((int)d.recommended_mode), ers.ers, d.rekey_required);
    printf("  %s\n", "------------------------------------------------------------");

    /* Advance state */
    s->last_crs_score            = ers.ers;
    s->score_session_age         = ers.session_age_score;
    s->score_behavioral_anomaly  = ers.anomaly_score;
    s->score_tx_pattern          = ers.tx_pattern_score;
    s->last_recommended_mode     = (int)d.recommended_mode;
    s->rekey_required            = d.rekey_required;
    s->last_scored               = now;
}

/* Silent advance (does not print, just keeps state current). */
static void silent_step(SessionState *s, GatewayConfig *cfg,
                        long now, Traffic tr, Stats *stats)
{
    update_learning(s, tr.pkt_rate, tr.pkt_size, now, cfg->learning_window_seconds);
    long age = now - s->start_time;
    AnomalyInputs   a = {tr.error_rate, tr.drop_rate, tr.retransmit_rate};
    TxPatternInputs x = {tr.pkt_rate, tr.pkt_size};
    ERSResult    ers = compute_ers(age, &a, &x, s, cfg);
    RiskDecision d   = compute_decision(s->device_id, &ers, s, cfg);
    if (ers.ers > stats->peak_ers) stats->peak_ers = ers.ers;
    if (d.rekey_required) {
        stats->rekey_count++;
        if (stats->first_rekey_time < 0) stats->first_rekey_time = age;
    }
    stats->final_mode        = (int)d.recommended_mode;
    s->last_crs_score        = ers.ers;
    s->score_session_age     = ers.session_age_score;
    s->score_behavioral_anomaly = ers.anomaly_score;
    s->score_tx_pattern      = ers.tx_pattern_score;
    s->last_recommended_mode = (int)d.recommended_mode;
    s->rekey_required        = d.rekey_required;
    s->last_scored           = now;
}

static void print_summary(const char *name, const Stats *s)
{
    printf("\n  === %s summary ===\n", name);
    printf("  Final mode:     %s\n", mode_label(s->final_mode));
    printf("  Peak ERS:       %.2f\n", s->peak_ers);
    printf("  Rekey events:   %d\n",   s->rekey_count);
    if (s->first_rekey_time >= 0)
        printf("  First rekey at: t=%ldm\n", s->first_rekey_time / 60);
    else
        printf("  First rekey at: (none)\n");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 1 — Normal quiet session (30 min, TB1)
 * Printed every 5 min — nothing interesting between samples.
 * Expected: only session age drives score, stays CLASSICAL.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_1(void)
{
    printf("\n\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Scenario 1 — Normal quiet session (30 min, TB1)    ║\n");
    printf("║  Traffic: 100 pps, 500 B/pkt, zero errors/drops     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    GatewayConfig cfg = sim_config();
    SessionState  s   = make_session("quiet-device", TB1, 0.0f, 0L);
    Stats stats;  stats_init(&stats);

    Traffic tr = {100.0f, 500.0f, 0.0f, 0.0f, 0.0f};

    for (long dt = 0; dt <= 1800; dt += STEP) {
        long now = SIM_BASE + dt;
        if (dt % 300 == 0)                          /* print every 5 min */
            verbose_step(&s, &cfg, now, tr, &stats);
        else
            silent_step (&s, &cfg, now, tr, &stats);
    }
    print_summary("Scenario 1", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 2 — Mid-session DoS spike (20 min, TB2)
 * Printed every minute; spike injected at t=10min.
 * Expected: sharp ERS jump at t=10m, HYBRID, rekey triggered.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_2(void)
{
    printf("\n\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Scenario 2 — Mid-session DoS spike (20 min, TB2)   ║\n");
    printf("║  Normal 0-10m, then: rate=800 pps, err/drop/retx    ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    GatewayConfig cfg = sim_config();
    SessionState  s   = make_session("dos-device", TB2, 0.0f, 0L);
    Stats stats;  stats_init(&stats);

    for (long dt = 0; dt <= 1200; dt += STEP) {
        Traffic tr = (dt < 600)
            ? (Traffic){100.0f, 500.0f, 0.00f, 0.00f, 0.00f}
            : (Traffic){800.0f, 500.0f, 0.15f, 0.10f, 0.20f};
        verbose_step(&s, &cfg, SIM_BASE + dt, tr, &stats);
    }
    print_summary("Scenario 2", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 3 — Session-start attack, no prior profile (15 min, TB2)
 * Full attack from t=0. Learning window learns attack as baseline.
 * REVIEW LATER: known limitation — tx_pattern cannot flag what it learned
 * as normal. Cross-session profile (next phase) fixes this.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_3(void)
{
    printf("\n\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Scenario 3 — Attack from t=0, no profile (TB2)     ║\n");
    printf("║  Rate=1000 pps, err=0.15, drop=0.10, retx=0.20      ║\n");
    printf("║  NOTE: lw learns the attack → tx_score stays 0      ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    GatewayConfig cfg = sim_config();
    SessionState  s   = make_session("attack-noprof", TB2, 0.0f, SIM_BASE - 1L);
    Stats stats;  stats_init(&stats);

    Traffic tr = {1000.0f, 1000.0f, 0.15f, 0.10f, 0.20f};
    for (long dt = 0; dt <= 900; dt += STEP)
        verbose_step(&s, &cfg, SIM_BASE + dt, tr, &stats);

    print_summary("Scenario 3", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Scenario 4 — Gradual escalation (30 min, TB2)
 * 5 min learning window then linear escalation of all anomaly signals.
 * Expected: CLASSICAL → PQ → HYBRID with one rekey at absolute threshold.
 * Printed every 2 min to keep output manageable while showing transitions.
 * ════════════════════════════════════════════════════════════════════════ */
static void scenario_4(void)
{
    printf("\n\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Scenario 4 — Gradual escalation (30 min, TB2)      ║\n");
    printf("║  0-5m: normal (lw).  5-25m: linear ramp to 2x max   ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    GatewayConfig cfg = sim_config();
    SessionState  s   = make_session("gradual-device", TB2, 0.0f, 0L);
    Stats stats;  stats_init(&stats);

    for (long dt = 0; dt <= 1800; dt += STEP) {
        Traffic tr;
        if (dt < 300) {
            tr = (Traffic){100.0f, 500.0f, 0.0f, 0.0f, 0.0f};
        } else {
            float f = (float)(dt - 300) / 1200.0f;
            if (f > 1.0f) f = 1.0f;
            tr.pkt_rate        = 100.0f + 150.0f * f;
            tr.pkt_size        = 500.0f;
            tr.error_rate      = 0.10f * f;
            tr.drop_rate       = 0.10f * f;
            tr.retransmit_rate = 0.20f * f;
        }
        if (dt % 120 == 0)
            verbose_step(&s, &cfg, SIM_BASE + dt, tr, &stats);
        else
            silent_step (&s, &cfg, SIM_BASE + dt, tr, &stats);
    }
    print_summary("Scenario 4", &stats);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Main
 * ════════════════════════════════════════════════════════════════════════ */
int main(void)
{
    printf("Risk Engine — Verbose Scenario Runner\n");
    printf("Config: w_age=0.25  w_anomaly=0.40  w_tx=0.35\n");
    printf("        threshold_classical=40  threshold_pq=70\n");
    printf("        rekey_delta=15  rekey_absolute=70\n");
    printf("        learning_window=300s  boundary_tb2=1.3x\n");

    scenario_1();
    scenario_2();
    scenario_3();
    scenario_4();

    printf("\n=== All scenarios complete ===\n");
    return 0;
}
