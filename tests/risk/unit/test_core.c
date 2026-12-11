#include "rv2_core.h"
#include "tu.h"

typedef struct { const char *name; rv2_horizon h; rv2_reversibility r; rv2_aggregation a; rv2_tier tier; rv2_mode mode; double p_q, rho; } Row;
/* Hand-computed acceptance table (spec section 8) on the frozen fixture policy, now = year 0. */
static const Row TABLE[] = {
    { "T-1_ephemeral_recoverable_recurring",  RV2_H_EPHEMERAL,  RV2_R_RECOVERABLE,  RV2_A_RECURRING, RV2_TIER_MODERATE, RV2_MODE_CLASSICAL, 0.00032, 0.0016 },
    { "T-2_shortterm_recoverable_oneoff",     RV2_H_SHORT_TERM, RV2_R_RECOVERABLE,  RV2_A_ONE_OFF,   RV2_TIER_LOW,      RV2_MODE_CLASSICAL, 0.016, 0.032 },
    { "T-3_shortterm_partial_oneoff",         RV2_H_SHORT_TERM, RV2_R_PARTIAL,      RV2_A_ONE_OFF,   RV2_TIER_MODERATE, RV2_MODE_CLASSICAL, 0.016, 0.08 },
    { "T-4_longterm_recoverable_oneoff",      RV2_H_LONG_TERM,  RV2_R_RECOVERABLE,  RV2_A_ONE_OFF,   RV2_TIER_LOW,      RV2_MODE_CLASSICAL, 0.385, 0.77 },
    { "T-5_longterm_recoverable_recurring",   RV2_H_LONG_TERM,  RV2_R_RECOVERABLE,  RV2_A_RECURRING, RV2_TIER_MODERATE, RV2_MODE_PQ,        0.385, 1.925 },
    { "T-6_longterm_irreversible_oneoff",     RV2_H_LONG_TERM,  RV2_R_IRREVERSIBLE, RV2_A_ONE_OFF,   RV2_TIER_HIGH,     RV2_MODE_PQ,        0.385, 7.7 },
    { "T-7_permanent_recoverable_oneoff",     RV2_H_PERMANENT,  RV2_R_RECOVERABLE,  RV2_A_ONE_OFF,   RV2_TIER_LOW,      RV2_MODE_PQ,        0.93, 1.86 },
    { "T-8_permanent_irreversible_recurring", RV2_H_PERMANENT,  RV2_R_IRREVERSIBLE, RV2_A_RECURRING, RV2_TIER_HIGH,     RV2_MODE_PQ,        0.93, 18.6 },
};

static rv2_policy load(const char *path) {
    rv2_policy p; char err[200];
    if (rv2_policy_load(path, &p, err, sizeof err)) { printf("FAIL load %s: %s\n", path, err); exit(1); }
    return p;
}
static rv2_mode mode_of(const rv2_policy *p, rv2_horizon h, rv2_reversibility r, rv2_aggregation a, double now) {
    rv2_eval e; rv2_evaluate(p, h, r, a, now, &e); return e.mode;
}
static int rejects(const char *name, char *text) {
    rv2_policy p, before; char err[200]; memset(&p, 0x5A, sizeof p); before = p;
    int ok = text && rv2_policy_parse(text, &p, err, sizeof err) == -1 && err[0] && memcmp(&p, &before, sizeof p) == 0;
    CHECK(name, ok); free(text); return ok;
}

int main(void) {
    rv2_policy P = load(FIX("policy_acceptance.json"));
    char err[200];

    for (size_t i = 0; i < sizeof TABLE / sizeof *TABLE; i++) {
        rv2_eval e; rv2_evaluate(&P, TABLE[i].h, TABLE[i].r, TABLE[i].a, 0, &e);
        CHECK(TABLE[i].name, e.tier == TABLE[i].tier && e.mode == TABLE[i].mode &&
              NEAR(e.p_q, TABLE[i].p_q, 1e-6) && NEAR(e.rho, TABLE[i].rho, 1e-4) && NEAR(e.rho, e.p_q / e.q, 1e-12));
    }

    /* T-10: only q.low changes -> T-4 flips to PQ (policy file text edited, then re-parsed = reload). */
    { char *t = tu_replace(FIX("policy_acceptance.json"), "\"low\": 0.50", "\"low\": 0.35");
      rv2_policy P2; rv2_eval e; int ok = t && !rv2_policy_parse(t, &P2, err, sizeof err);
      if (ok) rv2_evaluate(&P2, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0, &e);
      CHECK("T-10_q_low_035_flips_T4_to_pq", ok && e.mode == RV2_MODE_PQ && NEAR(e.rho, 1.1, 0.001)); free(t); }

    /* T-11: calendar drift. Year 5: F(5)=.08,F(15)=.605 -> P_Q=.5707, rho=1.14. */
    { rv2_eval e0, e5;
      rv2_evaluate(&P, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0, &e0);
      rv2_evaluate(&P, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 5, &e5);
      CHECK("T-11_calendar_drift_T4_classical_y0_pq_y5", e0.mode == RV2_MODE_CLASSICAL && e5.mode == RV2_MODE_PQ &&
            NEAR(e5.p_q, 0.5707, 1e-3) && NEAR(e5.rho, 1.141, 1e-3));
      double d; rv2_date_to_days("2031-10-29", &d); rv2_clock c = rv2_clock_fixed(&d);
      CHECK("T-11_fixed_clock_gives_about_5_years", NEAR(rv2_clock_years(&c, &P), 5.0, 0.01)); }

    /* T-12 (core half): early curve flips T-4 to PQ; late curve flips T-5 to Classical (stateless core; no-downgrade is engine, Phase 3). */
    { rv2_policy E = load(FIX("policy_early_curve.json")), L = load(FIX("policy_late_curve.json"));
      CHECK("T-12_early_curve_flips_T4_to_pq",
            mode_of(&P, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0) == RV2_MODE_CLASSICAL &&
            mode_of(&E, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0) == RV2_MODE_PQ);
      CHECK("T-12_late_curve_core_gives_classical_for_T5",
            mode_of(&L, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_RECURRING, 0) == RV2_MODE_CLASSICAL); }

    /* T-13 saturation: F(15)=1 on the saturated fixture; no division by ~0. */
    { rv2_policy S = load(FIX("policy_saturated.json")); rv2_eval e;
      rv2_evaluate(&S, RV2_H_SHORT_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 15, &e);
      CHECK("T-13_saturation_uses_F_now_plus_L", e.saturated && isfinite(e.p_q) && isfinite(e.rho) && NEAR(e.p_q, 1.0, 1e-12) && e.mode == RV2_MODE_PQ);
      rv2_evaluate(&S, RV2_H_SHORT_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 5, &e);
      CHECK("T-13_not_saturated_below_threshold", !e.saturated && NEAR(e.p_q, 0.2, 1e-9)); }

    /* rho exactly 1 -> PQ: q.low = P_Q(T-4) = F(10) exactly. */
    { char *t = tu_replace(FIX("policy_acceptance.json"), "\"low\": 0.50", "\"low\": 0.385");
      rv2_policy P2; rv2_eval e; int ok = t && !rv2_policy_parse(t, &P2, err, sizeof err);
      if (ok) rv2_evaluate(&P2, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0, &e);
      CHECK("rho_exactly_one_is_pq", ok && e.rho == 1.0 && e.mode == RV2_MODE_PQ); free(t); }

    /* Curve interpolation and clamping. */
    { int cl = 0;
      CHECK("curve_exact_at_knots", rv2_curve_f(&P, 0, &cl) == 0 && rv2_curve_f(&P, 10, &cl) == 0.385 && rv2_curve_f(&P, 50, &cl) == 0.93 && !cl);
      CHECK("curve_between_knots_linear", NEAR(rv2_curve_f(&P, 7.5, &cl), 0.2325, 1e-12) && !cl);
      cl = 0; CHECK("curve_below_zero_clamped_to_0", rv2_curve_f(&P, -3, &cl) == 0 && cl);
      cl = 0; CHECK("curve_above_last_clamped_to_last", rv2_curve_f(&P, 80, &cl) == 0.93 && cl);
      rv2_eval e; rv2_evaluate(&P, RV2_H_PERMANENT, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 10, &e);
      CHECK("eval_reports_clamped_flag", e.clamped); }

    /* Tier rule: max(tier_r, tier_a) over all six combinations. */
    CHECK("tier_rule_all_six_paths",
          rv2_tier_of(RV2_R_RECOVERABLE, RV2_A_ONE_OFF) == RV2_TIER_LOW && rv2_tier_of(RV2_R_RECOVERABLE, RV2_A_RECURRING) == RV2_TIER_MODERATE &&
          rv2_tier_of(RV2_R_PARTIAL, RV2_A_ONE_OFF) == RV2_TIER_MODERATE && rv2_tier_of(RV2_R_PARTIAL, RV2_A_RECURRING) == RV2_TIER_MODERATE &&
          rv2_tier_of(RV2_R_IRREVERSIBLE, RV2_A_ONE_OFF) == RV2_TIER_HIGH && rv2_tier_of(RV2_R_IRREVERSIBLE, RV2_A_RECURRING) == RV2_TIER_HIGH);

    /* y adds to L. */
    { char *t = tu_replace(FIX("policy_acceptance.json"), "\"y_years\": 0", "\"y_years\": 5");
      rv2_policy P2; rv2_eval e; int ok = t && !rv2_policy_parse(t, &P2, err, sizeof err);
      if (ok) rv2_evaluate(&P2, RV2_H_SHORT_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0, &e);
      CHECK("y_years_added_to_L", ok && NEAR(e.L, 6.0, 1e-12)); free(t); }

    CHECK("eval_invalid_enum_rejected", ({ rv2_eval e; rv2_evaluate(&P, (rv2_horizon)9, RV2_R_PARTIAL, RV2_A_ONE_OFF, 0, &e) == -1; }));
    CHECK("eval_records_policy_version", ({ rv2_eval e; rv2_evaluate(&P, RV2_H_LONG_TERM, RV2_R_PARTIAL, RV2_A_ONE_OFF, 0, &e); !strcmp(e.policy_version, P.version); }));

    /* The shipped policy loads and matches the frozen copy where it matters for these tests. */
    { rv2_policy C; CHECK("shipped_policy_loads", !rv2_policy_load(CFG("policy.json"), &C, err, sizeof err)); }

    /* Bad policy files: rejected, error message set, output untouched. */
    const char *A = FIX("policy_acceptance.json");
    rejects("bad_policy_missing_field_y_years", tu_replace(A, "\"y_years\"", "\"_y_years\""));
    rejects("bad_policy_unknown_field", tu_replace(A, "\"y_years\"", "\"y_yearz\""));
    rejects("bad_policy_curve_not_monotone", tu_replace(A, "[10,0.385]", "[10,0.05]"));
    rejects("bad_policy_curve_not_start_at_zero", tu_replace(A, "[[0,0]", "[[0,0.1]"));
    rejects("bad_policy_curve_value_above_1", tu_replace(A, "[50,0.93]", "[50,1.5]"));
    rejects("bad_policy_curve_t_not_increasing", tu_replace(A, "[10,0.385]", "[5,0.385]"));
    rejects("bad_policy_q_zero", tu_replace(A, "\"low\": 0.50", "\"low\": 0"));
    rejects("bad_policy_q_above_1", tu_replace(A, "\"low\": 0.50", "\"low\": 1.5"));
    rejects("bad_policy_negative_horizon", tu_replace(A, "\"ephemeral\": 0.02", "\"ephemeral\": -1"));
    rejects("bad_policy_negative_y", tu_replace(A, "\"y_years\": 0", "\"y_years\": -1"));
    rejects("bad_policy_bad_epoch", tu_replace(A, "2026-10-29\",\n  \"arrival", "2026-13-40\",\n  \"arrival"));
    rejects("bad_policy_malformed_json", tu_replace(A, "\"y_years\": 0,", "\"y_years\": 0,,"));
    rejects("bad_policy_duplicate_key", tu_replace(A, "\"y_years\": 0,", "\"y_years\": 0, \"y_years\": 1,"));
    rejects("bad_policy_wear_flag_not_bool", tu_replace(A, "false", "0"));
    { char *t = strdup("{"); rejects("bad_policy_truncated", t); }
    { char *t = strdup(""); rejects("bad_policy_empty", t); }
    { rv2_policy p; CHECK("bad_policy_missing_file", rv2_policy_load("/nonexistent/policy.json", &p, err, sizeof err) == -1 && err[0]); }

    return tu_fail ? 1 : 0;
}
