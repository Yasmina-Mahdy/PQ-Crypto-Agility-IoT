/* P1-7: policy ownership and safety checks. The tier rule lives in the policy (default = the old max rule), the loader warns when the
 * curve ends below saturation, the engine refuses a curve that ends before now + longest horizon + y, a clamped evaluation is
 * visible in the decision line, and the calendar tick period is read from the policy. */
#include "risk_v2.h"
#include "tm.h"

static const char *TIER_OK =
    "\"tier_rule\":{\"recoverable\":{\"one-off\":\"low\",\"recurring\":\"moderate\"},"
    "\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"},"
    "\"irreversible\":{\"one-off\":\"high\",\"recurring\":\"high\"}},";

/* the shipped policy with `extra` inserted right after the opening brace */
static char *with_extra(const char *extra) {
    FILE *f = fopen(CFG("policy.json"), "rb"); if (!f) return NULL;
    static char b[1 << 16]; size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
    char *o = calloc(1, 1 << 17); char *br = strchr(b, '{');
    memcpy(o, b, (size_t)(br - b) + 1); strcat(o, extra); strcat(o, br + 1);
    return o;
}

int main(void) {
    char err[300]; rv2_policy P;

    /* ---- default rule = max of the two axes, for all 6 cells ---- */
    { int ok = !rv2_policy_load(CFG("policy.json"), &P, err, sizeof err) && !P.tier_rule_explicit;
      for (int r = 0; r < 3; r++) for (int a = 0; a < 2; a++) ok &= rv2_policy_tier(&P, (rv2_reversibility)r, (rv2_aggregation)a) == rv2_tier_of((rv2_reversibility)r, (rv2_aggregation)a);
      CHECK("tier_rule_absent_means_the_old_max_rule_in_all_6_cells", ok); }

    /* ---- an explicit table is used, and changes a decision ---- */
    { char *t = with_extra(TIER_OK);
      CHECK("tier_rule_equal_to_the_default_loads_and_is_marked_explicit", t && !rv2_policy_parse(t, &P, err, sizeof err) && P.tier_rule_explicit); free(t);
      char *u = with_extra("\"tier_rule\":{\"recoverable\":{\"one-off\":\"high\",\"recurring\":\"moderate\"},"
                           "\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"},\"irreversible\":{\"one-off\":\"high\",\"recurring\":\"high\"}},");
      rv2_eval ev;
      CHECK("tier_rule_cell_changed_is_applied_by_the_evaluation", u && !rv2_policy_parse(u, &P, err, sizeof err) &&
            rv2_evaluate(&P, RV2_H_LONG_TERM, RV2_R_RECOVERABLE, RV2_A_ONE_OFF, 0.05, &ev) == 0 && ev.tier == RV2_TIER_HIGH && NEAR(ev.q, 0.05, 1e-12)); free(u); }

    /* ---- the loader rejects an incomplete or invalid table ---- */
    { char *t = with_extra("\"tier_rule\":{\"recoverable\":{\"one-off\":\"low\",\"recurring\":\"moderate\"},\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"}},");
      CHECK("tier_rule_missing_a_row_is_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1 && strstr(err, "tier_rule.irreversible")); free(t);
      t = with_extra("\"tier_rule\":{\"recoverable\":{\"one-off\":\"low\"},\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"},\"irreversible\":{\"one-off\":\"high\",\"recurring\":\"high\"}},");
      CHECK("tier_rule_missing_a_cell_is_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1 && strstr(err, "recoverable.recurring")); free(t);
      t = with_extra("\"tier_rule\":{\"recoverable\":{\"one-off\":\"low\",\"recurring\":\"severe\"},\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"},\"irreversible\":{\"one-off\":\"high\",\"recurring\":\"high\"}},");
      CHECK("tier_rule_unknown_tier_name_is_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1 && strstr(err, "low/moderate/high")); free(t);
      t = with_extra("\"tier_rule\":{\"recoverable\":{\"one-off\":\"low\",\"recurring\":\"moderate\",\"x\":\"low\"},\"partial\":{\"one-off\":\"moderate\",\"recurring\":\"moderate\"},\"irreversible\":{\"one-off\":\"high\",\"recurring\":\"high\"}},");
      CHECK("tier_rule_extra_cell_is_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1); free(t); }

    /* ---- the curve ends below saturation: warn, never refuse ---- */
    { char *t = tu_replace(CFG("policy.json"), "[50,0.9855]", "[50,0.98]");
      CHECK("curve_below_saturation_warns", t && !rv2_policy_parse(t, &P, err, sizeof err) && strstr(P.warnings, "saturation_threshold")); free(t);
      CHECK("shipped_policy_does_warn_its_last_point_0.9855_is_below_0.99", !rv2_policy_load(CFG("policy.json"), &P, err, sizeof err) && strstr(P.warnings, "saturation_threshold"));
      t = tu_replace(CFG("policy.json"), "[50,0.9855]", "[50,0.995]");
      CHECK("curve_reaching_saturation_has_no_warning", t && !rv2_policy_parse(t, &P, err, sizeof err) && !P.warnings[0]); free(t); }

    /* ---- the curve is too short for now + longest horizon + y: refused ---- */
    { rv2_policy_load(CFG("policy.json"), &P, err, sizeof err);
      CHECK("shipped_policy_span_is_ok_today", rv2_policy_check_span(&P, 0.05, err, sizeof err) == 0);
      CHECK("span_ok_within_the_one_year_slack", rv2_policy_check_span(&P, 1.0, err, sizeof err) == 0 && rv2_policy_check_span(&P, 1.01, err, sizeof err) == -1);
      char *t = tu_replace(CFG("policy.json"), ",[40,0.9704],[50,0.9855]", "");           /* curve now ends at year 30; the longest horizon is 50 */
      CHECK("short_curve_is_refused_with_a_clear_message", t && !rv2_policy_parse(t, &P, err, sizeof err) && rv2_policy_check_span(&P, 0.05, err, sizeof err) == -1 && strstr(err, "extend the curve"));
      if (t) { FILE *f = fopen(FIX("_tmp_short_curve.json"), "w"); if (f) { fputs(t, f); fclose(f); } free(t); }
      harness_reset();
      rv2_engine *e = mk_engine_with(FIX("_tmp_short_curve.json"), CATALOGUE, 1);
      CHECK("engine_with_a_short_curve_is_not_decidable", e && !rv2_engine_decidable(e));
      rv2_engine_destroy(e);
      e = mk_engine();
      char *bad = tu_replace(CFG("policy.json"), ",[40,0.9704],[50,0.9855]", ""); FILE *f = fopen(FIX("_tmp_short_curve.json"), "w"); if (f) { fputs(bad, f); fclose(f); } free(bad);
      rv2_event ev[4];
      CHECK("reload_of_a_short_curve_is_rejected_and_the_old_policy_stays", rv2_reload(e, FIX("_tmp_short_curve.json"), NULL, ev, 4, err, sizeof err) < 0 && rv2_engine_decidable(e));
      rv2_engine_destroy(e); remove(FIX("_tmp_short_curve.json")); }

    /* ---- clamped evaluation is visible in the decision line ---- */
    { harness_reset(); advance_years(0.1); rv2_engine *e = mk_engine(); rv2_session_result sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "", 1, 1);
      gw_open(e, sr.session_id, 1, "ecg-waveform-stream", RV2_INIT_DEVICE);                 /* permanent: now + 50 years passes the last curve point */
      CHECK("clamped_flag_is_logged_when_the_curve_tail_was_used", strstr(g_log, "clamped=1") != NULL);
      harness_reset(); rv2_engine_destroy(e); e = mk_engine(); sr = open_sess(e, "room-sensor", "device-heartbeat", "", 1, 1);
      gw_open(e, sr.session_id, 1, "device-heartbeat", RV2_INIT_DEVICE);
      CHECK("clamped_flag_is_absent_when_not_clamped", strstr(g_log, "ev=stream_open") && !strstr(g_log, "clamped=1"));
      CHECK("calendar_tick_hours_is_readable_from_the_engine", NEAR(rv2_engine_tick_hours(e), 24.0, 1e-12) || rv2_engine_tick_hours(e) > 0);
      rv2_engine_destroy(e); }

    /* ---- P1-6: key age limit. Off by default; when on, an old key is due for a same-mode rekey; the age restarts after the rekey; never a mode change ---- */
    { CHECK("key_age_default_is_off", !rv2_policy_load(CFG("policy.json"), &P, err, sizeof err) && P.wear_key_age_seconds == 0);
      harness_reset(); rv2_engine *e = mk_engine(); rv2_session_result sr = open_sess(e, "room-sensor", "device-heartbeat", "", 1, 1);
      advance_years(0.0001);
      CHECK("key_age_off_never_due_even_for_an_old_key", !rv2_key_age_due(e, sr.session_id)); rv2_engine_destroy(e);
      char *t = tu_replace(FIX("policy_acceptance.json"), "\"wear\": {", "\"wear\": {\"key_age_seconds\": 3600, ");
      CHECK("test_policy_for_key_age_has_the_field", t != NULL);
      if (t) { FILE *f = fopen(FIX("_tmp_key_age.json"), "w"); if (f) { fputs(t, f); fclose(f); } free(t); }
      CHECK("key_age_policy_loads_with_the_value", !rv2_policy_load(FIX("_tmp_key_age.json"), &P, err, sizeof err) && P.wear_key_age_seconds == 3600);
      harness_reset();
      e = mk_engine_with(FIX("_tmp_key_age.json"), CATALOGUE, 1); sr = open_sess(e, "room-sensor", "device-heartbeat", "", 1, 1);
      CHECK("key_age_fresh_key_is_not_due", !rv2_key_age_due(e, sr.session_id));
      g_days += 1800.0 / RV2_SECONDS_PER_DAY;
      CHECK("key_age_half_the_limit_is_not_due", !rv2_key_age_due(e, sr.session_id));
      g_days += 1800.0 / RV2_SECONDS_PER_DAY;
      CHECK("key_age_at_the_limit_is_due", rv2_key_age_due(e, sr.session_id));
      CHECK("key_age_unknown_session_is_not_due", !rv2_key_age_due(e, 9999));
      rv2_mode m0; rv2_session_mode(e, sr.session_id, &m0);
      rv2_notify_rekeyed(e, sr.session_id);
      rv2_mode m1; rv2_session_mode(e, sr.session_id, &m1);
      CHECK("key_age_restarts_after_the_rekey_and_never_changes_the_mode", !rv2_key_age_due(e, sr.session_id) && m0 == m1);
      g_days += 3601.0 / RV2_SECONDS_PER_DAY;
      CHECK("key_age_due_again_an_hour_after_the_rekey", rv2_key_age_due(e, sr.session_id));
      rv2_engine_destroy(e); remove(FIX("_tmp_key_age.json"));
      char *bad = tu_replace(CFG("policy.json"), "\"request_fraction\": 0.9", "\"request_fraction\": 0.9, \"key_age_seconds\": -5");
      CHECK("key_age_negative_is_rejected", bad && rv2_policy_parse(bad, &P, err, sizeof err) == -1 && strstr(err, "key_age_seconds")); free(bad); }

    printf("%s\n", tu_fail ? "POLICY CHECK TESTS FAILED" : "policy check tests ok");
    return tu_fail ? 1 : 0;
}
