/*
 * test_registry.c - checks every entry of the medical catalogue against the policy and the expected mode.
 */
#include "rv2_registry.h"
#include "rv2_json.h"
#include "tu.h"

#define CATALOGUE CFG("registry/medical_catalogue.json")
#define LIVE_POLICY CFG("policy.json")
static double TODAY;   /* injected date: 2026-10-29 */

static char *slurp(const char *path) { char *b; return rv2_read_file(path, &b, NULL) ? NULL : b; }
static rv2_registry load_ok(const char *path, int test_mode) {
    rv2_registry r; char err[300];
    if (rv2_registry_load(path, test_mode, TODAY, &r, err, sizeof err)) { printf("FAIL load %s: %s\n", path, err); exit(1); }
    return r;
}
/* Parse text expecting failure with a message containing `needle`. Takes ownership of text. */
static void rejects(const char *name, char *text, int test_mode, const char *needle) {
    rv2_registry r; char err[300] = "";
    int ok = text && rv2_registry_parse(text, test_mode, TODAY, &r, err, sizeof err) == -1 && strstr(err, needle);
    if (!ok) fprintf(stderr, "  [%s] err='%s'\n", name, err);
    CHECK(name, ok); free(text);
}

int main(void) {
    char err[300];
    rv2_date_to_days("2026-10-29", &TODAY);
    rv2_policy P; if (rv2_policy_load(LIVE_POLICY, &P, err, sizeof err)) { puts("FAIL live policy"); return 1; }
    rv2_policy FZ; rv2_policy_load(FIX("policy_acceptance.json"), &FZ, err, sizeof err);

    /* ---- Expected modes from expected_modes.json vs registry+live policy (rule 6) ---- */
    rv2_registry full = load_ok(FIX("registry_with_fixture.json"), 1);
    rv2_registry cat = load_ok(CATALOGUE, 0);
    char *ejson = slurp(FIX("../expected_modes.json")); rv2_jnode *exp = rv2_json_parse(ejson, err, sizeof err);
    int flipped = 0, missing = 0;
    for (size_t i = 0; i < full.n; i++) {
        const rv2_jnode *w = rv2_json_get(exp, full.e[i].stream_type); rv2_eval ev;
        if (!w || w->t != J_STR) { missing++; printf("  no expected mode for %s\n", full.e[i].stream_type); continue; }
        rv2_entry_eval(&P, &full.e[i], 0, &ev);
        if (strcmp(w->str, rv2_mode_name(ev.mode))) { flipped++; printf("  FLIPPED %s: expected %s, got %s (rho %.4g)\n", full.e[i].stream_type, w->str, rv2_mode_name(ev.mode), ev.rho); }
    }
    CHECK("catalogue_every_entry_has_expected_mode", missing == 0 && exp && exp->n == full.n);
    CHECK("catalogue_expected_modes_match_policy", flipped == 0);
    CHECK("catalogue_loads_in_deployed_mode_without_fixture", cat.n + 1 == full.n && !rv2_registry_find(&cat, "fixture-ephemeral-high"));

    /* ---- Coverage rules (spec 9.2), computed from files ---- */
    { int cell[RV2_H_COUNT][RV2_TIER_COUNT] = {{0}}; int allcells = 1, only_fixture_covers_eph_high = 1;
      for (size_t i = 0; i < full.n; i++) { rv2_tier t = rv2_tier_of(full.e[i].reversibility, full.e[i].aggregation); cell[full.e[i].horizon][t]++; }
      for (int h = 0; h < RV2_H_COUNT; h++) for (int t = 0; t < RV2_TIER_COUNT; t++) if (!cell[h][t]) allcells = 0;
      for (size_t i = 0; i < cat.n; i++) if (cat.e[i].horizon == RV2_H_EPHEMERAL && rv2_tier_of(cat.e[i].reversibility, cat.e[i].aggregation) == RV2_TIER_HIGH) only_fixture_covers_eph_high = 0;
      CHECK("COV-1_all_12_horizon_tier_cells_covered", allcells);
      CHECK("COV-1_ephemeral_high_covered_only_by_fixture", only_fixture_covers_eph_high); }
    { struct { const char *t; rv2_reversibility r; rv2_aggregation a; rv2_tier tier; } paths[] = {
        { "capability-query", RV2_R_RECOVERABLE, RV2_A_ONE_OFF, RV2_TIER_LOW }, { "device-heartbeat", RV2_R_RECOVERABLE, RV2_A_RECURRING, RV2_TIER_MODERATE },
        { "device-config", RV2_R_PARTIAL, RV2_A_ONE_OFF, RV2_TIER_MODERATE }, { "physiological-alarm", RV2_R_PARTIAL, RV2_A_RECURRING, RV2_TIER_MODERATE },
        { "medication-administration-event", RV2_R_IRREVERSIBLE, RV2_A_ONE_OFF, RV2_TIER_HIGH }, { "ecg-waveform-stream", RV2_R_IRREVERSIBLE, RV2_A_RECURRING, RV2_TIER_HIGH } };
      int ok = 1;
      for (size_t i = 0; i < 6; i++) { const rv2_entry *e = rv2_registry_find(&cat, paths[i].t);
        ok &= e && e->reversibility == paths[i].r && e->aggregation == paths[i].a && rv2_tier_of(e->reversibility, e->aggregation) == paths[i].tier; }
      CHECK("COV-2_six_tier_paths_present", ok); }
    { int near_one_below = 0, one_to_2p5 = 0; rv2_eval ev; double lo = 1e9, hi = -1; const char *lo_t = "", *hi_t = "";
      for (size_t i = 0; i < cat.n; i++) { rv2_entry_eval(&FZ, &cat.e[i], 0, &ev);
        if (ev.rho >= 0.5 && ev.rho < 1) near_one_below++;
        if (ev.rho >= 1 && ev.rho <= 2.5) one_to_2p5++;
        if (ev.rho < lo) { lo = ev.rho; lo_t = cat.e[i].stream_type; }
        if (ev.rho > hi) { hi = ev.rho; hi_t = cat.e[i].stream_type; } }
      const rv2_entry *a = rv2_registry_find(&cat, "equipment-asset-scan"), *c = rv2_registry_find(&cat, "cold-chain-temperature-log");
      rv2_eval ea, ec; rv2_entry_eval(&FZ, a, 0, &ea); rv2_entry_eval(&FZ, c, 0, &ec);
      CHECK("COV-3_rho_between_half_and_one_and_one_to_2p5", near_one_below >= 1 && one_to_2p5 >= 1 && ea.rho >= 0.5 && ea.rho < 1 && ec.rho >= 1 && ec.rho <= 2.5);
      rv2_eval ee; rv2_entry_eval(&FZ, rv2_registry_find(&cat, "ecg-waveform-stream"), 0, &ee);
      CHECK("COV-4_extremes_lowest_capability_query_highest_ecg_class", !strcmp(lo_t, "capability-query") && NEAR(lo, 0.00064, 1e-9) && NEAR(hi, 18.6, 1e-9) && NEAR(ee.rho, hi, 1e-12)); (void)hi_t; }
    { const char *pairs[][2] = { { "equipment-asset-scan", "cold-chain-temperature-log" }, { "infection-contact-proximity", "infusion-pump-status" }, { "implantable-device-identity", "equipment-asset-scan" } };
      int ok = 1;
      for (int i = 0; i < 3; i++) { const rv2_entry *x = rv2_registry_find(&cat, pairs[i][0]), *y = rv2_registry_find(&cat, pairs[i][1]); rv2_eval ex, ey;
        int diff = (x->horizon != y->horizon) + (x->reversibility != y->reversibility) + (x->aggregation != y->aggregation);
        rv2_entry_eval(&P, x, 0, &ex); rv2_entry_eval(&P, y, 0, &ey);
        ok &= diff == 1 && ex.mode != ey.mode; }
      CHECK("COV-5_single_label_pairs_differ_in_mode", ok); }
    CHECK("COV-6_expected_modes_from_file_and_flips_listed", flipped == 0 && missing == 0);   /* flips are printed above when non-zero */

    /* ---- Registry validation (load must fail; message names the problem) ---- */
    rejects("reg_missing_label_in_file", slurp(FIX("registry_bad_missing_label.json")), 0, "horizon");
    rejects("reg_unknown_label_value_in_file", slurp(FIX("registry_bad_unknown_value.json")), 0, "horizon");
    rejects("reg_duplicate_stream_type_in_file", slurp(FIX("registry_bad_duplicate_type.json")), 0, "duplicate");
    rejects("reg_fixture_rejected_outside_test_mode", slurp(FIX("registry_with_fixture.json")), 0, "fixture");
    rejects("reg_unknown_data_class", tu_replace(CATALOGUE, "\"waveform\"", "\"hologram\""), 0, "data_class");
    rejects("reg_unknown_status", tu_replace(CATALOGUE, "\"status\": \"active\"", "\"status\": \"retired\""), 0, "status");
    rejects("reg_unknown_initiator", tu_replace(CATALOGUE, "\"initiator\": \"device\"", "\"initiator\": \"cloud\""), 0, "initiator");
    rejects("reg_bad_type_name_uppercase", tu_replace(CATALOGUE, "\"ecg-waveform-stream\"", "\"ECG-waveform\""), 0, "stream_type");
    rejects("reg_missing_required_approved_by", tu_replace(CATALOGUE, "\"approved_by\"", "\"approvedby\""), 0, "unknown field");
    rejects("reg_unknown_extra_field", tu_replace(CATALOGUE, "\"title\"", "\"colour\": 1, \"title\""), 0, "unknown field");
    rejects("reg_empty_allowed_classes", tu_replace(CATALOGUE, "\"bedside-monitor\",\n    \"wearable-ecg\"", ""), 0, "allowed_classes");
    rejects("reg_star_not_alone", tu_replace(CATALOGUE, "\"bedside-monitor\",\n    \"wearable-ecg\"", "\"*\", \"x\""), 0, "'*'");
    { char *t = tu_replace(CATALOGUE, "\"contains_patient_identifiers\": true", "\"contains_patient_identifiers\": false");
      char *at = t ? strstr(t, "because") : NULL; if (at) memcpy(at, "since  ", 7);
      rejects("reg_permanent_no_pii_needs_reason", at ? t : NULL, 0, "reason"); if (!at) free(t); }
    { char *t = tu_replace(CATALOGUE, "\"contains_patient_identifiers\": true", "\"contains_patient_identifiers\": false"); rv2_registry r;
      CHECK("reg_permanent_no_pii_with_because_accepted", t && !rv2_registry_parse(t, 0, TODAY, &r, err, sizeof err)); if (t && r.e) rv2_registry_free(&r); free(t); }
    { rv2_registry r; double later; rv2_date_to_days("2028-01-01", &later); char *t = slurp(CATALOGUE);
      CHECK("reg_review_by_in_past_is_warning_not_error", !rv2_registry_parse(t, 0, later, &r, err, sizeof err) && r.n_warnings == r.n && strstr(r.warnings, "review_by"));
      rv2_registry_free(&r); free(t);
      CHECK("reg_review_by_in_future_no_warning", cat.n_warnings == 0); }
    { rv2_registry r; char *t = slurp(FIX("registry_with_fixture.json"));
      CHECK("reg_fixture_accepted_in_test_mode", !rv2_registry_parse(t, 1, TODAY, &r, err, sizeof err)); rv2_registry_free(&r); free(t); }

    /* ---- T-29: bad reload leaves the old registry / policy active ---- */
    { rv2_registry_holder h = { 0 };
      int a = rv2_registry_holder_reload(&h, CATALOGUE, 0, TODAY, err, sizeof err);
      rv2_registry *before = h.cur; size_t nbefore = h.cur ? h.cur->n : 0; char ver[64] = ""; if (h.cur) strcpy(ver, h.cur->version);
      int b = rv2_registry_holder_reload(&h, FIX("registry_bad_missing_label.json"), 0, TODAY, err, sizeof err);
      CHECK("T-29_bad_registry_reload_keeps_old_active", a == 0 && b == -1 && err[0] && h.cur == before && h.cur->n == nbefore && !strcmp(h.cur->version, ver) && rv2_registry_find(h.cur, "ecg-waveform-stream"));
      int c = rv2_registry_holder_reload(&h, "/nonexistent.json", 0, TODAY, err, sizeof err);
      CHECK("T-29_missing_registry_file_keeps_old_active", c == -1 && h.cur == before);
      int d = rv2_registry_holder_reload(&h, FIX("registry_with_fixture.json"), 1, TODAY, err, sizeof err);
      CHECK("T-29_good_reload_swaps", d == 0 && h.cur != NULL && !strcmp(h.cur->version, "2026-10-29-proposed-with-fixture"));
      rv2_registry_holder_free(&h); }
    { rv2_policy active = P, copy = P;
      int rc = rv2_policy_load(FIX("registry_bad_missing_label.json"), &active, err, sizeof err);   /* wrong kind of file = bad policy */
      CHECK("T-29_bad_policy_reload_keeps_old_active", rc == -1 && memcmp(&active, &copy, sizeof active) == 0); }

    rv2_registry_free(&full); rv2_registry_free(&cat); rv2_json_free(exp); free(ejson);
    return tu_fail ? 1 : 0;
}
