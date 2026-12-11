/* T-32: registry coverage suite. Walks EVERY catalogue entry, the fixture entry, every fixture file, every device profile and every
 * rejection reason. Nothing here hard-codes a policy number: expected modes come from expected_modes.json and device_profiles.json,
 * and the live (PLACEHOLDER) policy is used. A new catalogue entry, fixture file or reason code that this suite does not cover FAILS. */
#include <dirent.h>
#include "rv2_registry.h"
#include "rv2_json.h"
#include "tm.h"

#define LIVE_POLICY CFG("policy.json")
#define WITH_FIXTURE FIX("registry_with_fixture.json")
static double TODAY;
static int seen[RV2_REJ_ESCALATION_FAILED + 1];
static void saw(rv2_reason r) { if ((int)r >= 0 && r <= RV2_REJ_ESCALATION_FAILED) seen[r] = 1; }

static int fail_cb(void *ctx, uint64_t sid, uint32_t trig, const char *why) { (void)ctx; (void)sid; (void)trig; (void)why; return 1; }
static rv2_engine *engine(const char *policy, const char *registry, int test_mode, rv2_escalate_fn esc) {
    rv2_engine_cfg c; memset(&c, 0, sizeof c); char err[200];
    c.policy_path = policy; c.registry_path = registry; c.test_mode = test_mode; c.clock = rv2_clock_fixed(&g_days);
    c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY; c.escalate = esc;
    return rv2_engine_create(&c, err, sizeof err);
}
static const char *S(const rv2_jnode *o, const char *k) { const rv2_jnode *n = rv2_json_get(o, k); return n && n->t == J_STR ? n->str : ""; }
static char *slurp(const char *path) { char *b; return rv2_read_file(path, &b, NULL) ? NULL : b; }

int main(void) {
    char err[300]; rv2_date_to_days("2026-10-29", &TODAY);
    harness_reset();
    rv2_registry full; rv2_policy P;
    if (rv2_registry_load(WITH_FIXTURE, 1, TODAY, &full, err, sizeof err) || rv2_policy_load(LIVE_POLICY, &P, err, sizeof err)) { puts("FAIL cannot load registry/policy"); return 1; }
    char *ej = slurp(FIX("../expected_modes.json")); rv2_jnode *exp = rv2_json_parse(ej, err, sizeof err);
    rv2_engine *eng = engine(LIVE_POLICY, WITH_FIXTURE, 1, NULL);

    /* ---- every entry (catalogue + fixture): evaluated, opened by an allowed class, correct escalation behaviour, and the three negatives ---- */
    int n_ok = 0, n_bad = 0;
    for (size_t i = 0; i < full.n; i++) {
        const rv2_entry *e = &full.e[i]; const char *cls = strcmp(e->allowed_classes[0], "*") ? e->allowed_classes[0] : "bedside-monitor";
        rv2_initiator who = e->initiator == RV2_INIT_SERVER ? RV2_INIT_SERVER : RV2_INIT_DEVICE;
        const char *want = S(exp, e->stream_type); int pq = !strcmp(want, "pq"); int ok = want[0] != 0;
        rv2_session_result sr = open_sess(eng, cls, e->stream_type, "", 1, 1);
        rv2_open_result r; if (rv2_open_stream(eng, sr.session_id, 1, e->stream_type, who, &r)) ok = 0;
        if (r.action == RV2_ACT_REFUSE) ok = 0;
        else if (pq) { ok &= r.action == RV2_ACT_ESCALATE && r.data_allowed == 0 && rv2_escalation_done(eng, sr.session_id, 1) == 0; }
        else ok &= r.action == RV2_ACT_NONE && r.data_allowed == 1;
        ok &= rv2_stream_data_allowed(eng, sr.session_id, 1) == 1;
        if (strcmp(e->allowed_classes[0], "*")) {          /* class not on the list */
            rv2_session_result s2 = open_sess(eng, "no-such-class", e->stream_type, "", 1, 1); rv2_open_result r2;
            rv2_open_stream(eng, s2.session_id, 1, e->stream_type, who, &r2); saw(r2.reason);
            ok &= r2.action == RV2_ACT_REFUSE && r2.reason == RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS;
        }
        if (e->initiator != RV2_INIT_EITHER) {              /* wrong opener */
            rv2_session_result s3 = open_sess(eng, cls, e->stream_type, "", 1, 1); rv2_open_result r3;
            rv2_open_stream(eng, s3.session_id, 1, e->stream_type, who == RV2_INIT_DEVICE ? RV2_INIT_SERVER : RV2_INIT_DEVICE, &r3); saw(r3.reason);
            ok &= r3.action == RV2_ACT_REFUSE && r3.reason == RV2_REJ_WRONG_INITIATOR;
        }
        { rv2_session_result s4 = open_sess(eng, cls, "device-heartbeat", "", 1, 1); rv2_open_result r4;   /* not in this device's manifest */
          if (who == RV2_INIT_DEVICE && strcmp(e->stream_type, "device-heartbeat")) {   /* the manifest lists device-opened types only; server-opened streams are not checked against it */ rv2_open_stream(eng, s4.session_id, 1, e->stream_type, who, &r4); saw(r4.reason);
              ok &= r4.action == RV2_ACT_REFUSE && r4.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST; } }
        if (!ok) { printf("  entry failed: %s (class %s, expected %s)\n", e->stream_type, cls, want); n_bad++; } else n_ok++;
    }
    CHECK("T-32_every_entry_opens_with_expected_escalation_and_rejects_its_negatives", n_bad == 0 && n_ok == (int)full.n);
    CHECK("T-32_every_entry_has_an_expected_mode_and_no_stale_expectations", exp && exp->n == full.n);
    { int fx = 0; for (size_t i = 0; i < full.n; i++) fx += full.e[i].fixture;
      CHECK("T-32_fixture_entry_is_covered_and_only_in_test_mode", fx >= 1 && ({ rv2_registry live; int r = rv2_registry_load(WITH_FIXTURE, 0, TODAY, &live, err, sizeof err); r == -1; })); }

    /* ---- every fixture file is classified and behaves ---- */
    { DIR *d = opendir(FIX("")); struct dirent *de; int pol_ok = 0, pol_n = 0, bad_ok = 0, bad_n = 0, other = 0;
      while (d && (de = readdir(d))) {
          if (de->d_name[0] == '.') continue;
          char path[512]; snprintf(path, sizeof path, "%s%s", FIX(""), de->d_name);
          if (!strncmp(de->d_name, "policy_", 7)) { rv2_policy q; pol_n++; pol_ok += rv2_policy_load(path, &q, err, sizeof err) == 0; }
          else if (!strncmp(de->d_name, "registry_bad_", 13)) { rv2_registry r; bad_n++; bad_ok += rv2_registry_load(path, 1, TODAY, &r, err, sizeof err) == -1; }
          else if (!strcmp(de->d_name, "registry_with_fixture.json")) { /* covered above */ }
          else if (!strcmp(de->d_name, "registry_full_grid.json")) { rv2_registry r; int ok = rv2_registry_load(path, 1, TODAY, &r, err, sizeof err) == 0 && r.n == 24; if (ok) rv2_registry_free(&r); CHECK("T-32_grid_registry_loads_in_test_mode_with_24_types", ok);   /* exercised by test_grid */
                                                                       { rv2_registry live; CHECK("T-32_grid_registry_is_refused_outside_test_mode", rv2_registry_load(path, 0, TODAY, &live, err, sizeof err) == -1); } }
          else { printf("  unclassified fixture file: %s\n", de->d_name); other++; }
      }
      if (d) closedir(d);
      CHECK("T-32_every_policy_fixture_loads", pol_n >= 1 && pol_ok == pol_n);
      CHECK("T-32_every_bad_registry_fixture_is_rejected_with_a_message", bad_n >= 1 && bad_ok == bad_n);
      CHECK("T-32_no_unclassified_fixture_files", other == 0); }

    /* ---- every device profile: class exists in the catalogue, every opened type exists and is allowed for the class ---- */
    { char *pt = slurp(FIX("../device_profiles.json")); rv2_jnode *pr = rv2_json_parse(pt, err, sizeof err); int ok = pr && pr->n >= 1;
      for (size_t i = 0; ok && i < pr->n; i++) {
          const rv2_jnode *p = pr->kids[i], *dec = rv2_json_get(p, "declared"), *st = rv2_json_get(p, "steps"); const char *cls = S(p, "device_class");
          for (size_t k = 0; k < dec->n + st->n; k++) {
              const char *t = k < dec->n ? dec->kids[k]->str : S(st->kids[k - dec->n], "open"); const rv2_entry *e = rv2_registry_find(&full, t);
              if (!e || !rv2_entry_class_allowed(e, cls)) { printf("  profile '%s': %s not allowed for class %s\n", S(p, "name"), t, cls); ok = 0; }
          }
      }
      CHECK("T-32_every_profile_uses_defined_types_allowed_for_its_class", ok);
      rv2_json_free(pr); free(pt); }

    /* ---- every rejection reason is produced at least once (enum-driven: a new reason fails until covered) ---- */
    { rv2_session_result sr = open_sess(eng, "bedside-monitor", "ecg-waveform-stream", "", 1, 1); rv2_open_result r;
      rv2_open_stream(eng, sr.session_id, 1, "mystery-stream", RV2_INIT_DEVICE, &r); saw(r.reason);                                    /* type_undefined */
      rv2_open_stream(eng, 424242, 1, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); saw(r.reason);                                      /* bad_session */
      rv2_open_stream(eng, sr.session_id, 7, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); rv2_open_stream(eng, sr.session_id, 7, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); saw(r.reason);   /* stream_id_in_use */
      rv2_session_result s1 = open_sess(eng, "bedside-monitor", "ecg-waveform-stream", "", 1, 0); rv2_open_stream(eng, s1.session_id, 1, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); saw(r.reason);   /* peer_cannot_pq */
      { rv2_manifest m = mk("bedside-monitor", "SN-1", "ecg-waveform-stream", "2027-01-01", "other-key"); rv2_session_req rq; rv2_session_result res; memset(&rq, 0, sizeof rq);
        rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = rq.upstream_pq = 1; rv2_open_session(eng, &rq, &res); saw(res.reason);   /* manifest_invalid */
        m = mk("bedside-monitor", "SN-1", "ecg-waveform-stream", "2020-01-01", KEY); rv2_open_session(eng, &rq, &res); saw(res.reason); }          /* manifest_expired */
      { rv2_registry w; char *t = tu_replace(WITH_FIXTURE, "\"status\": \"active\"", "\"status\": \"withdrawn\""); rv2_manifest m = mk("bedside-monitor", "SN-1", "ecg-waveform-stream", "2027-01-01", KEY); int al; const rv2_entry *en;
        if (t && !rv2_registry_parse(t, 1, TODAY, &w, err, sizeof err)) { saw(rv2_lookup_stream(&w, &m, "bedside-monitor", "ecg-waveform-stream", RV2_INIT_DEVICE, &en, &al)); } free(t); }   /* type_withdrawn */
      rv2_engine *fe = engine(LIVE_POLICY, WITH_FIXTURE, 1, fail_cb); rv2_session_result sf = open_sess(fe, "bedside-monitor", "ecg-waveform-stream", "", 1, 1);
      rv2_open_stream(fe, sf.session_id, 1, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); saw(r.reason);                                 /* escalation_failed */
      rv2_engine_destroy(fe);
      int all = 1; for (int k = 1; k <= RV2_REJ_ESCALATION_FAILED; k++) if (!seen[k]) { printf("  reason never produced: %s\n", rv2_reason_name((rv2_reason)k)); all = 0; }
      CHECK("T-32_every_rejection_reason_is_produced_by_some_case", all);
      CHECK("T-32_every_reason_has_a_name", ({ int ok = 1; for (int k = 0; k <= RV2_REJ_ESCALATION_FAILED; k++) ok &= strcmp(rv2_reason_name((rv2_reason)k), "?") != 0; ok; })); }

    rv2_engine_destroy(eng);
    return tu_fail ? 1 : 0;
}
