/*
 * test_engine.c - tests the risk engine: opening streams, escalation to PQ, data holding during escalation, and session mode.
 */
#include "tm.h"

#define D RV2_INIT_DEVICE
#define S RV2_INIT_SERVER
static rv2_mode smode(rv2_engine *e, uint64_t sid) { rv2_mode m = RV2_MODE_PQ; rv2_session_mode(e, sid, &m); return m; }

int main(void) {
    char err[300]; rv2_open_result r; rv2_session_result sr; rv2_event ev[32];

    /* ---- T-14 mid-session stream open ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1);
      uint64_t sid = sr.session_id;
      CHECK("FR-4_open_session_with_declared_stream", sr.reason == RV2_OK && sid && sr.session_mode == RV2_MODE_CLASSICAL && sr.streams[0].action == RV2_ACT_NONE);
      g_days += 60.0 / 86400.0;
      rv2_open_stream(e, sid, 7, "ecg-waveform-stream", D, &r);
      CHECK("T-14_ecg_open_returns_escalate_no_data_yet", r.action == RV2_ACT_ESCALATE && r.stream_mode == RV2_MODE_PQ && r.session_mode == RV2_MODE_PQ && r.data_allowed == 0 && rv2_stream_data_allowed(e, sid, 7) == 0);
      CHECK("T-14_heartbeat_keeps_flowing_during_escalation", rv2_stream_data_allowed(e, sid, 1) == 1 && smode(e, sid) == RV2_MODE_CLASSICAL);
      CHECK("T-14_done_ok_switches_session_and_releases_ecg", rv2_escalation_done(e, sid, 1) == 0 && smode(e, sid) == RV2_MODE_PQ && rv2_stream_data_allowed(e, sid, 7) == 1 && rv2_stream_data_allowed(e, sid, 1) == 1);
      CHECK("T-14_same_session_id_and_exactly_one_escalate_in_log", strstr(g_log, "action=escalate") && !strstr(strstr(g_log, "action=escalate") + 5, "action=escalate"));
      CHECK("T-14_done_twice_is_rejected", rv2_escalation_done(e, sid, 1) == -1);

      /* T-16 no downgrade; T-17 second high-tier stream */
      rv2_close_stream(e, sid, 7);
      CHECK("T-16_closing_ecg_keeps_session_pq", smode(e, sid) == RV2_MODE_PQ);
      rv2_open_stream(e, sid, 8, "imaging-upload", D, &r);   /* not in manifest -> refused; use manifest type instead */
      rv2_open_stream(e, sid, 9, "ecg-waveform-stream", D, &r);
      CHECK("T-17_second_high_tier_in_pq_session_no_second_escalation", r.action == RV2_ACT_NONE && r.data_allowed == 1);
      CHECK("T-16_session_still_pq_after_close_and_reopen", smode(e, sid) == RV2_MODE_PQ);
      rv2_engine_destroy(e); }

    /* ---- T-15 session mode is the maximum, any order ---- */
    { const char *ord[6][3] = { {"device-heartbeat","device-config","ecg-waveform-stream"}, {"device-heartbeat","ecg-waveform-stream","device-config"},
        {"device-config","device-heartbeat","ecg-waveform-stream"}, {"device-config","ecg-waveform-stream","device-heartbeat"},
        {"ecg-waveform-stream","device-heartbeat","device-config"}, {"ecg-waveform-stream","device-config","device-heartbeat"} };
      int ok = 1, no_ecg_ok = 1;
      for (int i = 0; i < 6; i++) {
        harness_reset(); g_escalations = 0; rv2_engine *e = mk_engine();
        sr = open_sess(e, "bedside-monitor", "device-heartbeat,device-config,ecg-waveform-stream", "", 1, 1);
        for (int k = 0; k < 3; k++) gw_open(e, sr.session_id, (uint32_t)k + 1, ord[i][k], D);
        ok &= smode(e, sr.session_id) == RV2_MODE_PQ && g_escalations == 1;
        rv2_engine_destroy(e); }
      harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "device-heartbeat,device-config", "", 1, 1);
      gw_open(e, sr.session_id, 1, "device-heartbeat", D); gw_open(e, sr.session_id, 2, "device-config", D);
      no_ecg_ok = smode(e, sr.session_id) == RV2_MODE_CLASSICAL;
      CHECK("T-15_mode_is_max_in_every_order_one_escalation", ok); CHECK("T-15_without_ecg_session_stays_classical", no_ecg_ok);
      rv2_engine_destroy(e); }

    /* ---- T-18 sequential: second high-tier stream opened while the first escalation is in flight ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream,ppg-pleth-waveform", "", 1, 1);
      rv2_open_result a, b; rv2_open_stream(e, sr.session_id, 1, "ecg-waveform-stream", D, &a); rv2_open_stream(e, sr.session_id, 2, "ppg-pleth-waveform", D, &b);
      CHECK("T-18_exactly_one_escalate_second_waits", a.action == RV2_ACT_ESCALATE && b.action == RV2_ACT_NONE && b.data_allowed == 0 && b.session_mode == RV2_MODE_PQ);
      rv2_escalation_done(e, sr.session_id, 1);
      CHECK("T-18_both_streams_released_after_done", rv2_stream_data_allowed(e, sr.session_id, 1) == 1 && rv2_stream_data_allowed(e, sr.session_id, 2) == 1);
      rv2_engine_destroy(e); }

    /* ---- failed escalation: PQ streams refused, session stays classical, can retry ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1);
      uint64_t sid = sr.session_id; uint64_t al0 = rv2_alert_count(e);
      rv2_open_stream(e, sid, 5, "ecg-waveform-stream", D, &r);
      rv2_escalation_done(e, sid, 0);
      CHECK("escalation_failed_refuses_trigger_keeps_classical_and_alerts", smode(e, sid) == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(e, sid, 5) == -1 && rv2_stream_data_allowed(e, sid, 1) == 1 && rv2_alert_count(e) > al0);
      rv2_open_stream(e, sid, 6, "ecg-waveform-stream", D, &r);
      CHECK("escalation_failed_then_retry_escalates_again", r.action == RV2_ACT_ESCALATE);
      rv2_engine_destroy(e); }

    /* ---- initial mode: declared PQ streams set the starting mode, no escalation event ---- */
    { harness_reset(); g_escalations = 0; rv2_engine *e = mk_engine();
      sr = open_sess(e, "fridge-sensor", "device-heartbeat,cold-chain-temperature-log", "device-heartbeat,cold-chain-temperature-log", 1, 1);
      CHECK("initial_mode_pq_from_declared_stream_no_escalation", sr.session_mode == RV2_MODE_PQ && smode(e, sr.session_id) == RV2_MODE_PQ && sr.streams[1].action == RV2_ACT_NONE && sr.streams[1].data_allowed && !strstr(g_log, "action=escalate"));
      rv2_engine_destroy(e); }

    /* ---- T-19 allow-list ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); uint64_t a0;
      sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat,ecg-waveform-stream", 1, 1);
      CHECK("T-19_declared_ecg_refused_session_still_opens_classical", sr.reason == RV2_OK && sr.streams[1].action == RV2_ACT_REFUSE && sr.streams[1].reason == RV2_REJ_TYPE_NOT_IN_MANIFEST && sr.streams[1].alert && sr.session_mode == RV2_MODE_CLASSICAL);
      a0 = rv2_alert_count(e);
      rv2_open_stream(e, sr.session_id, 9, "ecg-waveform-stream", D, &r);
      CHECK("T-19_mid_session_ecg_refused_alert_mode_unchanged", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST && rv2_alert_count(e) > a0 && smode(e, sr.session_id) == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(e, sr.session_id, 9) == -1);
      rv2_open_stream(e, sr.session_id, 10, "mystery-stream", D, &r);
      CHECK("T-9_engine_rejects_undefined_type_with_alert", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_UNDEFINED && r.alert);
      rv2_engine_destroy(e); }

    /* ---- session-open manifest failures: no session, alert ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); rv2_manifest bad = mk("room-sensor", "SN-1", "device-heartbeat", "2026-10-28", KEY);
      rv2_session_req rq; memset(&rq, 0, sizeof rq); rq.manifest = &bad; rq.presented_cert_serial = "SN-1"; rq.device_pq = rq.upstream_pq = 1; uint64_t a0 = rv2_alert_count(e);
      rv2_open_session(e, &rq, &sr);
      CHECK("session_open_expired_manifest_refused_no_session_alert", sr.reason == RV2_REJ_MANIFEST_EXPIRED && sr.session_id == 0 && rv2_alert_count(e) > a0);
      rv2_manifest ok = mk("room-sensor", "SN-1", "device-heartbeat", "2027-01-01", KEY); rq.manifest = &ok; rq.presented_cert_serial = "SN-OTHER";
      rv2_open_session(e, &rq, &sr);
      CHECK("session_open_other_certificate_refused", sr.reason == RV2_REJ_MANIFEST_INVALID && sr.session_id == 0);
      rv2_engine_destroy(e); }

    /* ---- T-20 both hops ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); uint64_t a0;
      sr = open_sess(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 0);
      a0 = rv2_alert_count(e);
      rv2_open_stream(e, sr.session_id, 4, "ecg-waveform-stream", D, &r);
      CHECK("T-20_upstream_cannot_pq_stream_refused_alert_no_escalate", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_PEER_CANNOT_PQ && rv2_alert_count(e) > a0 && smode(e, sr.session_id) == RV2_MODE_CLASSICAL);
      CHECK("T-20_refused_stream_is_not_registered_nothing_forwarded", rv2_stream_data_allowed(e, sr.session_id, 4) == -1);
      sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "ecg-waveform-stream", 0, 1);
      CHECK("FR-12_declared_pq_stream_with_device_unable_refused", sr.streams[0].action == RV2_ACT_REFUSE && sr.streams[0].reason == RV2_REJ_PEER_CANNOT_PQ && sr.session_mode == RV2_MODE_CLASSICAL);
      rv2_engine_destroy(e); }

    /* ---- T-20b server initiated ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); g_escalations = 0;
      sr = open_sess(e, "infusion-pump", "device-heartbeat", "device-heartbeat", 1, 1);
      rv2_open_stream(e, sr.session_id, 20, "firmware-image-download", S, &r);
      CHECK("T-20b_server_opens_firmware_escalates_before_first_byte", r.action == RV2_ACT_ESCALATE && r.data_allowed == 0);
      rv2_escalation_done(e, sr.session_id, 1);
      rv2_open_stream(e, sr.session_id, 21, "mystery-stream", S, &r);
      CHECK("T-20b_undefined_server_side_type_rejected", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_UNDEFINED);
      rv2_open_stream(e, sr.session_id, 22, "device-heartbeat", S, &r);
      CHECK("server_opening_device_only_type_refused_wrong_initiator", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_WRONG_INITIATOR);
      rv2_engine_destroy(e); }

    /* ---- stream ids, D-8, bad handles, bad args ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1);
      rv2_open_stream(e, sr.session_id, 1, "device-heartbeat", D, &r);
      CHECK("FR-4_duplicate_stream_id_refused", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_STREAM_ID_IN_USE);
      rv2_open_stream(e, sr.session_id, 2, "device-heartbeat", D, &r);
      CHECK("D-8_same_type_twice_gives_two_streams", r.action == RV2_ACT_NONE && rv2_stream_data_allowed(e, sr.session_id, 1) == 1 && rv2_stream_data_allowed(e, sr.session_id, 2) == 1);
      rv2_open_stream(e, 9999, 1, "device-heartbeat", D, &r);
      CHECK("api_unknown_session_refused", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_BAD_SESSION);
      CHECK("api_null_and_invalid_args_fail_safely", rv2_open_stream(NULL, 1, 1, "x", D, &r) == -1 && rv2_open_stream(e, sr.session_id, 3, NULL, D, &r) == 0 && r.action == RV2_ACT_REFUSE &&
            rv2_close_stream(NULL, 1, 1) == -1 && rv2_close_stream(e, 1, 777) == -1 && rv2_close_session(e, 4242) == -1 && rv2_escalation_done(e, 4242, 1) == -1 &&
            rv2_session_mode(e, 4242, &(rv2_mode){0}) == -1 && rv2_open_session(e, NULL, &sr) == -1 && rv2_query_stream(e, 1, 777, &(rv2_explanation){0}) == -1 &&
            rv2_open_stream(e, sr.session_id, 4, "device-heartbeat", (rv2_initiator)9, &r) == -1);
      uint64_t sid = sr.session_id; rv2_close_session(e, sid);
      rv2_open_stream(e, sid, 5, "device-heartbeat", D, &r);
      CHECK("api_closed_session_refused", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_BAD_SESSION);
      rv2_engine_destroy(e); }

    /* ---- IF-7 explanation and FR-15 log fields ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); rv2_explanation x;
      sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "", 1, 1);
      rv2_open_stream(e, sr.session_id, 1, "ecg-waveform-stream", D, &r);
      CHECK("IF-7_explanation_has_all_inputs_and_outputs", rv2_query_stream(e, sr.session_id, 1, &x) == 0 && !strcmp(x.stream_type, "ecg-waveform-stream") && x.eval.tier == RV2_TIER_HIGH &&
            x.eval.L == 50 && NEAR(x.eval.f_now_l, 0.93, 1e-12) && NEAR(x.eval.rho, 18.6, 1e-9) && x.stream_mode == RV2_MODE_PQ && !strcmp(x.eval.policy_version, "2026-10-29-placeholder") &&
            !strcmp(x.registry_version, "2026-10-29-proposed") && x.entry_version == 1 && !strcmp(x.reason, "stream_open") && !x.undecided);
      const char *keys[] = { "sess=", "stream=", "type=ecg-waveform-stream", "tier=high", "L=50", "f_now=", "f_nowL=0.93", "p_q=0.93", "q=0.05", "rho=18.6", "mode=pq", "policy=2026-10-29-placeholder", "registry=2026-10-29-proposed", "entry_v=1", "reason=stream_open" };
      int all = 1; const char *line = strstr(g_log, "ev=stream_open");
      for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) all &= line && strstr(line, keys[i]) != NULL;
      CHECK("FR-15_decision_log_line_has_every_field", all);
      CHECK("FR-15_log_has_no_key_material_words", !strstr(g_log, "secret") && !strstr(g_log, "private") && !strstr(g_log, "signature"));
      rv2_engine_destroy(e); }

    /* ---- T-11 engine half: calendar tick ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); g_escalations = 0;
      sr = open_sess(e, "asset-tag", "device-heartbeat,equipment-asset-scan", "", 1, 1);
      uint64_t sid = sr.session_id; gw_open(e, sid, 1, "device-heartbeat", D); gw_open(e, sid, 2, "equipment-asset-scan", D);
      CHECK("T-11_asset_scan_classical_at_year_0", smode(e, sid) == RV2_MODE_CLASSICAL && g_escalations == 0);
      int n = rv2_tick(e, ev, 32);
      CHECK("T-11_tick_with_no_change_is_silent", n == 0);
      advance_years(5);
      n = rv2_tick(e, ev, 32);
      CHECK("T-11_tick_at_year_5_escalates_with_calendar_tick", n == 1 && ev[0].kind == RV2_EV_ESCALATE && ev[0].session_id == sid && ev[0].stream_id == 2 && !strcmp(ev[0].reason, "calendar_tick") && strstr(g_log, "reason=calendar_tick"));
      CHECK("T-11_tick_again_before_done_no_second_escalation", rv2_tick(e, ev, 32) == 0);
      rv2_escalation_done(e, sid, 1);
      CHECK("T-11_after_done_session_is_pq", smode(e, sid) == RV2_MODE_PQ);
      rv2_engine_destroy(e); }

    /* ---- T-12 engine half + FR-7 reload ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      uint64_t s1 = open_sess(e, "asset-tag", "equipment-asset-scan", "", 1, 1).session_id, s2 = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "", 1, 1).session_id;
      gw_open(e, s1, 1, "equipment-asset-scan", D); gw_open(e, s2, 1, "ecg-waveform-stream", D);
      int n = rv2_reload(e, FIX("policy_early_curve.json"), NULL, ev, 32, err, sizeof err);
      CHECK("T-12_early_curve_reload_escalates_crossing_session_reason_policy_reload", n == 1 && ev[0].session_id == s1 && !strcmp(ev[0].reason, "policy_reload") && strstr(g_log, "reload_ok policy=early-curve-fixture"));
      rv2_escalation_done(e, s1, 1);
      n = rv2_reload(e, FIX("policy_late_curve.json"), NULL, ev, 32, err, sizeof err);
      CHECK("T-12_late_curve_reload_never_downgrades", n == 0 && smode(e, s1) == RV2_MODE_PQ && smode(e, s2) == RV2_MODE_PQ && rv2_stream_data_allowed(e, s1, 1) == 1);
      rv2_explanation x; rv2_query_stream(e, s2, 1, &x);
      CHECK("T-12_stream_mode_stays_pq_though_new_eval_is_classical", x.stream_mode == RV2_MODE_PQ);
      rv2_engine_destroy(e); }

    /* ---- T-29 engine: bad reload keeps old active; reload is atomic across both files ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "", 1, 1);
      int a = rv2_reload(e, NULL, FIX("registry_bad_missing_label.json"), ev, 32, err, sizeof err);
      int b = rv2_reload(e, FIX("policy_early_curve.json"), FIX("registry_bad_duplicate_type.json"), ev, 32, err, sizeof err);   /* good policy + bad registry: neither applied */
      int c = rv2_reload(e, "/nonexistent.json", NULL, ev, 32, err, sizeof err);
      rv2_open_stream(e, sr.session_id, 1, "ecg-waveform-stream", D, &r); rv2_explanation x; rv2_query_stream(e, sr.session_id, 1, &x);
      CHECK("T-29_engine_bad_reloads_rejected_old_policy_and_registry_active", a == -1 && b == -1 && c == -1 && err[0] && !strcmp(x.eval.policy_version, "2026-10-29-placeholder") && !strcmp(x.registry_version, "2026-10-29-proposed"));
      CHECK("T-29_engine_logs_reload_failures", strstr(g_log, "ev=reload_failed what=registry") && strstr(g_log, "ev=reload_failed what=policy"));
      rv2_engine_destroy(e); }

    /* ---- NFR-6: engine cannot decide ---- */
    { harness_reset(); rv2_engine *e = mk_engine_with("/nonexistent/policy.json", "/nonexistent/registry.json", 1);
      CHECK("NFR-6_missing_files_engine_starts_undecided", e && !rv2_engine_decidable(e));
      sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1);
      rv2_explanation x; rv2_query_stream(e, sr.session_id, 1, &x);
      CHECK("NFR-6_undecided_stream_is_pq_required", sr.session_mode == RV2_MODE_PQ && x.undecided && x.stream_mode == RV2_MODE_PQ && strstr(g_log, "tier=unknown"));
      sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 0);
      CHECK("NFR-6_undecided_stream_refused_if_pq_unavailable", sr.streams[0].action == RV2_ACT_REFUSE && sr.streams[0].reason == RV2_REJ_PEER_CANNOT_PQ);
      rv2_engine_destroy(e);
      e = mk_engine_with(ACCEPT_POLICY, "/nonexistent/registry.json", 1);
      CHECK("NFR-6_missing_registry_alone_is_undecided", e && !rv2_engine_decidable(e));
      rv2_engine_destroy(e);
      e = mk_engine_with("/nonexistent/policy.json", CATALOGUE, 1);
      sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1);
      CHECK("NFR-6_missing_policy_alone_is_undecided_pq_required", !rv2_engine_decidable(e) && sr.session_mode == RV2_MODE_PQ);
      int n = rv2_reload(e, ACCEPT_POLICY, NULL, ev, 32, err, sizeof err);
      CHECK("NFR-6_undecided_engine_becomes_decided_on_good_reload", n >= 0 && rv2_engine_decidable(e));
      rv2_engine_destroy(e);
      /* existing sessions keep their mode when files go bad */
      harness_reset(); e = mk_engine();
      sr = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "ecg-waveform-stream", 1, 1);
      rv2_reload(e, "/nonexistent.json", "/nonexistent.json", ev, 32, err, sizeof err);
      CHECK("NFR-6_existing_session_keeps_mode_after_failed_reload", smode(e, sr.session_id) == RV2_MODE_PQ);
      rv2_engine_destroy(e); }

    /* ---- T-30 determinism ---- */
    { char first[1 << 16];
      for (int run = 0; run < 2; run++) {
        harness_reset(); rv2_engine *e = mk_engine(); g_escalations = 0;
        sr = open_sess(e, "bedside-monitor", "device-heartbeat,device-config,ecg-waveform-stream,physiological-alarm", "device-heartbeat", 1, 1);
        gw_open(e, sr.session_id, 2, "device-config", D); advance_years(0.0001); gw_open(e, sr.session_id, 3, "ecg-waveform-stream", D);
        rv2_open_stream(e, sr.session_id, 4, "mystery-stream", D, &r); rv2_close_stream(e, sr.session_id, 3); advance_years(5);
        rv2_tick(e, ev, 32); rv2_reload(e, FIX("policy_early_curve.json"), NULL, ev, 32, err, sizeof err); rv2_close_session(e, sr.session_id);
        rv2_engine_destroy(e);
        if (run == 0) { strncpy(first, g_log, sizeof first - 1); first[sizeof first - 1] = 0; }
        else CHECK("T-30_same_events_same_clock_identical_logs", g_loglen > 500 && strcmp(first, g_log) == 0);
      } }

    return tu_fail ? 1 : 0;
}
