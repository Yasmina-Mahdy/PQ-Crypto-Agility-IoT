#include <pthread.h>
#include "risk_v2.h"
#include "mock_gateway.h"

#define D RV2_INIT_DEVICE
static rv2_mode smode(rv2_engine *e, uint64_t sid) { rv2_mode m = RV2_MODE_PQ; rv2_session_mode(e, sid, &m); return m; }

/* callback that re-enters the engine: proves the lock is not held during the callback */
static int reenter_cb(void *ctx, uint64_t sid, uint32_t trig, const char *reason) {
    rv2_engine *e = *(rv2_engine **)ctx; rv2_explanation x; (void)reason;
    return rv2_query_stream(e, sid, 1, &x) == 0 && rv2_stream_data_allowed(e, sid, trig) == 0 ? 0 : 1;
}

#define NS 200
#define NTH 4
static rv2_engine *CE; static uint64_t csid[NS]; static int ccalls[NS + 8]; static int go;
static int count_cb(void *ctx, uint64_t sid, uint32_t trig, const char *reason) { (void)ctx; (void)trig; (void)reason; __atomic_fetch_add(&ccalls[sid], 1, __ATOMIC_SEQ_CST); return 0; }
static void *cworker(void *arg) {
    uint32_t t = (uint32_t)(intptr_t)arg; rv2_open_result r;
    while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE)) {}
    for (int i = 0; i < NS; i++) rv2_open_stream(CE, csid[i], 1000 + t, (t % 2) ? "ecg-waveform-stream" : "ppg-pleth-waveform", D, &r);
    return NULL;
}

int main(void) {
    char err[300]; rv2_event ev[16]; rv2_open_result r;

    /* ---- IF-4 callback ---- */
    { harness_reset(); mock_gw g; mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      CHECK("IF-4_gateway_connects_through_public_api", mg_connect(&g, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1));
      rv2_open_stream(g.eng, g.sid, 5, "ecg-waveform-stream", D, &r);
      CHECK("IF-4_callback_success_returns_escalate_and_data_allowed", r.action == RV2_ACT_ESCALATE && r.data_allowed == 1 && smode(g.eng, g.sid) == RV2_MODE_PQ && g.escalations == 1);
      CHECK("IF-4_callback_gets_session_trigger_stream_and_reason", g.last_sid == g.sid && g.last_trigger == 5 && !strcmp(g.last_reason, "stream_open"));
      rv2_open_stream(g.eng, g.sid, 6, "ecg-waveform-stream", D, &r);
      rv2_open_stream(g.eng, g.sid, 7, "device-heartbeat", D, &r);
      CHECK("IF-4_callback_fires_once_per_session", g.escalations == 1);
      rv2_engine_destroy(g.eng); }
    { harness_reset(); mock_gw g; mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      mg_connect(&g, "fridge-sensor", "device-heartbeat,cold-chain-temperature-log", "device-heartbeat,cold-chain-temperature-log", 1, 1);
      CHECK("IF-4_callback_not_called_for_pq_from_first_handshake", g.escalations == 0 && smode(g.eng, g.sid) == RV2_MODE_PQ);
      mg_connect(&g, "room-sensor", "device-heartbeat,time-sync", "device-heartbeat", 1, 1); mg_open(&g, 2, "time-sync", D);
      CHECK("IF-4_callback_not_called_for_classical_streams", g.escalations == 0);
      rv2_engine_destroy(g.eng); }
    { harness_reset(); mock_gw g; mg_init(&g, ACCEPT_POLICY, CATALOGUE); uint64_t a0;
      mg_connect(&g, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1); a0 = rv2_alert_count(g.eng);
      g.fail_next = 1; rv2_open_stream(g.eng, g.sid, 5, "ecg-waveform-stream", D, &r);
      CHECK("IF-4_callback_failure_refuses_triggering_stream", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_ESCALATION_FAILED && r.alert && rv2_alert_count(g.eng) > a0);
      CHECK("IF-4_callback_failure_session_stays_classical_stream_gone", smode(g.eng, g.sid) == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(g.eng, g.sid, 5) == -1 && rv2_stream_data_allowed(g.eng, g.sid, 1) == 1);
      rv2_open_stream(g.eng, g.sid, 6, "ecg-waveform-stream", D, &r);
      CHECK("IF-4_retry_after_failure_succeeds", r.action == RV2_ACT_ESCALATE && r.data_allowed && g.escalations == 2);
      rv2_engine_destroy(g.eng); }
    { harness_reset(); rv2_engine *holder = NULL; rv2_engine_cfg c; memset(&c, 0, sizeof c);
      c.policy_path = ACCEPT_POLICY; c.registry_path = CATALOGUE; c.clock = rv2_clock_fixed(&g_days); c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY;
      c.escalate = reenter_cb; c.escalate_ctx = &holder; holder = rv2_engine_create(&c, err, sizeof err);
      rv2_session_result sr = open_sess(holder, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1);
      rv2_open_stream(holder, sr.session_id, 9, "ecg-waveform-stream", D, &r);
      CHECK("IF-4_callback_runs_without_engine_lock_may_reenter", r.action == RV2_ACT_ESCALATE && smode(holder, sr.session_id) == RV2_MODE_PQ);
      rv2_engine_destroy(holder); }

    /* ---- IF-4 from tick / reload ---- */
    { harness_reset(); mock_gw g; mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      mg_connect(&g, "asset-tag", "device-heartbeat,equipment-asset-scan", "device-heartbeat,equipment-asset-scan", 1, 1);
      advance_years(5); int n = rv2_tick(g.eng, ev, 16);
      CHECK("IF-4_tick_runs_callback_with_calendar_tick_reason", n == 1 && ev[0].handled == 1 && ev[0].kind == RV2_EV_ESCALATE && g.escalations == 1 && !strcmp(g.last_reason, "calendar_tick") && smode(g.eng, g.sid) == RV2_MODE_PQ);
      rv2_engine_destroy(g.eng);
      harness_reset(); mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      mg_connect(&g, "asset-tag", "device-heartbeat,equipment-asset-scan", "device-heartbeat,equipment-asset-scan", 1, 1);
      g.fail_next = 1; advance_years(5); n = rv2_tick(g.eng, ev, 16);
      CHECK("IF-4_tick_callback_failure_closes_stream_reports_escalation_failed", n == 1 && ev[0].kind == RV2_EV_STREAM_CLOSED && ev[0].refuse == RV2_REJ_ESCALATION_FAILED && smode(g.eng, g.sid) == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(g.eng, g.sid, 2) == -1);
      rv2_engine_destroy(g.eng);
      harness_reset(); mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      mg_connect(&g, "asset-tag", "device-heartbeat,equipment-asset-scan", "device-heartbeat,equipment-asset-scan", 1, 1);
      n = rv2_reload(g.eng, FIX("policy_early_curve.json"), NULL, ev, 16, err, sizeof err);
      CHECK("IF-4_reload_runs_callback_with_policy_reload_reason", n == 1 && ev[0].handled == 1 && !strcmp(g.last_reason, "policy_reload") && smode(g.eng, g.sid) == RV2_MODE_PQ);
      rv2_engine_destroy(g.eng); }

    /* ---- events that do not fit are retried, never lost (no callback) ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      rv2_session_result sr = open_sess(e, "asset-tag", "device-heartbeat,equipment-asset-scan", "", 1, 1);
      rv2_open_stream(e, sr.session_id, 1, "equipment-asset-scan", D, &r); advance_years(5);
      int n0 = rv2_tick(e, ev, 0), mid = smode(e, sr.session_id) == RV2_MODE_CLASSICAL, n1 = rv2_tick(e, ev, 16);
      CHECK("IF-6_tick_with_no_event_room_defers_instead_of_losing_escalation", n0 == 0 && mid && n1 == 1 && ev[0].kind == RV2_EV_ESCALATE && strstr(g_log, "reeval_truncated"));
      rv2_engine_destroy(e); }

    /* ---- IF-4 concurrency: callback exactly once per session ---- */
    { harness_reset(); rv2_engine_cfg c; memset(&c, 0, sizeof c);
      c.policy_path = ACCEPT_POLICY; c.registry_path = CATALOGUE; c.clock = rv2_clock_fixed(&g_days); c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY;
      c.escalate = count_cb; CE = rv2_engine_create(&c, err, sizeof err);
      for (int i = 0; i < NS; i++) csid[i] = open_sess(CE, "bedside-monitor", "ecg-waveform-stream,ppg-pleth-waveform", "", 1, 1).session_id;
      pthread_t th[NTH]; for (intptr_t t = 0; t < NTH; t++) pthread_create(&th[t], NULL, cworker, (void *)t);
      __atomic_store_n(&go, 1, __ATOMIC_RELEASE); for (int t = 0; t < NTH; t++) pthread_join(th[t], NULL);
      int once = 1, allpq = 1;
      for (int i = 0; i < NS; i++) { once &= ccalls[csid[i]] == 1; allpq &= smode(CE, csid[i]) == RV2_MODE_PQ; }
      CHECK("IF-4_concurrent_opens_callback_exactly_once_per_session", once && allpq);
      rv2_engine_destroy(CE); }

    /* ---- IF-5 capability report ---- */
    { harness_reset(); rv2_engine *e = mk_engine();
      rv2_session_result sr = open_sess(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 0); uint64_t sid = sr.session_id;
      rv2_open_stream(e, sid, 2, "ecg-waveform-stream", D, &r);
      CHECK("IF-5_pq_stream_refused_while_upstream_cannot_pq", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_PEER_CANNOT_PQ);
      CHECK("IF-5_capability_report_accepted", rv2_set_capability(e, sid, RV2_HOP_UPSTREAM, 1) == 0 && strstr(g_log, "ev=capability"));
      rv2_open_stream(e, sid, 3, "ecg-waveform-stream", D, &r);
      CHECK("IF-5_after_capability_gained_same_type_escalates", r.action == RV2_ACT_ESCALATE);
      rv2_escalation_done(e, sid, 1); rv2_set_capability(e, sid, RV2_HOP_UPSTREAM, 0);
      CHECK("IF-5_losing_capability_never_lowers_committed_mode", smode(e, sid) == RV2_MODE_PQ);
      CHECK("IF-5_bad_arguments_fail_safely", rv2_set_capability(NULL, sid, RV2_HOP_DEVICE, 1) == -1 && rv2_set_capability(e, 99999, RV2_HOP_DEVICE, 1) == -1 && rv2_set_capability(e, sid, (rv2_hop)7, 1) == -1);
      rv2_engine_destroy(e); }

    /* ---- FR-13 wear manager (unit) ---- */
    { rv2_wear w; rv2_wear_init(&w, 1000, 100, 0.9);
      CHECK("FR-13_below_threshold_ok", rv2_wear_add(&w, 100, 10) == RV2_WEAR_OK && w.bytes == 100 && w.records == 10);
      CHECK("FR-13_byte_threshold_requests_rekey_once", rv2_wear_add(&w, 800, 1) == RV2_WEAR_REQUEST && rv2_wear_add(&w, 1, 1) == RV2_WEAR_PENDING);
      CHECK("FR-13_limit_reached_reports_at_limit", rv2_wear_add(&w, 200, 0) == RV2_WEAR_AT_LIMIT);
      rv2_wear_reset(&w);
      CHECK("FR-13_reset_clears_counters_and_request", w.bytes == 0 && w.records == 0 && rv2_wear_add(&w, 0, 0) == RV2_WEAR_OK);
      CHECK("FR-13_record_threshold_requests_rekey", rv2_wear_add(&w, 0, 90) == RV2_WEAR_REQUEST);
      CHECK("FR-13_record_limit_reports_at_limit", rv2_wear_add(&w, 0, 10) == RV2_WEAR_AT_LIMIT);
      rv2_wear_reset(&w); rv2_wear_add(&w, UINT64_MAX - 5, 0); rv2_wear_add(&w, 100, 0);
      CHECK("FR-13_counters_saturate_not_wrap", w.bytes == UINT64_MAX && rv2_wear_add(&w, 1, 1) == RV2_WEAR_AT_LIMIT && w.bytes == UINT64_MAX);
      rv2_wear z; rv2_wear_init(&z, 0, 0, 1.0);
      CHECK("FR-13_zero_limits_are_clamped_to_one", z.bytes_limit == 1 && z.records_limit == 1); }

    /* ---- FR-13 through the engine: policy-driven, never changes mode ---- */
    { harness_reset(); rv2_engine *e = mk_engine(); rv2_policy P; rv2_policy_load(ACCEPT_POLICY, &P, err, sizeof err);
      uint64_t req = (uint64_t)(P.wear_records_limit * P.wear_request_fraction), lim = (uint64_t)P.wear_records_limit;
      rv2_session_result sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1); uint64_t sid = sr.session_id; rv2_wear_report w;
      rv2_account_traffic(e, sid, 10, req - 1, &w);
      CHECK("FR-13_engine_below_request_threshold_ok", w.state == RV2_WEAR_OK && w.records == req - 1);
      rv2_account_traffic(e, sid, 10, 1, &w);
      CHECK("FR-13_engine_request_rekey_event_before_limit", w.state == RV2_WEAR_REQUEST && w.records < lim && strstr(g_log, "ev=rekey_request"));
      CHECK("FR-13_engine_request_reported_once", (rv2_account_traffic(e, sid, 1, 1, &w), w.state == RV2_WEAR_PENDING));
      rv2_account_traffic(e, sid, 0, lim, &w);
      CHECK("FR-13_engine_at_limit_reported", w.state == RV2_WEAR_AT_LIMIT && strstr(g_log, "ev=wear_limit"));
      CHECK("T-21_wear_rekey_does_not_change_mode_classical_stays_classical", smode(e, sid) == RV2_MODE_CLASSICAL);
      CHECK("IF-8_notify_rekeyed_resets_counters_mode_unchanged", rv2_notify_rekeyed(e, sid) == 0 && (rv2_account_traffic(e, sid, 1, 1, &w), w.state == RV2_WEAR_OK && w.records == 1) && smode(e, sid) == RV2_MODE_CLASSICAL);
      rv2_session_result pq = open_sess(e, "bedside-monitor", "ecg-waveform-stream", "ecg-waveform-stream", 1, 1);
      rv2_account_traffic(e, pq.session_id, 0, lim, &w); rv2_notify_rekeyed(e, pq.session_id);
      CHECK("FR-13_wear_never_lowers_pq_session", smode(e, pq.session_id) == RV2_MODE_PQ);
      CHECK("IF-8_bad_arguments_fail_safely", rv2_notify_rekeyed(NULL, sid) == -1 && rv2_notify_rekeyed(e, 424242) == -1 && rv2_account_traffic(e, 424242, 1, 1, &w) == -1 && rv2_account_traffic(e, sid, 1, 1, NULL) == -1 && rv2_account_traffic(NULL, sid, 1, 1, &w) == -1);
      CHECK("D-5_fresh_exchange_flag_default_false_reported", w.fresh_exchange == 0);
      rv2_engine_destroy(e);
      char *t = tu_replace(ACCEPT_POLICY, "\"wear_rekey_fresh_exchange\": false", "\"wear_rekey_fresh_exchange\": true");
      FILE *f = t ? fopen(FIX("_tmp_fresh_policy.json"), "w") : NULL; if (f) { fputs(t, f); fclose(f); } free(t);
      e = mk_engine_with(FIX("_tmp_fresh_policy.json"), CATALOGUE, 1); sr = open_sess(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1);
      rv2_account_traffic(e, sr.session_id, 1, 1, &w);
      CHECK("D-5_fresh_exchange_flag_true_is_reported_not_acted_on", w.fresh_exchange == 1 && smode(e, sr.session_id) == RV2_MODE_CLASSICAL);
      rv2_engine_destroy(e); remove(FIX("_tmp_fresh_policy.json")); }

    /* ---- policy: wear.request_fraction ---- */
    { rv2_policy P; char *t;
      rv2_policy_load(ACCEPT_POLICY, &P, err, sizeof err);
      CHECK("policy_wear_request_fraction_defaults_to_0p9", P.wear_request_fraction == 0.9);
      t = tu_replace(ACCEPT_POLICY, "\"records_limit\": 1048576", "\"records_limit\": 1048576, \"request_fraction\": 0.5");
      CHECK("policy_wear_request_fraction_parsed", t && !rv2_policy_parse(t, &P, err, sizeof err) && P.wear_request_fraction == 0.5); free(t);
      t = tu_replace(ACCEPT_POLICY, "\"records_limit\": 1048576", "\"records_limit\": 1048576, \"request_fraction\": 1.5");
      CHECK("policy_wear_request_fraction_out_of_range_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1); free(t);
      t = tu_replace(ACCEPT_POLICY, "\"records_limit\": 1048576", "\"records_limit\": 1048576, \"colour\": 1");
      CHECK("policy_unknown_wear_field_rejected", t && rv2_policy_parse(t, &P, err, sizeof err) == -1 && strstr(err, "wear.colour")); free(t);
      CHECK("policy_shipped_config_has_request_fraction", !rv2_policy_load(CFG("policy.json"), &P, err, sizeof err) && P.wear_request_fraction == 0.9); }

    /* ---- end to end through the mock gateway ---- */
    { harness_reset(); mock_gw g; mg_init(&g, ACCEPT_POLICY, CATALOGUE);
      mg_connect(&g, "bedside-monitor", "device-heartbeat,physiological-alarm,ecg-waveform-stream", "device-heartbeat,physiological-alarm", 1, 1);
      for (int i = 0; i < 5; i++) { mg_send(&g, 1, 100); mg_send(&g, 2, 100); }
      mg_open(&g, 7, "ecg-waveform-stream", D);
      for (int i = 0; i < 5; i++) mg_send(&g, 7, 500);
      CHECK("harness_classical_records_before_pq_records_after", g.fwd_classical == 10 && g.fwd_pq == 5 && g.dropped == 0 && g.escalations == 1);
      CHECK("harness_refused_stream_data_is_dropped_not_forwarded", !mg_open(&g, 8, "genomic-sequence-upload", D) && !mg_send(&g, 8, 10) && g.dropped == 1);
      rv2_policy P; rv2_policy_load(ACCEPT_POLICY, &P, err, sizeof err);
      for (uint64_t i = 0; i < (uint64_t)(P.wear_records_limit * P.wear_request_fraction); i++) mg_send(&g, 1, 1);
      CHECK("harness_wear_rekey_happens_and_session_stays_pq_and_flowing", g.rekeys >= 1 && smode(g.eng, g.sid) == RV2_MODE_PQ && mg_send(&g, 1, 1));
      rv2_engine_destroy(g.eng); }

    return tu_fail ? 1 : 0;
}
