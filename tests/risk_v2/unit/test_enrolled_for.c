/* P1-3: a type JEV enrolled for a device can be opened by NAME by that device, without a re-signed manifest. The manifest stays the signed
 * permission list; (device_id, type) pairs are kept apart, per device, saved and loaded as JSON. */
#include "risk_v2.h"
#include "tm.h"

#define EF_FILE FIX("_tmp_enrolled_for.json")

int main(void) {
    char err[200] = "";
    harness_reset();
    rv2_engine *e = mk_engine();
    /* bedside-monitor manifest lists only heartbeat; ecg-waveform-stream exists in the catalogue but is not in this manifest */
    rv2_session_result sr = open_sess(e, "bedside-monitor", "device-heartbeat", "", 1, 1);
    rv2_open_result r;

    rv2_open_stream(e, sr.session_id, 1, "ecg-waveform-stream", RV2_INIT_DEVICE, &r);
    CHECK("not_in_manifest_is_refused_before_enrolment", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST);

    CHECK("add_pair_for_this_device", rv2_enrolled_for_add(e, "dev-1", "ecg-waveform-stream") == 0 && rv2_enrolled_for_has(e, "dev-1", "ecg-waveform-stream") && rv2_enrolled_for_count(e) == 1);
    CHECK("add_is_idempotent", rv2_enrolled_for_add(e, "dev-1", "ecg-waveform-stream") == 0 && rv2_enrolled_for_count(e) == 1);
    CHECK("add_rejects_empty_names", rv2_enrolled_for_add(e, "", "x") == -1 && rv2_enrolled_for_add(e, "dev-1", NULL) == -1);

    g_loglen = 0; g_log[0] = 0;
    rv2_open_stream(e, sr.session_id, 2, "ecg-waveform-stream", RV2_INIT_DEVICE, &r);
    CHECK("named_open_of_the_enrolled_type_is_admitted_and_decided_by_rho", r.action != RV2_ACT_REFUSE && r.stream_mode == RV2_MODE_PQ);
    CHECK("admission_is_logged_as_enrolled_for", strstr(g_log, "admitted=enrolled_for") != NULL && strstr(g_log, "type=ecg-waveform-stream") != NULL);
    CHECK("no_alert_is_raised_for_using_it", !strstr(g_log, "ev=alert"));
    if (r.action == RV2_ACT_ESCALATE) rv2_escalation_done(e, sr.session_id, 1);
    rv2_close_stream(e, sr.session_id, 2);
    g_loglen = 0; g_log[0] = 0;
    rv2_open_stream(e, sr.session_id, 3, "ecg-waveform-stream", RV2_INIT_DEVICE, &r);
    CHECK("second_open_in_the_same_session_is_admitted_without_a_second_log_line", r.action != RV2_ACT_REFUSE && !strstr(g_log, "admitted=enrolled_for"));

    rv2_open_stream(e, sr.session_id, 4, "ppg-pleth-waveform", RV2_INIT_DEVICE, &r);
    CHECK("another_type_is_still_refused", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST);
    rv2_open_stream(e, sr.session_id, 5, "ecg-waveform-stream", RV2_INIT_SERVER, &r);
    CHECK("a_server_open_is_not_covered_by_the_device_pair", r.action == RV2_ACT_REFUSE);

    /* another device with the same class does not get the permission */
    { rv2_session_result s2; static rv2_manifest m; rv2_session_req rq; memset(&rq, 0, sizeof rq);
      m = mk("bedside-monitor", "SN-2", "device-heartbeat", "2027-01-01", KEY); strcpy(m.device_id, "dev-2");
      { char msg[8192]; size_t n = rv2_manifest_signed_bytes(&m, msg, sizeof msg); stub_sign(KEY, msg, n, m.signature); }
      rq.manifest = &m; rq.presented_cert_serial = "SN-2"; rq.device_pq = 1; rq.upstream_pq = 1; rv2_open_session(e, &rq, &s2);
      rv2_open_stream(e, s2.session_id, 1, "ecg-waveform-stream", RV2_INIT_DEVICE, &r);
      CHECK("another_device_does_not_get_the_enrolled_for_permission", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST); }

    /* save / load */
    rv2_enrolled_for_add(e, "dev-2", "time-sync");
    CHECK("save_writes_the_file", rv2_enrolled_for_save(e, EF_FILE) == 0);
    rv2_engine *e2 = mk_engine();
    CHECK("a_fresh_engine_knows_nothing", rv2_enrolled_for_count(e2) == 0);
    CHECK("load_restores_every_pair", rv2_enrolled_for_load(e2, EF_FILE, err, sizeof err) == 0 && rv2_enrolled_for_count(e2) == 2 &&
          rv2_enrolled_for_has(e2, "dev-1", "ecg-waveform-stream") && rv2_enrolled_for_has(e2, "dev-2", "time-sync"));
    CHECK("load_of_a_missing_file_is_1_and_leaves_the_list", rv2_enrolled_for_load(e2, FIX("_no_such_file.json"), err, sizeof err) == 1 && rv2_enrolled_for_count(e2) == 2);
    { FILE *f = fopen(EF_FILE, "w"); fputs("{\"enrolled_for\": [{\"device\": \"x\"}]}", f); fclose(f); }
    CHECK("load_of_an_invalid_file_is_refused_and_leaves_the_list", rv2_enrolled_for_load(e2, EF_FILE, err, sizeof err) == -1 && rv2_enrolled_for_count(e2) == 2 && err[0]);
    { FILE *f = fopen(EF_FILE, "w"); fputs("not json", f); fclose(f); }
    CHECK("load_of_garbage_is_refused", rv2_enrolled_for_load(e2, EF_FILE, err, sizeof err) == -1 && rv2_enrolled_for_count(e2) == 2);
    remove(EF_FILE);
    rv2_engine_destroy(e2); rv2_engine_destroy(e);

    printf("%s\n", tu_fail ? "ENROLLED_FOR TESTS FAILED" : "enrolled_for tests ok");
    return tu_fail ? 1 : 0;
}
