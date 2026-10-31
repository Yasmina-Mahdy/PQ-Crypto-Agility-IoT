/* rv2_demo: scripted, human-readable walk through the risk engine. Run from risk_v2/:  make demo
 * Uses the real policy.json + medical catalogue, a fixed clock, and the TEST-ONLY stub manifest signer.
 * Each scenario prints what happens and EXPECT lines; exit status is non-zero if any fails. */
#include "../../tests/risk_v2/unit/stub_verifier.h"
#include "rv2_engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static double g_days;
static int g_fail, g_checks;
static const char *KEY = "demo-key";
#define C_OFF "\033[0m"
#define C_GRN "\033[32m"
#define C_RED "\033[31m"
#define C_YEL "\033[33m"
#define C_BLU "\033[36m"

static void expect(const char *what, int ok) {
    g_checks++; if (!ok) g_fail++;
    printf("   %s%s%s  %s\n", ok ? C_GRN : C_RED, ok ? "EXPECT ok  " : "EXPECT FAIL", C_OFF, what);
}
static void title(const char *t) { printf("\n%s== %s ==%s\n", C_BLU, t, C_OFF); }
static const char *mname(rv2_mode m) { return m == RV2_MODE_PQ ? C_YEL "PQ (ML-KEM-768)" C_OFF : C_GRN "Classical (X25519)" C_OFF; }
static rv2_mode smode(rv2_engine *e, uint64_t sid) { rv2_mode m = RV2_MODE_PQ; rv2_session_mode(e, sid, &m); return m; }

static rv2_engine *mk_engine(void) {
    rv2_engine_cfg c; memset(&c, 0, sizeof c); char err[200] = "";
    c.policy_path = "config/policy.json"; c.registry_path = "config/registry/medical_catalogue.json";
    c.clock = rv2_clock_fixed(&g_days);
    c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY;
    rv2_engine *e = rv2_engine_create(&c, err, sizeof err);
    if (!e || !rv2_engine_decidable(e)) { fprintf(stderr, "engine not decidable: %s (run from risk_v2/)\n", err); exit(2); }
    return e;
}

/* Open a session for a device of class `cls` whose manifest allows `types`; `declared` are opened at connect (ids 1..n). */
static uint64_t session(rv2_engine *e, const char *cls, const char *types, const char *declared, int dev_pq, int up_pq, int quiet) {
    static rv2_manifest m; rv2_session_req rq; rv2_decl d[RV2_MAX_DECL]; static char names[RV2_MAX_DECL][64];
    char tmp[512]; size_t n = 0; rv2_session_result res;
    memset(&m, 0, sizeof m);
    strcpy(m.device_id, "demo-dev"); strcpy(m.device_class, cls); strcpy(m.certificate_serial, "SN-1");
    strcpy(m.registry_version, "2026-10-29-proposed"); strcpy(m.issued_by, "demo-ca"); strcpy(m.issued_on, "2026-10-01"); strcpy(m.expires_on, "2050-12-31");
    strcpy(tmp, types);
    for (char *t = strtok(tmp, ","); t; t = strtok(NULL, ",")) strcpy(m.stream_types[m.n_types++], t);
    char msg[8192]; stub_sign(KEY, msg, rv2_manifest_signed_bytes(&m, msg, sizeof msg), m.signature);
    strcpy(tmp, declared);
    for (char *t = strtok(tmp, ","); t && n < RV2_MAX_DECL; t = strtok(NULL, ",")) { strcpy(names[n], t); d[n].stream_id = (uint32_t)n + 1; d[n].stream_type = names[n]; n++; }
    memset(&rq, 0, sizeof rq);
    rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = dev_pq; rq.upstream_pq = up_pq; rq.decls = d; rq.n_decls = n;
    rv2_open_session(e, &rq, &res);
    if (!quiet) printf(" connect: %s, can-do-PQ device=%s server=%s -> session starts %s\n", cls, dev_pq ? "yes" : "no", up_pq ? "yes" : "no", mname(res.session_mode));
    return res.session_id;
}

/* Open a stream, narrate the engine's verdict; if escalation is needed, "run" it (escalation_ok = key exchange succeeds). */
static rv2_open_result open_s(rv2_engine *e, uint64_t sid, uint32_t id, const char *type, int escalation_ok) {
    rv2_open_result r; rv2_explanation x;
    rv2_open_stream(e, sid, id, type, RV2_INIT_DEVICE, &r);
    printf(" open stream #%u '%s'\n", id, type);
    if (r.action != RV2_ACT_REFUSE && rv2_query_stream(e, sid, id, &x) == 0)
        printf("     risk: tier=%s  P_Q=%.3f  q=%.2f  rho=%.2f  => stream needs %s\n", rv2_tier_name(x.eval.tier), x.eval.p_q, x.eval.q, x.eval.rho, mname(x.stream_mode));
    if (r.action == RV2_ACT_REFUSE) printf("     %sREFUSED%s: %s%s\n", C_RED, C_OFF, rv2_reason_name(r.reason), r.alert ? "  [ALERT raised]" : "");
    else if (r.action == RV2_ACT_ESCALATE) {
        printf("     %sESCALATE%s Classical -> PQ inside the live session\n", C_YEL, C_OFF);
        printf("     gateway: rekey request -> fresh ML-KEM -> re-auth -> %s\n", escalation_ok ? "DONE" : "FAILED (peer died)");
        rv2_escalation_done(e, sid, escalation_ok);
    } else printf("     no change, data %s\n", r.data_allowed ? "flows" : "held (escalation in flight)");
    printf("     session is now %s\n", mname(smode(e, sid)));
    return r;
}

int main(void) {
    rv2_open_result r; rv2_engine *e; uint64_t sid;
    rv2_date_to_days("2026-10-29", &g_days);

    title("1. Low-risk device stays Classical");
    e = mk_engine(); sid = session(e, "room-sensor", "device-heartbeat,ambient-environment-reading", "device-heartbeat", 1, 1, 0);
    open_s(e, sid, 2, "ambient-environment-reading", 1);
    expect("ephemeral data never needs PQ -> session stays Classical", smode(e, sid) == RV2_MODE_CLASSICAL);
    rv2_engine_destroy(e);

    title("2. Sensitive stream opens mid-session -> live escalation");
    e = mk_engine(); sid = session(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1, 0);
    r = open_s(e, sid, 7, "ecg-waveform-stream", 1);
    expect("ECG (permanent/irreversible) triggers an escalation", r.action == RV2_ACT_ESCALATE);
    expect("session is PQ and ECG data is released", smode(e, sid) == RV2_MODE_PQ && rv2_stream_data_allowed(e, sid, 7) == 1);
    rv2_close_stream(e, sid, 7); printf(" close ECG stream\n");
    expect("mode never goes down: session stays PQ", smode(e, sid) == RV2_MODE_PQ);
    r = open_s(e, sid, 8, "ecg-waveform-stream", 1);
    expect("second sensitive stream: no second escalation, data flows", r.action == RV2_ACT_NONE && r.data_allowed);
    rv2_engine_destroy(e);

    title("3. Escalation FAILS (peer dies mid-exchange)");
    e = mk_engine(); sid = session(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 1, 0);
    open_s(e, sid, 5, "ecg-waveform-stream", 0);
    expect("no half-switched state: session stays Classical", smode(e, sid) == RV2_MODE_CLASSICAL);
    expect("sensitive stream refused, heartbeat keeps flowing", rv2_stream_data_allowed(e, sid, 5) == -1 && rv2_stream_data_allowed(e, sid, 1) == 1);
    r = open_s(e, sid, 6, "ecg-waveform-stream", 1);
    expect("retry succeeds", r.action == RV2_ACT_ESCALATE && smode(e, sid) == RV2_MODE_PQ);
    rv2_engine_destroy(e);

    title("4. Server hop cannot do PQ (legacy upstream)");
    e = mk_engine(); sid = session(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat", 1, 0, 0);
    r = open_s(e, sid, 3, "ecg-waveform-stream", 1);
    expect("sensitive stream refused (peer_cannot_pq)", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_PEER_CANNOT_PQ);
    expect("session stays Classical", smode(e, sid) == RV2_MODE_CLASSICAL);
    rv2_engine_destroy(e);

    title("5. Manifest allow-list and unknown types");
    e = mk_engine(); sid = session(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1, 0);
    r = open_s(e, sid, 2, "ecg-waveform-stream", 1);
    expect("type not in the device's signed manifest -> refused + alert", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST && r.alert);
    r = open_s(e, sid, 3, "made-up-stream", 1);
    expect("type not in the registry -> refused", r.action == RV2_ACT_REFUSE);
    rv2_engine_destroy(e);

    title("6. Declared at connect: session starts PQ, no escalation needed");
    e = mk_engine(); sid = session(e, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "device-heartbeat,ecg-waveform-stream", 1, 1, 0);
    expect("ECG declared at connect -> session opens in PQ", smode(e, sid) == RV2_MODE_PQ);
    rv2_engine_destroy(e);

    title("7. Risk over time: same stream type, different dates");
    printf(" %-28s %-11s %-7s %-6s %s\n", "stream type", "date", "P_Q", "rho", "mode");
    { const char *dates[] = { "2026-10-29", "2035-01-01", "2045-01-01" };
      const char *ty[] = { "device-heartbeat", "device-config", "physiological-alarm", "ecg-waveform-stream" };
      for (int t = 0; t < 4; t++) for (int d = 0; d < 3; d++) {
          rv2_explanation x; rv2_date_to_days(dates[d], &g_days);
          e = mk_engine(); sid = session(e, "bedside-monitor", ty[t], ty[t], 1, 1, 1);
          if (rv2_query_stream(e, sid, 1, &x) == 0)
              printf(" %-28s %-11s %-7.3f %-6.2f %s\n", ty[t], dates[d], x.eval.p_q, x.eval.rho, x.stream_mode == RV2_MODE_PQ ? "PQ" : "Classical");
          rv2_engine_destroy(e);
      }
      rv2_date_to_days("2026-10-29", &g_days); }

    title("8. Wear: lots of data under one key -> rekey (mode does NOT change)");
    e = mk_engine(); sid = session(e, "room-sensor", "device-heartbeat", "device-heartbeat", 1, 1, 0);
    { rv2_wear_report w; const char *nm[] = { "OK", "REQUEST rekey", "PENDING", "AT LIMIT" };
      rv2_account_traffic(e, sid, 1000, 10, &w);                printf(" 1 KB / 10 records       -> %s\n", nm[w.state]);
      expect("light traffic: no rekey", w.state == RV2_WEAR_OK);
      rv2_account_traffic(e, sid, 4000000000ULL, 500000, &w);   printf(" +4 GB                     -> %s\n", nm[w.state]);
      expect("over 90% of the limit: gateway asked to rekey once", w.state == RV2_WEAR_REQUEST);
      rv2_account_traffic(e, sid, 1000, 1, &w);                 printf(" +1 record, not rekeyed    -> %s\n", nm[w.state]);
      expect("still pending, not at the limit", w.state == RV2_WEAR_PENDING);
      rv2_notify_rekeyed(e, sid);
      rv2_account_traffic(e, sid, 1000, 1, &w);                 printf(" after rekey, +1 record   -> %s\n", nm[w.state]);
      expect("counters reset after rekey", w.state == RV2_WEAR_OK);
      expect("wear never changed the session mode", smode(e, sid) == RV2_MODE_CLASSICAL); }
    rv2_engine_destroy(e);

    printf("\n%s%d/%d expectations passed%s\n", g_fail ? C_RED : C_GRN, g_checks - g_fail, g_checks, C_OFF);
    return g_fail ? 1 : 0;
}
