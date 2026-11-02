/* Phase 7 end to end: wire OPEN of the reserved type "undefined" with a description -> parked -> rv2_label (runs the REAL tools/risk_v2/jev/enroll_type.py)
 * -> MOCK Jev server -> new registry -> rv2_reload -> rho decides. Run by tools/risk_v2/jev/tests/run_e2e.sh, which starts the mock
 * server (a keyword fake, NOT the model). Environment: RV2_E2E_PY (interpreter), RV2_E2E_SCRIPT (enroll_type.py), RV2_E2E_WORK (scratch dir),
 * RV2_E2E_LOADER (optional rv2_registry_report), JEV_URL (mock server). */
#include "risk_v2.h"
#include "rv2_label.h"
#include "rv2_wire.h"
#include "tm.h"
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct { int calls; } Esc;
static int esc_fn(void *ctx, uint32_t trig) { (void)trig; ((Esc *)ctx)->calls++; return 0; }

static rv2_wire_desc D(const char *dev, const char *dc, const char *csv, const char *dept) {
    rv2_wire_desc d; char tmp[200]; memset(&d, 0, sizeof d);
    snprintf(d.device, sizeof d.device, "%s", dev); snprintf(d.data_class, sizeof d.data_class, "%s", dc); snprintf(d.department, sizeof d.department, "%s", dept);
    snprintf(tmp, sizeof tmp, "%s", csv);
    char *sp; for (char *t = strtok_r(tmp, ",", &sp); t && d.n_fields < RV2_WIRE_DESC_FIELDS; t = strtok_r(NULL, ",", &sp)) snprintf(d.fields[d.n_fields++], sizeof d.fields[0], "%s", t);
    d.present = 1; return d;
}
static void sleep_ms(long ms) { struct timespec t = { 0, ms * 1000000L }; nanosleep(&t, NULL); }

/* one device session: open `type` with a description, run the whole labelling loop, return the final state */
typedef struct { int opened, escalations, retries, refused; rv2_mode session_mode; rv2_explanation ex; int have_ex; } Outcome;
static char g_jev_url[256];
/* down_url != NULL: JEV is unreachable until the first retry has been scheduled, then it comes back (g_jev_url) */
static Outcome run(rv2_label *lab, rv2_engine *eng, const char *type, rv2_wire_desc d, const char *down_url) {
    Outcome o; memset(&o, 0, sizeof o);
    char cls[40]; Esc esc = { 0 };
    uint64_t sid = open_sess(eng, "bedside-monitor", "device-heartbeat,time-sync", "", 1, 1).session_id;
    rv2_wire w; rv2_wire_init(&w, eng, sid, RV2_PEER_DEVICE, esc_fn, &esc);
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open_undefined(b, sizeof b, 5, type, &d); uint32_t id; const uint8_t *dd; size_t dl;
    rv2_wire_on_plaintext(&w, b, n, 0, &id, &dd, &dl);
    rv2_session_device_class(eng, sid, cls, sizeof cls);
    uint64_t now = 0;
    setenv("JEV_URL", down_url ? down_url : g_jev_url, 1);
    for (int it = 0; it < 2000 && (rv2_wire_pending_count(&w) || rv2_label_queued(lab)); it++) {
        for (size_t i = 0; i < RV2_MAX_PENDING; i++) {
            rv2_wire_pending *p = rv2_wire_pending_get(&w, i);
            if (p && !p->submitted && now >= p->retry_at_ms) { rv2_label_submit(lab, p->id, p->type, &p->desc, p->device_class); p->submitted = 1; }
        }
        rv2_label_done done[4]; size_t k = rv2_label_poll(lab, now, done, 4);
        for (size_t j = 0; j < k; j++) {
            int f = rv2_label_finish(lab, eng, &w, &done[j], now, 200);
            if (f == RV2_LABEL_RETRY) { o.retries++; setenv("JEV_URL", g_jev_url, 1); }   /* JEV comes back up */
            if (f == RV2_LABEL_FAILED) o.refused++;
        }
        rv2_wire_poll(&w, now);
        sleep_ms(20); now += 20;
    }
    o.opened = rv2_wire_stream_open(&w, 5); o.escalations = esc.calls;
    rv2_session_mode(eng, sid, &o.session_mode);
    o.have_ex = rv2_query_stream(eng, sid, 5, &o.ex) == 0;
    rv2_wire_close(&w);
    return o;
}

int main(void) {
    const char *py = getenv("RV2_E2E_PY"), *script = getenv("RV2_E2E_SCRIPT"), *work = getenv("RV2_E2E_WORK"), *loader = getenv("RV2_E2E_LOADER");
    if (!py || !script || !work || !getenv("JEV_URL")) { printf("FAIL e2e_environment_not_set\n"); return 1; }
    snprintf(g_jev_url, sizeof g_jev_url, "%s", getenv("JEV_URL"));
    mkdir(work, 0700);
    harness_reset(); rv2_date_to_days("2026-11-02", &g_days);
    const char *policy = CFG("policy.json"), *base = CFG("registry/registry_v0.json");
    rv2_engine *eng = mk_engine_with(policy, base, 1);
    CHECK("e2e_engine_decidable_with_the_live_policy_and_registry_v0", rv2_engine_decidable(eng));

    rv2_label_cfg c; memset(&c, 0, sizeof c);
    c.python = py; c.script = script; c.policy_path = policy; c.registry_path = base; c.work_dir = work; c.today = "2026-11-02";
    c.loader = loader; c.timeout_ms = 20000;
    char cache[600]; snprintf(cache, sizeof cache, "%s/cache", work); c.cache_dir = cache;
    rv2_label *lab = rv2_label_create(&c);
    CHECK("e2e_label_service_created", lab != NULL);

    /* 1. patient vitals with an identifier: JEV (mock) says patient health + identifiable -> PQ by rho */
    Outcome o = run(lab, eng, "oxygen-saturation-trend", D("bedside monitor", "numeric", "spo2,heart_rate,patient_id", "ICU"), NULL);
    CHECK("e2e_patient_vitals_type_is_enrolled_and_decided_pq", o.opened && o.session_mode == RV2_MODE_PQ && o.escalations == 1 && o.have_ex && !o.ex.undecided &&
          o.ex.stream_mode == RV2_MODE_PQ && o.ex.eval.rho >= 1.0 && !strcmp(o.ex.reason, "label_ready"));
    CHECK("e2e_entry_labels_come_from_the_mapping", o.have_ex && o.ex.horizon == RV2_H_PERMANENT && o.ex.reversibility == RV2_R_IRREVERSIBLE && o.ex.aggregation == RV2_A_RECURRING);

    /* 2. status data: Classical, no escalation, and the session was already PQ from step 1 only in its own session (new session here) */
    o = run(lab, eng, "lobby-humidity-reading", D("room sensor", "telemetry", "temperature,humidity", "Ward"), NULL);
    CHECK("e2e_status_type_is_enrolled_and_decided_classical", o.opened && o.session_mode == RV2_MODE_CLASSICAL && o.escalations == 0 && o.have_ex && o.ex.stream_mode == RV2_MODE_CLASSICAL && o.ex.eval.rho < 1.0);

    /* 3. same type again in a new session: it is known now, so "undefined" is decided by rho with no JEV call */
    { size_t q0 = rv2_label_queued(lab);
      o = run(lab, eng, "oxygen-saturation-trend", D("bedside monitor", "numeric", "spo2,heart_rate,patient_id", "ICU"), "http://127.0.0.1:1/v1/systemone");
      CHECK("e2e_second_session_does_not_call_jev_again", q0 == 0 && o.retries == 0 && o.opened && o.session_mode == RV2_MODE_PQ); }
    { uint64_t sid = open_sess(eng, "bedside-monitor", "device-heartbeat,time-sync", "", 1, 1).session_id; rv2_open_result r;
      rv2_open_stream(eng, sid, 5, "oxygen-saturation-trend", RV2_INIT_DEVICE, &r);
      CHECK("e2e_named_open_still_needs_the_manifest", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_NOT_IN_MANIFEST); }

    /* 4. JEV down: the stream is not established (no data), the request is queued and retried; when JEV is back, rho decides */
    { uint64_t sid = open_sess(eng, "bedside-monitor", "device-heartbeat,time-sync", "", 1, 1).session_id; rv2_open_result r;
      rv2_open_stream(eng, sid, 9, "never-seen-before-type", RV2_INIT_DEVICE, &r);
      CHECK("e2e_precondition_type_unknown", r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_TYPE_UNDEFINED); }
    o = run(lab, eng, "never-seen-before-type", D("bedside monitor", "event", "alarm_code,patient_id", "ICU"), "http://127.0.0.1:1/v1/systemone");
    CHECK("e2e_jev_down_is_retried_not_refused", o.retries >= 1 && o.refused == 0);
    CHECK("e2e_jev_back_up_stream_is_labelled_and_decided_by_rho", o.opened && o.have_ex && !o.ex.undecided && !strcmp(o.ex.reason, "label_ready"));

    rv2_label_destroy(lab); rv2_engine_destroy(eng);
    printf("%s\n", tu_fail ? "E2E FAILED" : "e2e ok");
    return tu_fail ? 1 : 0;
}
