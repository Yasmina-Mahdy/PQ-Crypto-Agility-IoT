/* Phase 7: labelling adapter (src/adapters/rv2_label.c). The real enroll_type.py is replaced by a small sh stand-in, so this
 * test needs no Python and no JEV. The end-to-end run with the real tool and the MOCK Jev server is tools/risk_v2/jev/tests/run_e2e.sh. */
#include "risk_v2.h"
#include "rv2_label.h"
#include "rv2_wire.h"
#include "tm.h"
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define WORK "/tmp/rv2_label_test"
#define STUB WORK "/stub.sh"
#define GOOD WORK "/good_registry.json"

/* the stand-in: behaviour picked by $STUB_MODE; records its argv one per line in $STUB_ARGS; "ok" copies $STUB_REG to --out */
static const char *STUB_SRC =
    "#!/bin/sh\n"
    "out=''; reg=''\n"
    ": > \"$STUB_ARGS\"\n"
    "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$STUB_ARGS\"; done\n"
    "while [ $# -gt 0 ]; do case \"$1\" in --out) out=\"$2\";; --registry) reg=\"$2\";; esac; shift; done\n"
    "case \"$STUB_MODE\" in\n"
    "  ok) cp \"$STUB_REG\" \"$out\"; exit 0;;\n"
    "  garbage) echo 'not json' > \"$out\"; exit 0;;\n"
    "  fail) exit 3;;\n"
    "  invalid) exit 6;;\n"
    "  exists) exit 5;;\n"
    "  slow) sleep 30; exit 0;;\n"
    "esac\n"
    "exit 9\n";

static void put(const char *path, const char *text) { FILE *f = fopen(path, "wb"); fputs(text, f); fclose(f); }
static int write_reg(const char *path, const char *name, const char *h, const char *rv, const char *ag, const char *cls) {
    FILE *f = fopen(CATALOGUE, "rb"); if (!f) return -1;
    static char b[1 << 16]; size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
    char *end = strrchr(b, ']'); char *q = end; while (q > b && (q[-1] == ' ' || q[-1] == '\n' || q[-1] == '\r')) q--;
    FILE *o = fopen(path, "wb");
    fwrite(b, 1, (size_t)(q - b), o);
    fprintf(o, ",\n {\"stream_type\":\"%s\",\"version\":1,\"title\":\"t\",\"description\":\"d\",\"data_class\":\"telemetry\",\"horizon\":\"%s\","
               "\"reversibility\":\"%s\",\"aggregation\":\"%s\",\"contains_patient_identifiers\":true,"
               "\"label_rationale\":\"Labelled because JEV said so.\",\"approved_by\":\"JEV v2.1 / Open-Jev-9B\",\"approved_on\":\"2026-10-29\","
               "\"review_by\":\"2027-10-29\",\"allowed_classes\":[\"%s\"],\"initiator\":\"device\",\"standard_ref\":null,"
               "\"indicative_rate\":null,\"indicative_bytes\":null,\"status\":\"active\"}\n", name, h, rv, ag, cls);
    fputs(end, o); fclose(o); return 0;
}
typedef struct { int calls; } Esc;
static int esc_fn(void *ctx, uint32_t trig) { (void)trig; ((Esc *)ctx)->calls++; return 0; }
typedef struct { rv2_engine *eng; uint64_t sid; rv2_wire w; Esc esc; } Rig;
static rv2_wire_desc D(void);
static void rig(Rig *r) {
    harness_reset(); memset(r, 0, sizeof *r);
    r->eng = mk_engine(); r->sid = open_sess(r->eng, "bedside-monitor", "device-heartbeat,time-sync", "", 1, 1).session_id;
    rv2_wire_init(&r->w, r->eng, r->sid, RV2_PEER_DEVICE, esc_fn, &r->esc);
}
static void open_unknown(Rig *r, uint32_t id, const char *type) {
    uint8_t b[RV2_WIRE_CTL_MAX]; rv2_wire_desc d = D(); size_t n = rv2_wire_build_open_undefined(b, sizeof b, id, type, &d);   /* the agreed "undefined" signal */ uint32_t sid; const uint8_t *dd; size_t dl;
    rv2_wire_on_plaintext(&r->w, b, n, 0, &sid, &dd, &dl);
}
static int accepted(Rig *r, uint32_t id) { return rv2_wire_stream_open(&r->w, id); }
static rv2_wire_desc D(void) {
    rv2_wire_desc d; memset(&d, 0, sizeof d);
    strcpy(d.device, "bedside monitor"); strcpy(d.data_class, "telemetry"); strcpy(d.department, "ICU");
    strcpy(d.fields[0], "spo2"); strcpy(d.fields[1], "patient_id"); d.n_fields = 2; d.present = 1; return d;
}
static rv2_label *mk_label(uint64_t timeout_ms) {
    rv2_label_cfg c; memset(&c, 0, sizeof c);
    c.python = "sh"; c.script = STUB; c.policy_path = ACCEPT_POLICY; c.registry_path = CATALOGUE; c.work_dir = WORK; c.today = "2026-10-29"; c.timeout_ms = timeout_ms;
    return rv2_label_create(&c);
}
/* poll (real time passes: the child is a real process) until n jobs finished or give up */
static size_t drain(rv2_label *l, uint64_t *now, rv2_label_done *out, size_t cap, int max_iter) {
    size_t n = 0;
    for (int i = 0; i < max_iter && n < cap; i++) { n += rv2_label_poll(l, *now, out + n, cap - n); if (n >= cap) break; nanosleep(&(struct timespec){0, 10000000L}, NULL); *now += 10; }
    return n;
}

int main(void) {
    rv2_label_done done[4]; uint64_t now = 0; char err[200];
    mkdir(WORK, 0700);
    put(STUB, STUB_SRC);
    write_reg(GOOD, "test-unlisted-pq", "permanent", "irreversible", "recurring", "bedside-monitor");
    setenv("STUB_ARGS", WORK "/args.txt", 1); setenv("STUB_REG", GOOD, 1);

    CHECK("create_rejects_missing_fields", !rv2_label_create(NULL));
    { rv2_label_cfg c; memset(&c, 0, sizeof c); CHECK("create_rejects_empty_config", !rv2_label_create(&c)); }
    { rv2_label_cfg c; memset(&c, 0, sizeof c); char longp[600]; memset(longp, 'a', 599); longp[599] = 0;
      c.python = "sh"; c.script = STUB; c.policy_path = "p"; c.registry_path = "r"; c.work_dir = longp; c.timeout_ms = 1000;
      CHECK("create_rejects_overlong_work_dir", !rv2_label_create(&c)); }
    { rv2_label *l = mk_label(5000); rv2_wire_desc d = D(); rv2_wire_desc nod = d; nod.present = 0;
      CHECK("submit_rejects_bad_args", rv2_label_submit(l, 1, NULL, &d, "c") == -1 && rv2_label_submit(l, 1, "t", &nod, "c") == -1 && rv2_label_submit(l, 1, "t", &d, NULL) == -1);
      int ok = 1; for (int i = 0; i < 16; i++) ok &= rv2_label_submit(l, (uint64_t)i, "t", &d, "c") == 0;
      CHECK("queue_holds_16_then_refuses", ok && rv2_label_submit(l, 99, "t", &d, "c") == -1 && rv2_label_queued(l) == 16);
      rv2_label_destroy(l); }

    /* ---- success: new registry produced, applied, rho decides ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "ok", 1);
      open_unknown(&r, 5, "test-unlisted-pq");
      rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      CHECK("precondition_stream_parked", p && !p->submitted && !accepted(&r, 5));
      CHECK("submit_ok", rv2_label_submit(l, 5, p->type, &p->desc, p->device_class) == 0); p->submitted = 1;
      CHECK("job_finishes_ok", drain(l, &now, done, 1, 500) == 1 && done[0].ticket == 5 && done[0].ok && done[0].exit_code == 0 && strstr(done[0].registry_path, "registry-1.json"));
      FILE *f = fopen(WORK "/args.txt", "rb"); char a[2048] = "\n"; size_t k = f ? fread(a + 1, 1, sizeof a - 2, f) : 0; if (f) fclose(f); a[k + 1] = 0;
      CHECK("argv_is_passed_as_separate_arguments_no_shell", strstr(a, "\nbedside monitor\n") && strstr(a, "\nspo2,patient_id\n") && strstr(a, "\n--device-class\nbedside-monitor\n") &&
            strstr(a, "\n--today\n2026-10-29\n") && strstr(a, "\n--initiator\ndevice\n") && strstr(a, "\n--type\ntest-unlisted-pq\n"));
      CHECK("apply_reloads_the_engine", rv2_label_apply(l, r.eng, &done[0], err, sizeof err) == 0);
      CHECK("label_ready_after_apply_pq_stream_escalates_and_opens", rv2_wire_label_ready(&r.w, 5, 0) == 0 && r.esc.calls == 1 && accepted(&r, 5));
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("session_pq_after_pq_label", m == RV2_MODE_PQ);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- the stand-in fails (JEV down): nothing applied, the stream stays parked and is retried ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "fail", 1); now = 0;
      open_unknown(&r, 5, "test-unlisted-pq"); rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      rv2_label_submit(l, 5, p->type, &p->desc, p->device_class);
      CHECK("failed_job_reported_not_ok", drain(l, &now, done, 1, 500) == 1 && !done[0].ok && done[0].exit_code == 3 && !done[0].registry_path[0]);
      CHECK("apply_refuses_a_failed_job", rv2_label_apply(l, r.eng, &done[0], err, sizeof err) == -1);
      CHECK("exit_3_is_jev_unavailable", rv2_label_jev_unavailable(&done[0]));
      CHECK("finish_on_jev_down_is_retry", rv2_label_finish(l, r.eng, &r.w, &done[0], 1000, 5000) == RV2_LABEL_RETRY);
      p = rv2_wire_pending_get(&r.w, 0); rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("jev_down_keeps_the_stream_parked_no_data_never_classical", !accepted(&r, 5) && p && !p->submitted && p->retry_at_ms == 6000 && m == RV2_MODE_CLASSICAL && rv2_wire_out_count(&r.w) == 0);
      setenv("STUB_MODE", "ok", 1); rv2_label_submit(l, 5, p->type, &p->desc, p->device_class); p->submitted = 1;
      CHECK("jev_back_up_retry_succeeds", drain(l, &now, done, 1, 500) == 1 && rv2_label_finish(l, r.eng, &r.w, &done[0], now, 5000) == RV2_LABEL_READY && accepted(&r, 5) && r.esc.calls == 1);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- timeout: the child is killed, reported failed, and the queue moves on ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(300); setenv("STUB_MODE", "slow", 1); now = 0;
      open_unknown(&r, 5, "test-unlisted-pq"); rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      rv2_label_submit(l, 5, p->type, &p->desc, p->device_class);
      CHECK("slow_job_still_running_before_deadline", rv2_label_poll(l, 0, done, 4) == 0 && rv2_label_poll(l, 299, done, 4) == 0 && rv2_label_queued(l) == 1);
      CHECK("slow_job_is_killed_at_deadline_and_failed", rv2_label_poll(l, 300, done, 4) == 1 && !done[0].ok && done[0].exit_code == -2 && rv2_label_queued(l) == 0);
      CHECK("timeout_is_treated_as_jev_unavailable", rv2_label_finish(l, r.eng, &r.w, &done[0], 300, 5000) == RV2_LABEL_RETRY);
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("timeout_keeps_the_stream_parked_never_classical", !accepted(&r, 5) && rv2_wire_pending_count(&r.w) == 1 && m == RV2_MODE_CLASSICAL);
      setenv("STUB_MODE", "ok", 1); now = 1000; rv2_wire_desc d6 = D(); rv2_label_submit(l, 6, "test-unlisted-pq", &d6, "bedside-monitor");
      CHECK("queue_works_after_a_timeout", drain(l, &now, done, 1, 500) == 1 && done[0].ok && done[0].ticket == 6);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- invalid output: the reload refuses it, the old registry stays, the stream is refused ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "garbage", 1); now = 0;
      open_unknown(&r, 5, "test-unlisted-pq"); rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      rv2_label_submit(l, 5, p->type, &p->desc, p->device_class);
      CHECK("garbage_job_exits_ok_but_output_is_invalid", drain(l, &now, done, 1, 500) == 1 && done[0].ok);
      CHECK("apply_rejects_invalid_registry", rv2_label_apply(l, r.eng, &done[0], err, sizeof err) == -1);
      rv2_open_result res; rv2_open_stream(r.eng, r.sid, 77, "test-unlisted-pq", RV2_INIT_DEVICE, &res);
      CHECK("old_registry_still_active_after_bad_reload", res.action == RV2_ACT_REFUSE && res.reason == RV2_REJ_TYPE_UNDEFINED);
      CHECK("finish_on_invalid_output_is_failed", rv2_label_finish(l, r.eng, &r.w, &done[0], 0, 5000) == RV2_LABEL_FAILED);
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("invalid_output_refuses_the_stream_never_classical", !accepted(&r, 5) && rv2_wire_pending_count(&r.w) == 0 && m == RV2_MODE_CLASSICAL && rv2_wire_out_count(&r.w) == 1);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- exit 6 (JEV answered, output unusable): refused, not retried ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "invalid", 1); now = 0;
      open_unknown(&r, 5, "test-unlisted-pq"); rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      rv2_label_submit(l, 5, p->type, &p->desc, p->device_class);
      CHECK("exit_6_is_not_jev_unavailable", drain(l, &now, done, 1, 500) == 1 && done[0].exit_code == 6 && !rv2_label_jev_unavailable(&done[0]));
      CHECK("exit_6_refuses_the_stream", rv2_label_finish(l, r.eng, &r.w, &done[0], 0, 5000) == RV2_LABEL_FAILED && !accepted(&r, 5) && rv2_wire_pending_count(&r.w) == 0);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- exit 5 (type already exists): current registry is the answer ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "exists", 1); now = 0;
      rv2_wire_desc d = D(); rv2_label_submit(l, 1, "test-unlisted-pq", &d, "bedside-monitor");
      CHECK("exists_is_ok_with_the_current_registry", drain(l, &now, done, 1, 500) == 1 && done[0].ok && done[0].exit_code == 5 && !strcmp(done[0].registry_path, CATALOGUE));
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    /* ---- one job at a time, each on top of the latest applied registry ---- */
    { Rig r; rig(&r); rv2_label *l = mk_label(5000); setenv("STUB_MODE", "ok", 1); now = 0;
      rv2_wire_desc d = D(); rv2_label_submit(l, 1, "type-one", &d, "bedside-monitor"); rv2_label_submit(l, 2, "type-two", &d, "bedside-monitor");
      size_t n = rv2_label_poll(l, now, done, 4);
      CHECK("second_request_waits_while_the_first_runs", n <= 1 && rv2_label_queued(l) >= 1);
      n = n ? n : drain(l, &now, done, 1, 500);
      CHECK("first_ticket_finishes_first", n == 1 && done[0].ticket == 1 && done[0].ok);
      CHECK("apply_first", rv2_label_apply(l, r.eng, &done[0], err, sizeof err) == 0);
      CHECK("second_job_finishes", drain(l, &now, done, 1, 500) == 1 && done[0].ticket == 2 && done[0].ok);
      FILE *f = fopen(WORK "/args.txt", "rb"); char a[2048] = "\n"; size_t k = f ? fread(a + 1, 1, sizeof a - 2, f) : 0; if (f) fclose(f); a[k + 1] = 0;
      CHECK("second_job_was_built_on_the_first_applied_registry", strstr(a, "\n--registry\n" WORK "/registry-1.json\n") != NULL && strstr(a, "registry-2.json") != NULL);
      rv2_label_destroy(l); rv2_wire_close(&r.w); rv2_engine_destroy(r.eng); }

    printf("%s\n", tu_fail ? "LABEL TESTS FAILED" : "label tests ok");
    return tu_fail ? 1 : 0;
}
