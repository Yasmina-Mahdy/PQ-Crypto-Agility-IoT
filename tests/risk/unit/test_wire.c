/*
 * test_wire.c - tests the stream record format and the one-hop stream layer.
 */
#include "risk.h"
#include "rv2_wire.h"
#include "tm.h"

typedef struct { int calls; int rc; uint32_t last; } Esc;
static int esc_fn(void *ctx, uint32_t trig) { Esc *e = ctx; e->calls++; e->last = trig; return e->rc; }

typedef struct { rv2_engine *eng; uint64_t sid; rv2_wire w; Esc esc; } Rig;
static void rig(Rig *r, const char *cls, const char *types, int dev_pq, int up_pq, rv2_peer_role peer, int esc_rc) {
    harness_reset(); memset(r, 0, sizeof *r);
    r->eng = mk_engine();
    r->sid = open_sess(r->eng, cls, types, "", dev_pq, up_pq).session_id;
    r->esc.rc = esc_rc;
    rv2_wire_init(&r->w, r->eng, r->sid, peer, esc_fn, &r->esc);
}
static uint64_t T;   /* wire time */
static rv2_wire_verdict feed(Rig *r, const uint8_t *pt, size_t n) {
    uint32_t id; const uint8_t *d; size_t dl;
    return rv2_wire_on_plaintext(&r->w, pt, n, T, &id, &d, &dl);
}
/* open helper: returns verdict; reply (if any) left in outbox */
static rv2_wire_verdict open_ty(Rig *r, uint32_t id, int server, const char *type) {
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open(b, sizeof b, id, server, type);
    return n ? feed(r, b, n) : RV2_WIRE_FATAL;
}
static int nth_reply(Rig *r, size_t i, rv2_wire_ctl *c) {
    size_t n; const uint8_t *o = rv2_wire_out_get(&r->w, i, &n); uint32_t id; const uint8_t *p; size_t pl;
    return o && !rv2_wire_get_record(o, n, &id, &p, &pl) && id == 0 && !rv2_wire_ctl_parse(p, pl, c);
}
static int reply_is(Rig *r, size_t i, int op, uint32_t id, int reason) {
    rv2_wire_ctl c; return nth_reply(r, i, &c) && c.op == op && c.id == id && (op != RV2_OP_REFUSE || c.reason == reason);
}
static rv2_wire_verdict data(Rig *r, uint32_t id, const char *s) {
    uint8_t b[64]; size_t n = rv2_wire_put_record(b, sizeof b, id, (const uint8_t *)s, strlen(s)); return feed(r, b, n);
}
#define DEVICE_TYPES "device-heartbeat,ecg-waveform-stream,ppg-pleth-waveform,time-sync,device-config"

int main(void) {
    Rig r; uint8_t b[RV2_WIRE_CTL_MAX]; rv2_wire_ctl c;

    /* ---- codec ---- */
    { uint8_t rec[16]; uint32_t id; const uint8_t *d; size_t dl;
      size_t n = rv2_wire_put_record(rec, sizeof rec, 0x80000007u, (const uint8_t *)"hi", 2);
      CHECK("wire_record_roundtrip_stream_id_first_le", n == 6 && rec[0] == 7 && rec[3] == 0x80 && !rv2_wire_get_record(rec, n, &id, &d, &dl) && id == 0x80000007u && dl == 2 && !memcmp(d, "hi", 2));
      CHECK("wire_record_shorter_than_4_rejected", rv2_wire_get_record(rec, 3, &id, &d, &dl) == -1 && rv2_wire_get_record(NULL, 9, &id, &d, &dl) == -1);
      CHECK("wire_record_buffer_too_small_rejected", rv2_wire_put_record(rec, 5, 1, (const uint8_t *)"hi", 2) == 0);
      CHECK("wire_empty_payload_record_ok", rv2_wire_put_record(rec, sizeof rec, 9, NULL, 0) == 4); }
    { size_t n = rv2_wire_build_open(b, sizeof b, 5, 0, "device-heartbeat");
      CHECK("wire_open_layout_exact", n == 11 + 16 && b[4] == RV2_OP_OPEN && b[5] == 5 && b[9] == 0 && b[10] == 16 && !memcmp(b + 11, "device-heartbeat", 16));
      CHECK("wire_accept_refuse_close_layout", rv2_wire_build_accept(b, sizeof b, 3) == 9 && b[4] == 3 && rv2_wire_build_refuse(b, sizeof b, 3, 7) == 10 && b[9] == 7 && rv2_wire_build_close(b, sizeof b, 3) == 9 && b[4] == 2);
      CHECK("wire_builders_refuse_bad_type_and_small_buffer", rv2_wire_build_open(b, sizeof b, 1, 0, "Bad_Type") == 0 && rv2_wire_build_open(b, 12, 1, 0, "device-heartbeat") == 0 && rv2_wire_build_open(b, sizeof b, 1, 0, NULL) == 0); }
    { const char *ok[] = { "a", "device-heartbeat", "x1-y2", "0" }; const char *bad[] = { "", "A", "a_b", "a b", "-a", "a-", "a--b", "a.b", "héllo" };
      int good = 1, rej = 1; char long64[65]; memset(long64, 'a', 64); long64[64] = 0; char long63[64]; memset(long63, 'a', 63); long63[63] = 0;
      for (size_t i = 0; i < 4; i++) good &= rv2_wire_type_valid((const uint8_t *)ok[i], strlen(ok[i]));
      for (size_t i = 0; i < 9; i++) rej &= !rv2_wire_type_valid((const uint8_t *)bad[i], strlen(bad[i]));
      CHECK("wire_type_validation_accepts_good_names", good && rv2_wire_type_valid((const uint8_t *)long63, 63));
      CHECK("wire_type_validation_rejects_bad_names", rej && !rv2_wire_type_valid((const uint8_t *)long64, 64) && !rv2_wire_type_valid(NULL, 3));
      const uint8_t nul[] = { 'a', 0, 'b' }; CHECK("wire_type_validation_rejects_embedded_nul", !rv2_wire_type_valid(nul, 3)); }
    { uint8_t p[40];
      p[0] = 1; p[1] = 1; p[2] = p[3] = p[4] = 0; p[5] = 0; p[6] = 4; memcpy(p + 7, "time", 4);
      CHECK("wire_ctl_parse_open_ok", rv2_wire_ctl_parse(p, 11, &c) == 0 && c.id == 1 && !strcmp(c.type, "time") && !c.initiator_server);
      CHECK("wire_ctl_parse_rejects_trailing_byte", rv2_wire_ctl_parse(p, 12, &c) == -1);
      CHECK("wire_ctl_parse_rejects_truncated_type", rv2_wire_ctl_parse(p, 10, &c) == -1 && rv2_wire_ctl_parse(p, 6, &c) == -1 && rv2_wire_ctl_parse(p, 0, &c) == -1);
      p[5] = 2; CHECK("wire_ctl_parse_rejects_bad_initiator_byte", rv2_wire_ctl_parse(p, 11, &c) == -1); p[5] = 0;
      p[7] = 'T'; CHECK("wire_ctl_parse_rejects_uppercase_type", rv2_wire_ctl_parse(p, 11, &c) == -1); p[7] = 't';
      p[0] = 9; CHECK("wire_ctl_parse_rejects_unknown_op", rv2_wire_ctl_parse(p, 5, &c) == -1);
      p[0] = 3; CHECK("wire_ctl_parse_accept_needs_exactly_5_bytes", rv2_wire_ctl_parse(p, 5, &c) == 0 && rv2_wire_ctl_parse(p, 6, &c) == -1 && rv2_wire_ctl_parse(p, 4, &c) == -1);
      p[0] = 4; CHECK("wire_ctl_parse_refuse_needs_exactly_6_bytes", rv2_wire_ctl_parse(p, 6, &c) == 0 && rv2_wire_ctl_parse(p, 5, &c) == -1); }

    /* ---- classical stream: accepted, data delivered, no escalation ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      CHECK("wire_classical_open_is_consumed_and_accepted", open_ty(&r, 1, 0, "device-heartbeat") == RV2_WIRE_CONSUMED && rv2_wire_out_count(&r.w) == 1 && reply_is(&r, 0, RV2_OP_ACCEPT, 1, 0));
      rv2_wire_out_clear(&r.w);
      uint32_t id = 0; const uint8_t *d = NULL; size_t dl = 0; uint8_t rec[32]; size_t n = rv2_wire_put_record(rec, sizeof rec, 1, (const uint8_t *)"beat", 4);
      CHECK("wire_data_on_open_stream_delivered_with_id", rv2_wire_on_plaintext(&r.w, rec, n, T, &id, &d, &dl) == RV2_WIRE_DELIVER && id == 1 && dl == 4 && !memcmp(d, "beat", 4));
      CHECK("wire_classical_stream_never_calls_escalate", r.esc.calls == 0 && rv2_wire_first_open(&r.w) == 1 && rv2_wire_stream_open(&r.w, 1) && !rv2_wire_stream_open(&r.w, 2)); }

    /* ---- T-14 over the wire (sync escalation) ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w);
      CHECK("T-14_wire_ecg_open_escalates_once_then_accepts", open_ty(&r, 2, 0, "ecg-waveform-stream") == RV2_WIRE_CONSUMED && r.esc.calls == 1 && r.esc.last == 2 && reply_is(&r, 0, RV2_OP_ACCEPT, 2, 0));
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("T-14_wire_session_is_pq_after_escalation_and_heartbeat_still_open", m == RV2_MODE_PQ && rv2_wire_stream_open(&r.w, 1) && rv2_wire_stream_open(&r.w, 2));
      rv2_wire_out_clear(&r.w);
      open_ty(&r, 3, 0, "ppg-pleth-waveform");
      CHECK("T-17_wire_second_pq_stream_no_second_escalation", r.esc.calls == 1 && reply_is(&r, 0, RV2_OP_ACCEPT, 3, 0)); }

    /* ---- async escalation: stream held, data dropped until finished (no data before the switch) ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 2);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w);
      open_ty(&r, 2, 0, "ecg-waveform-stream");
      CHECK("wire_async_escalation_holds_stream_no_accept_yet", r.esc.calls == 1 && rv2_wire_out_count(&r.w) == 0 && r.w.escalating && !rv2_wire_stream_open(&r.w, 2));
      CHECK("T-14_wire_ecg_data_before_switch_is_dropped_heartbeat_flows", data(&r, 2, "vitals") == RV2_WIRE_DROP && data(&r, 1, "beat") == RV2_WIRE_DELIVER && r.w.dropped == 1);
      open_ty(&r, 3, 0, "ppg-pleth-waveform");
      CHECK("T-18_wire_second_pq_open_while_escalating_waits_without_second_call", r.esc.calls == 1 && rv2_wire_out_count(&r.w) == 0);
      CHECK("wire_escalation_finished_ok_releases_held_streams", rv2_wire_escalation_finished(&r.w, 1, T) == 0 && rv2_wire_out_count(&r.w) == 2 && reply_is(&r, 0, RV2_OP_ACCEPT, 2, 0) && reply_is(&r, 1, RV2_OP_ACCEPT, 3, 0) && data(&r, 2, "vitals") == RV2_WIRE_DELIVER && !r.w.fatal);
      CHECK("wire_escalation_finished_twice_rejected", rv2_wire_escalation_finished(&r.w, 1, T) == -1); }

    /* ---- failure rule ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 1);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w);
      rv2_wire_verdict v = open_ty(&r, 2, 0, "ecg-waveform-stream"); rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("T-24_wire_sync_escalation_failure_refuses_stream_and_closes_session", v == RV2_WIRE_FATAL && r.w.fatal && reply_is(&r, 0, RV2_OP_REFUSE, 2, RV2_WR_ESCALATION_FAILED));
      CHECK("T-24_wire_failure_leaves_no_pq_state", m == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(r.eng, r.sid, 2) == -1 && !rv2_wire_stream_open(&r.w, 2));
      CHECK("T-24_wire_after_fatal_everything_is_fatal", data(&r, 1, "x") == RV2_WIRE_FATAL); }
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 2);
      open_ty(&r, 2, 0, "ecg-waveform-stream"); open_ty(&r, 3, 0, "ppg-pleth-waveform");
      rv2_wire_escalation_finished(&r.w, 0, T);
      CHECK("T-24_wire_async_failure_refuses_every_held_pq_stream", r.w.fatal && rv2_wire_out_count(&r.w) == 2 && reply_is(&r, 0, RV2_OP_REFUSE, 2, RV2_WR_ESCALATION_FAILED) && reply_is(&r, 1, RV2_OP_REFUSE, 3, RV2_WR_ESCALATION_FAILED));
      CHECK("wire_finished_without_escalation_is_rejected", rv2_wire_escalation_finished(&r.w, 1, T) == -1); }
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 99);   /* unknown callback result counts as failure */
      CHECK("wire_unknown_callback_result_is_failure", open_ty(&r, 2, 0, "ecg-waveform-stream") == RV2_WIRE_FATAL);
      Rig q; rig(&q, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0); q.w.escalate = NULL;
      CHECK("wire_missing_escalate_callback_is_failure_not_crash", open_ty(&q, 2, 0, "ecg-waveform-stream") == RV2_WIRE_FATAL && reply_is(&q, 0, RV2_OP_REFUSE, 2, RV2_WR_ESCALATION_FAILED)); }

    /* ---- held-stream timeout ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 2);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w); T = 1000;
      open_ty(&r, 2, 0, "ecg-waveform-stream");
      CHECK("wire_poll_before_timeout_keeps_held_stream", rv2_wire_poll(&r.w, T + RV2_WIRE_HELD_TIMEOUT_MS - 1) == 0 && rv2_wire_out_count(&r.w) == 0);
      CHECK("wire_held_stream_times_out_with_refuse", rv2_wire_poll(&r.w, T + RV2_WIRE_HELD_TIMEOUT_MS) == 1 && reply_is(&r, 0, RV2_OP_REFUSE, 2, RV2_WR_HELD_TIMEOUT) && rv2_stream_data_allowed(r.eng, r.sid, 2) == -1);
      CHECK("wire_timeout_does_not_touch_other_streams", rv2_wire_stream_open(&r.w, 1) && data(&r, 1, "b") == RV2_WIRE_DELIVER);
      rv2_wire_out_clear(&r.w);
      CHECK("wire_late_escalation_success_does_not_revive_expired_stream", rv2_wire_escalation_finished(&r.w, 1, T + 9000) == 0 && rv2_wire_out_count(&r.w) == 0 && !rv2_wire_stream_open(&r.w, 2));
      T = 0; }

    /* ---- engine refusals mapped to wire reasons ---- */
    { rig(&r, "room-sensor", "device-heartbeat,time-sync", 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, 1, 0, "mystery-stream");
      CHECK("wire_refuse_type_undefined", reply_is(&r, 0, RV2_OP_REFUSE, 1, RV2_WR_TYPE_UNDEFINED)); rv2_wire_out_clear(&r.w);
      open_ty(&r, 2, 0, "ecg-waveform-stream");
      CHECK("T-19_wire_refuse_type_not_in_manifest", reply_is(&r, 0, RV2_OP_REFUSE, 2, RV2_WR_NOT_IN_MANIFEST) && r.esc.calls == 0); rv2_wire_out_clear(&r.w);
      open_ty(&r, 3, 0, "firmware-image-download");
      CHECK("wire_refuse_wrong_initiator_from_engine_or_manifest", rv2_wire_out_count(&r.w) == 1 && (reply_is(&r, 0, RV2_OP_REFUSE, 3, RV2_WR_WRONG_INITIATOR) || reply_is(&r, 0, RV2_OP_REFUSE, 3, RV2_WR_NOT_IN_MANIFEST))); }
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 0, RV2_PEER_DEVICE, 0);
      open_ty(&r, 1, 0, "ecg-waveform-stream");
      CHECK("T-20_wire_refuse_peer_cannot_pq_no_escalation_no_forwarding", reply_is(&r, 0, RV2_OP_REFUSE, 1, RV2_WR_PEER_CANNOT_PQ) && r.esc.calls == 0 && data(&r, 1, "x") == RV2_WIRE_DROP); }

    /* ---- server peer: T-20b over the wire ---- */
    { rig(&r, "infusion-pump", "device-heartbeat", 1, 1, RV2_PEER_SERVER, 0);
      CHECK("T-20b_wire_server_opens_firmware_escalates_then_accepts", open_ty(&r, RV2_STREAM_SERVER_BIT | 1, 1, "firmware-image-download") == RV2_WIRE_CONSUMED && r.esc.calls == 1 && reply_is(&r, 0, RV2_OP_ACCEPT, RV2_STREAM_SERVER_BIT | 1, 0)); rv2_wire_out_clear(&r.w);
      open_ty(&r, RV2_STREAM_SERVER_BIT | 2, 1, "mystery-stream");
      CHECK("T-20b_wire_undefined_server_side_type_refused", reply_is(&r, 0, RV2_OP_REFUSE, RV2_STREAM_SERVER_BIT | 2, RV2_WR_TYPE_UNDEFINED)); rv2_wire_out_clear(&r.w);
      open_ty(&r, 5, 0, "device-heartbeat");
      CHECK("wire_server_peer_cannot_open_device_initiated_stream", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_WRONG_INITIATOR) || reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_BAD_STREAM_ID)); }

    /* ---- id space / role checks ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, RV2_STREAM_SERVER_BIT | 1, 1, "device-heartbeat");
      CHECK("wire_device_peer_cannot_open_server_initiated_stream", reply_is(&r, 0, RV2_OP_REFUSE, RV2_STREAM_SERVER_BIT | 1, RV2_WR_WRONG_INITIATOR)); rv2_wire_out_clear(&r.w);
      open_ty(&r, RV2_STREAM_SERVER_BIT | 2, 0, "device-heartbeat");
      CHECK("wire_server_bit_must_match_initiator", reply_is(&r, 0, RV2_OP_REFUSE, RV2_STREAM_SERVER_BIT | 2, RV2_WR_BAD_STREAM_ID)); rv2_wire_out_clear(&r.w);
      open_ty(&r, 0, 0, "device-heartbeat");
      CHECK("wire_stream_id_zero_cannot_be_opened", reply_is(&r, 0, RV2_OP_REFUSE, 0, RV2_WR_BAD_STREAM_ID) && !r.w.fatal); }

    /* ---- duplicate id ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, 4, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w);
      open_ty(&r, 4, 0, "time-sync");
      CHECK("wire_duplicate_stream_id_refused_original_unharmed", reply_is(&r, 0, RV2_OP_REFUSE, 4, RV2_WR_STREAM_ID_IN_USE) && data(&r, 4, "x") == RV2_WIRE_DELIVER && !r.w.fatal); }

    /* ---- stream table cap ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0); int ok = 1;
      for (uint32_t i = 1; i <= RV2_WIRE_MAX_STREAMS; i++) { open_ty(&r, i, 0, "device-heartbeat"); ok &= reply_is(&r, 0, RV2_OP_ACCEPT, i, 0); rv2_wire_out_clear(&r.w); }
      CHECK("wire_table_holds_exactly_cap_streams", ok);
      open_ty(&r, 1000, 0, "device-heartbeat");
      CHECK("wire_stream_past_cap_refused_table_full", reply_is(&r, 0, RV2_OP_REFUSE, 1000, RV2_WR_TABLE_FULL) && !r.w.fatal);
      CHECK("wire_table_full_does_not_reach_the_engine", rv2_stream_data_allowed(r.eng, r.sid, 1000) == -1); rv2_wire_out_clear(&r.w);
      size_t n = rv2_wire_build_close(b, sizeof b, 7); feed(&r, b, n);
      open_ty(&r, 1001, 0, "device-heartbeat");
      CHECK("wire_closing_a_stream_frees_a_slot", reply_is(&r, 0, RV2_OP_ACCEPT, 1001, 0)); }

    /* ---- strict validation on the gateway ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      size_t n = rv2_wire_build_open(b, sizeof b, 1, 0, "device-heartbeat"); b[10] = 17;   /* length says 17, 16 present */
      rv2_wire_verdict v = feed(&r, b, n);
      CHECK("wire_open_type_length_mismatch_refused_malformed", v == RV2_WIRE_CONSUMED && reply_is(&r, 0, RV2_OP_REFUSE, 1, RV2_WR_MALFORMED) && !r.w.fatal); rv2_wire_out_clear(&r.w);
      n = rv2_wire_build_open(b, sizeof b, 2, 0, "device-heartbeat"); b[n++] = 'x';
      feed(&r, b, n); CHECK("wire_open_with_trailing_byte_refused_malformed", reply_is(&r, 0, RV2_OP_REFUSE, 2, RV2_WR_MALFORMED)); rv2_wire_out_clear(&r.w);
      n = rv2_wire_build_open(b, sizeof b, 3, 0, "device-heartbeat"); b[11] = 'D';
      feed(&r, b, n); CHECK("wire_open_with_uppercase_type_refused_malformed", reply_is(&r, 0, RV2_OP_REFUSE, 3, RV2_WR_MALFORMED)); rv2_wire_out_clear(&r.w);
      n = rv2_wire_build_open(b, sizeof b, 4, 0, "device-heartbeat"); b[9] = 2;
      feed(&r, b, n); CHECK("wire_open_with_bad_initiator_byte_refused_malformed", reply_is(&r, 0, RV2_OP_REFUSE, 4, RV2_WR_MALFORMED)); rv2_wire_out_clear(&r.w);
      n = rv2_wire_build_open(b, sizeof b, 5, 0, "device-heartbeat");
      feed(&r, b, 8); CHECK("wire_open_truncated_before_type_len_refused_or_fatal", r.w.fatal || reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_MALFORMED)); 
      CHECK("wire_malformed_opens_never_reach_the_engine", rv2_stream_data_allowed(r.eng, r.sid, 1) == -1 && rv2_stream_data_allowed(r.eng, r.sid, 3) == -1 && r.w.malformed >= 4); }

    /* ---- garbage on the control stream ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      const uint8_t sh[3] = { 1, 2, 3 };
      CHECK("wire_record_shorter_than_4_is_fatal", feed(&r, sh, 3) == RV2_WIRE_FATAL);
      rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      const uint8_t empty[4] = { 0, 0, 0, 0 };
      CHECK("wire_empty_control_payload_is_fatal", feed(&r, empty, 4) == RV2_WIRE_FATAL);
      rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      const uint8_t unk[5] = { 0, 0, 0, 0, 77 };
      CHECK("wire_unknown_control_op_is_fatal", feed(&r, unk, 5) == RV2_WIRE_FATAL);
      rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      const uint8_t ocl[6] = { 0, 0, 0, 0, 2, 1 };
      CHECK("wire_malformed_close_is_fatal", feed(&r, ocl, 6) == RV2_WIRE_FATAL); }

    /* ---- close, accept/refuse from peer, drops ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_out_clear(&r.w);
      size_t n = rv2_wire_build_close(b, sizeof b, 1);
      CHECK("wire_close_known_stream_frees_it_and_engine_entry", feed(&r, b, n) == RV2_WIRE_CONSUMED && !rv2_wire_stream_open(&r.w, 1) && rv2_stream_data_allowed(r.eng, r.sid, 1) == -1);
      CHECK("wire_data_after_close_is_dropped", data(&r, 1, "late") == RV2_WIRE_DROP);
      n = rv2_wire_build_close(b, sizeof b, 99);
      CHECK("wire_close_unknown_stream_is_ignored_and_counted", feed(&r, b, n) == RV2_WIRE_CONSUMED && r.w.malformed == 1 && !r.w.fatal);
      n = rv2_wire_build_accept(b, sizeof b, 1);
      CHECK("wire_unsolicited_accept_from_peer_ignored", feed(&r, b, n) == RV2_WIRE_CONSUMED && rv2_wire_out_count(&r.w) == 0); }
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0); rv2_wire_verdict v = RV2_WIRE_DROP;
      CHECK("wire_data_on_never_opened_stream_dropped", data(&r, 42, "x") == RV2_WIRE_DROP && r.w.dropped == 1);
      for (int i = 0; i < RV2_WIRE_MAX_DROPS + 5 && v != RV2_WIRE_FATAL; i++) v = data(&r, 42, "x");
      CHECK("wire_endless_data_on_unopened_stream_closes_session", v == RV2_WIRE_FATAL && r.w.fatal); }

    /* ---- session end and null safety ---- */
    { rig(&r, "bedside-monitor", DEVICE_TYPES, 1, 1, RV2_PEER_DEVICE, 0);
      open_ty(&r, 1, 0, "device-heartbeat"); rv2_wire_close(&r.w);
      rv2_open_result o; rv2_open_stream(r.eng, r.sid, 9, "device-heartbeat", RV2_INIT_DEVICE, &o);
      CHECK("wire_close_ends_engine_session", o.action == RV2_ACT_REFUSE && o.reason == RV2_REJ_BAD_SESSION && !rv2_wire_stream_open(&r.w, 1));
      CHECK("wire_null_arguments_fail_safely", rv2_wire_on_plaintext(NULL, b, 9, 0, NULL, NULL, NULL) == RV2_WIRE_FATAL && rv2_wire_poll(NULL, 0) == 0 && rv2_wire_out_count(NULL) == 0 && rv2_wire_out_get(NULL, 0, NULL) == NULL && rv2_wire_first_open(NULL) == 0 && rv2_wire_escalation_finished(NULL, 1, 0) == -1);
      rv2_wire_close(NULL); rv2_wire_out_clear(NULL); }

    /* ---- peer side ---- */
    { rv2_wire_peer p; memset(&p, 0, sizeof p); uint8_t pl[16];
      rv2_wire_peer_note_request(&p, 7); rv2_wire_peer_note_request(&p, 8);
      size_t n = rv2_wire_build_accept(b, sizeof b, 7);
      CHECK("peer_accept_marks_stream_accepted", rv2_wire_peer_on_ctl(&p, b + 4, n - 4, &c) == RV2_OP_ACCEPT && rv2_wire_peer_accepted(&p, 7) && rv2_wire_peer_first_accepted(&p) == 7);
      n = rv2_wire_build_refuse(b, sizeof b, 8, RV2_WR_TYPE_UNDEFINED);
      CHECK("peer_refuse_marks_stream_refused", rv2_wire_peer_on_ctl(&p, b + 4, n - 4, &c) == RV2_OP_REFUSE && c.reason == RV2_WR_TYPE_UNDEFINED && !rv2_wire_peer_accepted(&p, 8));
      n = rv2_wire_build_accept(b, sizeof b, 99);
      CHECK("peer_unsolicited_accept_rejected", rv2_wire_peer_on_ctl(&p, b + 4, n - 4, &c) == -1 && !rv2_wire_peer_accepted(&p, 99));
      memset(pl, 0, sizeof pl); pl[0] = 3;
      CHECK("peer_malformed_ctl_rejected", rv2_wire_peer_on_ctl(&p, pl, 3, &c) == -1);
      CHECK("wire_reason_names", !strcmp(rv2_wire_reason_name(RV2_WR_TABLE_FULL), "table_full") && !strcmp(rv2_wire_reason_name(200), "unknown")); }

    return tu_fail ? 1 : 0;
}
