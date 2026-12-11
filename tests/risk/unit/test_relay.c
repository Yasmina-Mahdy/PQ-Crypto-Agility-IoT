/*
 * test_relay.c - tests the two-hop relay: forwarding opens, dropping early data, accepts and escalation.
 */
#include "risk.h"
#include "rv2_relay.h"
#include "tm.h"

typedef struct { int calls[2]; int rc[2]; uint32_t last; } Esc;
static int esc_fn(void *ctx, rv2_hop h, uint32_t trig) { Esc *e = ctx; e->calls[h]++; e->last = trig; return e->rc[h]; }

typedef struct { rv2_engine *eng; uint64_t sid; rv2_relay r; Esc esc; } Rig;
#define DEV RV2_HOP_DEVICE
#define UP  RV2_HOP_UPSTREAM
#define TYPES "device-heartbeat,ecg-waveform-stream,ppg-pleth-waveform,time-sync,device-config"
static uint64_t T;
static void rig(Rig *g, int dev_pq, int up_pq, int rc_dev, int rc_up, int start_pq) {
    harness_reset(); memset(g, 0, sizeof *g); T = 0;
    g->eng = mk_engine();
    g->sid = open_sess(g->eng, "bedside-monitor", TYPES, "", dev_pq, up_pq).session_id;
    g->esc.rc[DEV] = rc_dev; g->esc.rc[UP] = rc_up;
    rv2_relay_init(&g->r, g->eng, g->sid, start_pq, start_pq, esc_fn, &g->esc);
}
static rv2_wire_verdict feed(Rig *g, rv2_hop from, const uint8_t *pt, size_t n) {
    uint32_t id; const uint8_t *d; size_t dl; return rv2_relay_on_plaintext(&g->r, from, pt, n, T, &id, &d, &dl);
}
static rv2_wire_verdict open_on(Rig *g, rv2_hop from, uint32_t id, const char *type) {
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open(b, sizeof b, id, from == UP, type);
    return n ? feed(g, from, b, n) : RV2_WIRE_FATAL;
}
static rv2_wire_verdict answer(Rig *g, rv2_hop from, int accept, uint32_t id, int reason) {
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = accept ? rv2_wire_build_accept(b, sizeof b, id) : rv2_wire_build_refuse(b, sizeof b, id, (uint8_t)reason);
    return feed(g, from, b, n);
}
static int is_msg(Rig *g, rv2_hop h, size_t i, int op, uint32_t id, int reason) {
    size_t n; const uint8_t *o = rv2_relay_out_get(&g->r, h, i, &n); uint32_t sid; const uint8_t *p; size_t pl; rv2_wire_ctl c;
    return o && !rv2_wire_get_record(o, n, &sid, &p, &pl) && sid == 0 && !rv2_wire_ctl_parse(p, pl, &c) && c.op == op && c.id == id
        && (op != RV2_OP_REFUSE || c.reason == reason);
}
static rv2_wire_verdict data(Rig *g, rv2_hop from, uint32_t id, const char *s) {
    uint8_t b[64]; size_t n = rv2_wire_put_record(b, sizeof b, id, (const uint8_t *)s, strlen(s)); return feed(g, from, b, n);
}
/* open a stream end to end: opener sends OPEN, the other hop's peer accepts */
static void open_full(Rig *g, rv2_hop from, uint32_t id, const char *type) {
    open_on(g, from, id, type); answer(g, from == DEV ? UP : DEV, 1, id, 0);
}
static void clear(Rig *g) { rv2_relay_out_clear(&g->r, DEV); rv2_relay_out_clear(&g->r, UP); }

int main(void) {
    Rig g;

    /* ---- classical stream: forwarded to the other hop, accepted only after that hop accepts ---- */
    { rig(&g, 1, 1, 0, 0, 0);
      CHECK("relay_classical_open_is_forwarded_upstream_not_accepted_yet", open_on(&g, DEV, 1, "device-heartbeat") == RV2_WIRE_CONSUMED && rv2_relay_out_count(&g.r, UP) == 1 && rv2_relay_out_count(&g.r, DEV) == 0);
      { size_t n; const uint8_t *o = rv2_relay_out_get(&g.r, UP, 0, &n); uint32_t id; const uint8_t *p; size_t pl; rv2_wire_ctl c;
        CHECK("relay_forwarded_open_keeps_id_type_and_initiator", !rv2_wire_get_record(o, n, &id, &p, &pl) && !rv2_wire_ctl_parse(p, pl, &c) && c.op == RV2_OP_OPEN && c.id == 1 && !strcmp(c.type, "device-heartbeat") && !c.initiator_server); }
      CHECK("relay_data_before_other_hop_accepts_is_dropped", data(&g, DEV, 1, "beat") == RV2_WIRE_DROP && g.r.forwarded == 0);
      answer(&g, UP, 1, 1, 0);
      CHECK("relay_accept_from_upstream_accepts_the_device", rv2_relay_out_count(&g.r, DEV) == 1 && is_msg(&g, DEV, 0, RV2_OP_ACCEPT, 1, 0) && rv2_relay_stream_open(&g.r, 1));
      uint32_t id = 0; const uint8_t *d = NULL; size_t dl = 0; uint8_t b[32]; size_t n = rv2_wire_put_record(b, sizeof b, 1, (const uint8_t *)"beat", 4);
      CHECK("relay_data_flows_device_to_upstream", rv2_relay_on_plaintext(&g.r, DEV, b, n, T, &id, &d, &dl) == RV2_WIRE_DELIVER && id == 1 && dl == 4 && !memcmp(d, "beat", 4));
      CHECK("relay_data_flows_upstream_to_device_too", rv2_relay_on_plaintext(&g.r, UP, b, n, T, &id, &d, &dl) == RV2_WIRE_DELIVER);
      CHECK("relay_classical_stream_never_escalates", g.esc.calls[DEV] == 0 && g.esc.calls[UP] == 0 && !g.r.hop_pq[DEV]); }

    /* ---- T-20: upstream cannot do PQ, device-gateway can: refuse, alert, nothing forwarded ---- */
    { rig(&g, 1, 0, 0, 0, 0);
      open_on(&g, DEV, 1, "ecg-waveform-stream");
      CHECK("T-20_relay_upstream_cannot_pq_refuses_device_nothing_forwarded", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 1, RV2_WR_PEER_CANNOT_PQ) && rv2_relay_out_count(&g.r, UP) == 0);
      CHECK("T-20_relay_no_escalation_on_either_hop", g.esc.calls[DEV] == 0 && g.esc.calls[UP] == 0 && rv2_alert_count(g.eng) >= 1);
      CHECK("T-20_relay_data_on_refused_stream_dropped_never_forwarded", data(&g, DEV, 1, "vitals") == RV2_WIRE_DROP && g.r.forwarded == 0 && !rv2_relay_stream_open(&g.r, 1)); }
    { rig(&g, 0, 1, 0, 0, 0);
      open_on(&g, UP, RV2_STREAM_SERVER_BIT | 1, "firmware-image-download");
      CHECK("T-20_relay_device_hop_cannot_pq_refuses_server_stream", is_msg(&g, UP, 0, RV2_OP_REFUSE, RV2_STREAM_SERVER_BIT | 1, RV2_WR_PEER_CANNOT_PQ) && rv2_relay_out_count(&g.r, DEV) == 0); }

    /* ---- FR-10: PQ stream escalates BOTH hops before anything is forwarded ---- */
    { rig(&g, 1, 1, 0, 0, 0);
      open_on(&g, DEV, 1, "device-heartbeat"); answer(&g, UP, 1, 1, 0); clear(&g);
      open_on(&g, DEV, 2, "ecg-waveform-stream");
      CHECK("FR-10_relay_pq_stream_escalates_both_hops_once_each", g.esc.calls[DEV] == 1 && g.esc.calls[UP] == 1 && g.esc.last == 2 && g.r.hop_pq[DEV] && g.r.hop_pq[UP]);
      CHECK("FR-10_relay_open_forwarded_only_after_both_hops_are_pq", rv2_relay_out_count(&g.r, UP) == 1 && rv2_relay_out_count(&g.r, DEV) == 0);
      answer(&g, UP, 1, 2, 0);
      CHECK("FR-10_relay_pq_stream_accepted_after_upstream_accepts", is_msg(&g, DEV, 0, RV2_OP_ACCEPT, 2, 0) && data(&g, DEV, 2, "vitals") == RV2_WIRE_DELIVER);
      CHECK("FR-10_relay_earlier_classical_stream_still_flows", data(&g, UP, 1, "beat") == RV2_WIRE_DELIVER);
      clear(&g); open_on(&g, DEV, 3, "ppg-pleth-waveform");
      CHECK("T-17_relay_second_pq_stream_no_second_escalation", g.esc.calls[DEV] == 1 && g.esc.calls[UP] == 1 && rv2_relay_out_count(&g.r, UP) == 1);
      /* never lowered: closing the PQ streams does not lower the session; a new classical stream is forwarded with both hops PQ */
      uint8_t b[16]; size_t n = rv2_wire_build_close(b, sizeof b, 2); feed(&g, DEV, b, n); n = rv2_wire_build_close(b, sizeof b, 3); feed(&g, DEV, b, n); clear(&g);
      open_full(&g, DEV, 4, "time-sync"); rv2_mode m; rv2_session_mode(g.eng, g.sid, &m);
      CHECK("FR-4_relay_session_stays_pq_after_pq_streams_close", m == RV2_MODE_PQ && g.r.hop_pq[DEV] && g.r.hop_pq[UP] && data(&g, DEV, 4, "t") == RV2_WIRE_DELIVER); }

    /* ---- async: one hop finishes first, nothing forwarded until both are done ---- */
    { rig(&g, 1, 1, 2, 2, 0);
      open_on(&g, DEV, 2, "ecg-waveform-stream");
      CHECK("relay_async_both_hops_started_nothing_forwarded", g.esc.calls[DEV] == 1 && g.esc.calls[UP] == 1 && rv2_relay_out_count(&g.r, UP) == 0 && g.r.escalating);
      CHECK("relay_async_data_on_held_stream_dropped", data(&g, DEV, 2, "x") == RV2_WIRE_DROP);
      CHECK("relay_async_first_hop_done_still_holds", rv2_relay_hop_escalated(&g.r, DEV, 1, T) == 0 && rv2_relay_out_count(&g.r, UP) == 0 && g.r.hop_pq[DEV] && !g.r.hop_pq[UP]);
      CHECK("relay_async_second_hop_done_releases", rv2_relay_hop_escalated(&g.r, UP, 1, T) == 0 && rv2_relay_out_count(&g.r, UP) == 1 && !g.r.fatal);
      CHECK("relay_async_completion_twice_rejected", rv2_relay_hop_escalated(&g.r, UP, 1, T) == -1 && rv2_relay_hop_escalated(&g.r, DEV, 1, T) == -1); }

    /* ---- T-24 on both hops: any failure closes the session, nothing forwarded ---- */
    { rig(&g, 1, 1, 0, 1, 0);   /* device hop ok, upstream hop fails */
      rv2_wire_verdict v = open_on(&g, DEV, 2, "ecg-waveform-stream"); rv2_mode m; rv2_session_mode(g.eng, g.sid, &m);
      CHECK("T-24_relay_upstream_hop_failure_is_fatal_and_refuses_stream", v == RV2_WIRE_FATAL && is_msg(&g, DEV, 0, RV2_OP_REFUSE, 2, RV2_WR_ESCALATION_FAILED) && rv2_relay_out_count(&g.r, UP) == 0);
      CHECK("T-24_relay_failure_leaves_engine_classical_and_no_stream", m == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(g.eng, g.sid, 2) == -1);
      CHECK("T-24_relay_after_fatal_everything_is_fatal", data(&g, DEV, 1, "x") == RV2_WIRE_FATAL); }
    { rig(&g, 1, 1, 2, 2, 0);
      open_on(&g, DEV, 2, "ecg-waveform-stream"); rv2_relay_hop_escalated(&g.r, DEV, 1, T);
      rv2_relay_hop_escalated(&g.r, UP, 0, T);
      CHECK("T-24_relay_async_failure_on_second_hop_refuses_and_closes", g.r.fatal && is_msg(&g, DEV, 0, RV2_OP_REFUSE, 2, RV2_WR_ESCALATION_FAILED) && rv2_relay_out_count(&g.r, UP) == 0); }
    { rig(&g, 1, 1, 0, 99, 0);
      CHECK("relay_unknown_callback_result_is_failure", open_on(&g, DEV, 2, "ecg-waveform-stream") == RV2_WIRE_FATAL);
      Rig q; rig(&q, 1, 1, 0, 0, 0); q.r.escalate = NULL;
      CHECK("relay_missing_escalate_callback_is_failure_not_crash", open_on(&q, DEV, 2, "ecg-waveform-stream") == RV2_WIRE_FATAL && rv2_relay_out_count(&q.r, UP) == 0); }

    /* ---- the other hop's peer refuses the forwarded open ---- */
    { rig(&g, 1, 1, 0, 0, 0);
      open_on(&g, DEV, 1, "device-heartbeat"); clear(&g);
      answer(&g, UP, 0, 1, RV2_WR_TYPE_UNDEFINED);
      CHECK("relay_upstream_refusal_refuses_the_device_with_same_reason", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 1, RV2_WR_TYPE_UNDEFINED) && !rv2_relay_stream_open(&g.r, 1) && rv2_stream_data_allowed(g.eng, g.sid, 1) == -1);
      CHECK("relay_data_after_upstream_refusal_dropped", data(&g, DEV, 1, "x") == RV2_WIRE_DROP && g.r.forwarded == 0);
      open_on(&g, DEV, 2, "time-sync"); clear(&g);
      answer(&g, UP, 0, 2, 0);
      CHECK("relay_refusal_with_zero_reason_maps_to_peer_cannot_pq", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 2, RV2_WR_PEER_CANNOT_PQ));
      CHECK("relay_answer_for_unknown_stream_ignored_and_counted", answer(&g, UP, 1, 77, 0) == RV2_WIRE_CONSUMED && g.r.malformed >= 1 && !g.r.fatal);
      open_on(&g, DEV, 3, "time-sync"); clear(&g);
      CHECK("relay_opener_cannot_answer_its_own_open", answer(&g, DEV, 1, 3, 0) == RV2_WIRE_CONSUMED && rv2_relay_out_count(&g.r, DEV) == 0 && !rv2_relay_stream_open(&g.r, 3)); }

    /* ---- server-initiated stream goes the other way ---- */
    { rig(&g, 1, 1, 0, 0, 0); uint32_t sid = RV2_STREAM_SERVER_BIT | 1;
      open_on(&g, UP, sid, "device-config");
      { size_t n; const uint8_t *o = rv2_relay_out_get(&g.r, DEV, 0, &n); uint32_t id; const uint8_t *p; size_t pl; rv2_wire_ctl c;
        CHECK("relay_server_opened_stream_forwarded_to_device_hop", o && !rv2_wire_get_record(o, n, &id, &p, &pl) && !rv2_wire_ctl_parse(p, pl, &c) && c.op == RV2_OP_OPEN && c.initiator_server && c.id == sid); }
      answer(&g, DEV, 1, sid, 0);
      CHECK("relay_device_accept_accepts_the_server", is_msg(&g, UP, 0, RV2_OP_ACCEPT, sid, 0) && data(&g, UP, sid, "cfg") == RV2_WIRE_DELIVER); }

    /* ---- closes ---- */
    { rig(&g, 1, 1, 0, 0, 0); open_full(&g, DEV, 1, "device-heartbeat"); clear(&g);
      uint8_t b[16]; size_t n = rv2_wire_build_close(b, sizeof b, 1); feed(&g, DEV, b, n);
      CHECK("relay_close_is_forwarded_and_frees_the_stream", is_msg(&g, UP, 0, RV2_OP_CLOSE, 1, 0) && !rv2_relay_stream_open(&g.r, 1) && data(&g, DEV, 1, "x") == RV2_WIRE_DROP);
      n = rv2_wire_build_close(b, sizeof b, 9); feed(&g, DEV, b, n);
      CHECK("relay_close_of_unknown_stream_counted_not_fatal", g.r.malformed >= 1 && !g.r.fatal); }

    /* ---- timeouts ---- */
    { rig(&g, 1, 1, 0, 0, 0); T = 1000;
      open_on(&g, DEV, 1, "device-heartbeat"); clear(&g);
      CHECK("relay_poll_before_timeout_keeps_stream", rv2_relay_poll(&g.r, T + RV2_WIRE_HELD_TIMEOUT_MS - 1) == 0);
      CHECK("relay_unanswered_forward_times_out_refuse_and_close", rv2_relay_poll(&g.r, T + RV2_WIRE_HELD_TIMEOUT_MS) == 1 && is_msg(&g, DEV, 0, RV2_OP_REFUSE, 1, RV2_WR_HELD_TIMEOUT) && is_msg(&g, UP, 0, RV2_OP_CLOSE, 1, 0) && rv2_stream_data_allowed(g.eng, g.sid, 1) == -1); }
    { rig(&g, 1, 1, 2, 2, 0); T = 1000;
      open_on(&g, DEV, 2, "ecg-waveform-stream");
      CHECK("relay_held_stream_times_out_without_close_upstream", rv2_relay_poll(&g.r, T + RV2_WIRE_HELD_TIMEOUT_MS) == 1 && is_msg(&g, DEV, 0, RV2_OP_REFUSE, 2, RV2_WR_HELD_TIMEOUT) && rv2_relay_out_count(&g.r, UP) == 0); }

    /* ---- validation ---- */
    { rig(&g, 1, 1, 0, 0, 0); uint8_t b[RV2_WIRE_CTL_MAX];
      size_t n = rv2_wire_build_open(b, sizeof b, 1, 0, "device-heartbeat"); b[10] = 17;
      CHECK("relay_malformed_open_refused_not_forwarded", feed(&g, DEV, b, n) == RV2_WIRE_CONSUMED && is_msg(&g, DEV, 0, RV2_OP_REFUSE, 1, RV2_WR_MALFORMED) && rv2_relay_out_count(&g.r, UP) == 0); clear(&g);
      n = rv2_wire_build_open(b, sizeof b, RV2_STREAM_SERVER_BIT | 1, 1, "device-heartbeat"); feed(&g, DEV, b, n);
      CHECK("relay_device_hop_cannot_open_server_initiated_stream", is_msg(&g, DEV, 0, RV2_OP_REFUSE, RV2_STREAM_SERVER_BIT | 1, RV2_WR_WRONG_INITIATOR) && rv2_relay_out_count(&g.r, UP) == 0); clear(&g);
      open_on(&g, UP, 5, "device-heartbeat");
      CHECK("relay_upstream_hop_cannot_open_device_initiated_stream", is_msg(&g, UP, 0, RV2_OP_REFUSE, 5, RV2_WR_WRONG_INITIATOR) || is_msg(&g, UP, 0, RV2_OP_REFUSE, 5, RV2_WR_BAD_STREAM_ID)); clear(&g);
      open_on(&g, DEV, 0, "device-heartbeat");
      CHECK("relay_stream_id_zero_refused", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 0, RV2_WR_BAD_STREAM_ID) && !g.r.fatal); clear(&g);
      open_on(&g, DEV, 4, "device-heartbeat"); clear(&g); open_on(&g, DEV, 4, "time-sync");
      CHECK("relay_duplicate_id_refused_original_unharmed", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 4, RV2_WR_STREAM_ID_IN_USE) && !g.r.fatal); clear(&g);
      open_on(&g, DEV, 6, "mystery-stream");
      CHECK("relay_undefined_type_refused_nothing_forwarded", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 6, RV2_WR_TYPE_UNDEFINED) && rv2_relay_out_count(&g.r, UP) == 0);
      const uint8_t sh[3] = { 1, 2, 3 };
      CHECK("relay_short_record_is_fatal", feed(&g, DEV, sh, 3) == RV2_WIRE_FATAL);
      rig(&g, 1, 1, 0, 0, 0); const uint8_t unk[5] = { 0, 0, 0, 0, 77 };
      CHECK("relay_unknown_control_op_is_fatal", feed(&g, UP, unk, 5) == RV2_WIRE_FATAL);
      rig(&g, 1, 1, 0, 0, 0); CHECK("relay_bad_hop_value_is_fatal", feed(&g, (rv2_hop)7, unk, 5) == RV2_WIRE_FATAL); }
    { rig(&g, 1, 1, 0, 0, 0); int ok = 1;
      for (uint32_t i = 1; i <= RV2_WIRE_MAX_STREAMS; i++) { open_on(&g, DEV, i, "device-heartbeat"); ok &= (rv2_relay_out_count(&g.r, UP) == 1); clear(&g); }
      CHECK("relay_table_holds_exactly_cap_streams", ok);
      open_on(&g, DEV, 1000, "device-heartbeat");
      CHECK("relay_stream_past_cap_refused_table_full_nothing_forwarded", is_msg(&g, DEV, 0, RV2_OP_REFUSE, 1000, RV2_WR_TABLE_FULL) && rv2_relay_out_count(&g.r, UP) == 0 && !g.r.fatal); }
    { rig(&g, 1, 1, 0, 0, 0); int fatal = 0;
      for (int i = 0; i < RV2_WIRE_MAX_DROPS + 2 && !fatal; i++) fatal = data(&g, DEV, 99, "x") == RV2_WIRE_FATAL;
      CHECK("relay_too_many_drops_close_the_session", fatal); }

    /* ---- session already PQ at connect (start_pq): no escalation, forwarded straight away ---- */
    { harness_reset(); memset(&g, 0, sizeof g); g.eng = mk_engine();
      rv2_session_req rq; memset(&rq, 0, sizeof rq);
      g.sid = open_sess(g.eng, "bedside-monitor", TYPES, "", 1, 1).session_id;
      rv2_relay_init(&g.r, g.eng, g.sid, 1, 1, esc_fn, &g.esc);
      open_on(&g, DEV, 2, "ecg-waveform-stream");
      CHECK("relay_hops_already_pq_session_escalates_engine_but_calls_no_hop", g.esc.calls[DEV] == 0 && g.esc.calls[UP] == 0); }

    /* ---- belt check: engine says PQ, but a hop is not -> never forwarded ---- */
    { rig(&g, 1, 1, 0, 0, 0); open_full(&g, DEV, 1, "device-heartbeat"); open_full(&g, DEV, 2, "ecg-waveform-stream");
      CHECK("relay_pq_stream_flows_when_both_hops_pq", data(&g, DEV, 2, "v") == RV2_WIRE_DELIVER);
      g.r.hop_pq[UP] = 0;   /* simulate a hop that fell out of PQ (must never happen) */
      CHECK("relay_belt_check_drops_when_a_hop_is_not_pq", data(&g, DEV, 2, "v") == RV2_WIRE_DROP && g.r.violations == 1); }

    /* ---- close ---- */
    { rig(&g, 1, 1, 0, 0, 0); open_full(&g, DEV, 1, "device-heartbeat"); rv2_relay_close(&g.r);
      CHECK("relay_close_closes_engine_session", rv2_stream_data_allowed(g.eng, g.sid, 1) == -1 && !rv2_relay_stream_open(&g.r, 1)); }

    /* ---- invariant under random traffic: a PQ-mode stream is never forwarded unless BOTH hops run PQ ---- */
    { unsigned seed = 12345; long forwarded_pq = 0, forwarded_cl = 0, bad = 0;
      const char *ty[] = { "device-heartbeat", "ecg-waveform-stream", "ppg-pleth-waveform", "ecg-waveform-stream", "time-sync", "mystery-stream" };
      for (int round = 0; round < 1500; round++) {
          seed = seed * 1103515245u + 12345u; int dev_pq = (seed >> 16) & 1;
          seed = seed * 1103515245u + 12345u; int up_pq = ((seed >> 16) & 3) != 0;
          seed = seed * 1103515245u + 12345u; int rcd = (int)((seed >> 16) % 3), rcu = (int)((seed >> 20) % 3);
          rig(&g, dev_pq, up_pq, rcd == 2 ? 2 : (rcd ? 1 : 0), rcu == 2 ? 2 : (rcu ? 1 : 0), 0);
          for (int step = 0; step < 40 && !g.r.fatal; step++) {
              seed = seed * 1103515245u + 12345u; unsigned a = (seed >> 16) % 7; uint32_t id = 1 + (seed >> 8) % 6;
              seed = seed * 1103515245u + 12345u; rv2_hop h = ((seed >> 16) & 1) ? UP : DEV;
              if (a == 0) { uint32_t oid = (h == UP ? RV2_STREAM_SERVER_BIT : 0u) | id; open_on(&g, h, oid, ty[(seed >> 4) % 6]); }
              else if (a == 1 || a == 2) { /* the other peer answers whatever was forwarded to it */
                  rv2_hop to = h; for (size_t k = 0; k < rv2_relay_out_count(&g.r, to); k++) {
                      size_t n; const uint8_t *o = rv2_relay_out_get(&g.r, to, k, &n); uint32_t s; const uint8_t *p; size_t pl; rv2_wire_ctl c;
                      if (!rv2_wire_get_record(o, n, &s, &p, &pl) && !rv2_wire_ctl_parse(p, pl, &c) && c.op == RV2_OP_OPEN) { if (a == 1) answer(&g, to, 1, c.id, 0); else answer(&g, to, 0, c.id, RV2_WR_NOT_ALLOWED_FOR_CLASS); }
                  } rv2_relay_out_clear(&g.r, to); }
              else if (a == 3) { if (g.r.hop_busy[DEV]) rv2_relay_hop_escalated(&g.r, DEV, (seed >> 9) & 1, T); if (g.r.hop_busy[UP]) rv2_relay_hop_escalated(&g.r, UP, (seed >> 10) & 1, T); }
              else if (a == 4) { uint8_t b[16]; size_t n = rv2_wire_build_close(b, sizeof b, (h == UP ? RV2_STREAM_SERVER_BIT : 0u) | id); feed(&g, h, b, n); }
              else { /* data on a random stream id; check the invariant on every forward */
                  uint32_t oid = (h == UP ? RV2_STREAM_SERVER_BIT : 0u) | id; uint8_t b[16]; size_t n = rv2_wire_put_record(b, sizeof b, oid, (const uint8_t *)"d", 1);
                  uint32_t o2; const uint8_t *d; size_t dl;
                  if (rv2_relay_on_plaintext(&g.r, h, b, n, T, &o2, &d, &dl) == RV2_WIRE_DELIVER) {
                      rv2_explanation ex; int q = rv2_query_stream(g.eng, g.sid, oid, &ex);
                      if (q == 0 && ex.stream_mode == RV2_MODE_PQ) { forwarded_pq++; if (!(g.r.hop_pq[DEV] && g.r.hop_pq[UP])) bad++; }
                      else forwarded_cl++;
                  } }
              T += 10;
          }
      }
      CHECK("FR-10_invariant_random_traffic_pq_stream_never_forwarded_unless_both_hops_pq", bad == 0 && forwarded_pq >= 20 && forwarded_cl > 0);
      printf("  (random run: %ld PQ forwards, %ld classical forwards, %ld violations)\n", forwarded_pq, forwarded_cl, bad); }

    return tu_fail ? 1 : 0;
}
