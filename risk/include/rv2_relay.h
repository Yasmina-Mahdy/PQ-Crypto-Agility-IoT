#ifndef RV2_RELAY_H
#define RV2_RELAY_H
/*
 * Risk v2 relay (Phase 5b): joins the DEVICE hop and the UPSTREAM (server) hop of one gateway session.
 * Plain C11, no sockets, no crypto, no clock of its own. Uses the same wire format as rv2_wire.h on both hops.
 *
 * Rules (FR-10, FR-12, T-20):
 *  - A stream opened on one hop is decided ONCE by the engine (one engine session covers both hops).
 *  - If the stream needs PQ, BOTH hops are escalated before the stream's OPEN is forwarded to the other hop.
 *  - ACCEPT goes back to the opener only after the other hop's peer accepted. If that peer refuses, the opener is refused.
 *  - Data is forwarded only on a stream that is open on both hops, and (belt check) never while the engine session is PQ
 *    but a hop is not. Anything else is dropped and counted. Nothing is ever forwarded "in Classical" for a PQ stream.
 *  - Any escalation failure on either hop closes the whole session (same failure rule as 5a).
 * The relay never sends anything itself: it queues control records per hop; the gateway wraps and sends them.
 */
#include <stddef.h>
#include <stdint.h>
#include "rv2_wire.h"

#define RV2_RELAY_OUT_MAX (2 * RV2_WIRE_MAX_STREAMS + 4)

/* Escalate ONE hop to PQ (the gateway runs the rekey on that connection).
 * 0 = done and succeeded, 1 = failed, 2 = started, will finish via rv2_relay_hop_escalated(). */
typedef int (*rv2_relay_escalate_fn)(void *ctx, rv2_hop hop, uint32_t trigger_stream);

typedef struct { uint32_t id; uint8_t state; uint8_t origin; uint64_t since_ms; char type[RV2_WIRE_MAX_TYPE + 1]; } rv2_relay_slot;
/* state: 0 free, 1 held (waiting for PQ on both hops), 2 forwarded (waiting for the other hop's answer), 3 open on both hops */

typedef struct {
    rv2_engine *eng; uint64_t sid;
    rv2_relay_escalate_fn escalate; void *escalate_ctx;
    rv2_relay_slot slots[RV2_WIRE_MAX_STREAMS];
    int hop_pq[2];                  /* what each hop really runs now (indexed by rv2_hop) */
    int hop_busy[2];                /* an async escalation of this hop is in flight */
    int escalating;                 /* an escalation round is running */
    int fatal;
    uint64_t dropped, malformed, refused, forwarded, violations;
    uint8_t out[2][RV2_RELAY_OUT_MAX][RV2_WIRE_CTL_MAX]; size_t out_len[2][RV2_RELAY_OUT_MAX]; size_t n_out[2];
} rv2_relay;

/* start_pq_dev / start_pq_up: the connection already runs PQ (negotiated at connect), as in rv2_session_req.start_pq. */
void rv2_relay_init(rv2_relay *r, rv2_engine *eng, uint64_t sid, int start_pq_dev, int start_pq_up, rv2_relay_escalate_fn esc, void *ctx);

/* One decrypted record plaintext that arrived on `from`. DELIVER: forward (stream_id, data, dlen) to the OTHER hop.
 * CONSUMED: control record handled; read replies with rv2_relay_out_*. DROP: not forwarded. FATAL: close both hops. */
rv2_wire_verdict rv2_relay_on_plaintext(rv2_relay *r, rv2_hop from, const uint8_t *pt, size_t len, uint64_t now_ms,
                                        uint32_t *stream_id, const uint8_t **data, size_t *dlen);
/* Completes an async (callback returned 2) hop escalation. -1 if none was pending on that hop. */
int  rv2_relay_hop_escalated(rv2_relay *r, rv2_hop hop, int ok, uint64_t now_ms);
int  rv2_relay_poll(rv2_relay *r, uint64_t now_ms);          /* held / unanswered streams past the timeout are refused; returns count */
int  rv2_relay_stream_open(const rv2_relay *r, uint32_t id); /* 1 if open on both hops */
size_t rv2_relay_out_count(const rv2_relay *r, rv2_hop hop);
/* The i-th message queued for a hop, or NULL past the end. */
const uint8_t *rv2_relay_out_get(const rv2_relay *r, rv2_hop hop, size_t i, size_t *len);
/* Drop the messages queued for a hop. */
void rv2_relay_out_clear(rv2_relay *r, rv2_hop hop);
void rv2_relay_close(rv2_relay *r);                          /* closes the engine session */
#endif
