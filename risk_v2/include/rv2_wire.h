#ifndef RV2_WIRE_H
#define RV2_WIRE_H
/*
 * Risk v2 stream layer (Phase 5a). Plain C11, no sockets, no crypto, no clock of its own.
 *
 * Wire format: the stream identity lives INSIDE the plaintext of the existing encrypted data record
 * (MSG_ENCRYPTED_PAYLOAD). Frame types, record header, AEAD associated data and key derivation are unchanged.
 * Enabled only when BOTH ends are built with -DRISK_V2 (the default build never includes this).
 *
 *   record plaintext = [ stream_id : 4 LE ][ payload ]
 *   stream_id 0 = control stream. Control payload = [ op : 1 ] ...
 *     OPEN   [1][stream_id 4][initiator 1: 0 device, 1 server][type_len 1][type]   exactly 7 + type_len bytes
 *     CLOSE  [2][stream_id 4]
 *     ACCEPT [3][stream_id 4]
 *     REFUSE [4][stream_id 4][reason 1]
 *   Device-opened ids have the top bit clear, server-opened ids have it set.
 *
 * The gateway side (rv2_wire) feeds every OPEN to the risk engine, answers ACCEPT/REFUSE, holds streams while an
 * escalation runs, enforces a stream-table cap and a held-stream timeout, and drops data on streams that are not
 * open. It never escalates by itself: it asks the gateway through the escalate callback.
 */
#include <stddef.h>
#include <stdint.h>
#include "rv2_engine.h"

#define RV2_WIRE_MAX_STREAMS     32      /* PLACEHOLDER: open+held streams per session */
#define RV2_WIRE_HELD_TIMEOUT_MS 5000    /* PLACEHOLDER: a held stream is refused after this long */
#define RV2_WIRE_MAX_DROPS       256     /* PLACEHOLDER: data records on unopened streams tolerated before the session is closed */
#define RV2_WIRE_MAX_TYPE        63
#define RV2_WIRE_OUT_MAX         (2 * RV2_WIRE_MAX_STREAMS + 4)
#define RV2_WIRE_CTL_MAX         (4 + 7 + RV2_WIRE_MAX_TYPE)
#define RV2_STREAM_SERVER_BIT    0x80000000u

enum { RV2_OP_OPEN = 1, RV2_OP_CLOSE = 2, RV2_OP_ACCEPT = 3, RV2_OP_REFUSE = 4 };

/* One byte on the wire in REFUSE. 0 is never sent. */
enum {
    RV2_WR_NONE = 0, RV2_WR_TYPE_UNDEFINED, RV2_WR_TYPE_WITHDRAWN, RV2_WR_NOT_IN_MANIFEST, RV2_WR_NOT_ALLOWED_FOR_CLASS,
    RV2_WR_WRONG_INITIATOR, RV2_WR_PEER_CANNOT_PQ, RV2_WR_STREAM_ID_IN_USE, RV2_WR_BAD_SESSION, RV2_WR_ESCALATION_FAILED,
    RV2_WR_MALFORMED, RV2_WR_TABLE_FULL, RV2_WR_HELD_TIMEOUT, RV2_WR_BAD_STREAM_ID, RV2_WR_COUNT
};
const char *rv2_wire_reason_name(unsigned r);

/* ---- codec (both ends) ---- */
int    rv2_wire_type_valid(const uint8_t *s, size_t n);   /* [a-z0-9-], 1..63, no leading/trailing/double '-' */
size_t rv2_wire_put_record(uint8_t *out, size_t cap, uint32_t stream_id, const uint8_t *data, size_t len);   /* returns bytes or 0 */
int    rv2_wire_get_record(const uint8_t *pt, size_t len, uint32_t *stream_id, const uint8_t **data, size_t *dlen);   /* -1 if < 4 B */
/* Each builder writes a complete record plaintext (stream-0 prefix included); returns bytes or 0 if cap too small / bad arg. */
size_t rv2_wire_build_open(uint8_t *out, size_t cap, uint32_t id, int initiator_server, const char *type);
size_t rv2_wire_build_close(uint8_t *out, size_t cap, uint32_t id);
size_t rv2_wire_build_accept(uint8_t *out, size_t cap, uint32_t id);
size_t rv2_wire_build_refuse(uint8_t *out, size_t cap, uint32_t id, uint8_t reason);
typedef struct { uint8_t op; uint32_t id; int initiator_server; uint8_t reason; char type[RV2_WIRE_MAX_TYPE + 1]; } rv2_wire_ctl;
/* Strict parse of a control payload (after the 4-byte prefix): exact lengths, valid op, valid type chars. 0 ok, -1 malformed. */
int    rv2_wire_ctl_parse(const uint8_t *payload, size_t len, rv2_wire_ctl *c);

/* ---- gateway side ---- */
typedef enum { RV2_PEER_DEVICE, RV2_PEER_SERVER } rv2_peer_role;
/* Called when an escalation is needed. 0 = done and succeeded, 1 = failed, 2 = started, will finish via rv2_wire_escalation_finished. */
typedef int (*rv2_wire_escalate_fn)(void *ctx, uint32_t trigger_stream);

typedef struct { uint32_t id; uint8_t state; uint64_t held_since_ms; } rv2_wire_slot;   /* state: 0 free, 1 open, 2 held */
typedef struct {
    rv2_engine *eng; uint64_t sid; rv2_peer_role peer;
    rv2_wire_escalate_fn escalate; void *escalate_ctx;
    rv2_wire_slot slots[RV2_WIRE_MAX_STREAMS];
    int escalating;                  /* an escalation is in flight (async) */
    int fatal;                       /* the gateway must close the session (protocol violation or failed escalation) */
    uint64_t dropped, malformed, refused;
    uint8_t out[RV2_WIRE_OUT_MAX][RV2_WIRE_CTL_MAX]; size_t out_len[RV2_WIRE_OUT_MAX]; size_t n_out;
} rv2_wire;

void rv2_wire_init(rv2_wire *w, rv2_engine *eng, uint64_t sid, rv2_peer_role peer, rv2_wire_escalate_fn esc, void *esc_ctx);

typedef enum { RV2_WIRE_DELIVER, RV2_WIRE_CONSUMED, RV2_WIRE_DROP, RV2_WIRE_FATAL } rv2_wire_verdict;
/* One decrypted record plaintext in. DELIVER: the out-parameters (stream_id, data, dlen) describe application data to forward.
 * Replies to send (ACCEPT/REFUSE) are queued: read them with rv2_wire_out_* and then rv2_wire_out_clear. */
rv2_wire_verdict rv2_wire_on_plaintext(rv2_wire *w, const uint8_t *pt, size_t len, uint64_t now_ms,
                                       uint32_t *stream_id, const uint8_t **data, size_t *dlen);
int  rv2_wire_poll(rv2_wire *w, uint64_t now_ms);                     /* held-stream timeouts; returns how many expired */
int  rv2_wire_escalation_finished(rv2_wire *w, int ok, uint64_t now_ms);   /* completes an async (callback returned 2) escalation */
int  rv2_wire_stream_open(const rv2_wire *w, uint32_t id);            /* 1 if data may be sent/accepted on this stream */
uint32_t rv2_wire_first_open(const rv2_wire *w);                      /* 0 if none */
size_t rv2_wire_out_count(const rv2_wire *w);
const uint8_t *rv2_wire_out_get(const rv2_wire *w, size_t i, size_t *len);
void rv2_wire_out_clear(rv2_wire *w);
void rv2_wire_close(rv2_wire *w);                                     /* session end: closes the engine session */

/* ---- peer side (server.c / device): which of my streams were accepted ---- */
typedef struct { uint32_t id[8]; uint8_t st[8]; size_t n; } rv2_wire_peer;   /* st: 1 requested, 2 accepted, 3 refused */
void rv2_wire_peer_note_request(rv2_wire_peer *p, uint32_t id);
/* Feed a received control payload; updates state for ACCEPT/REFUSE of requested ids. Returns the op, or -1 if malformed/unknown id. */
int  rv2_wire_peer_on_ctl(rv2_wire_peer *p, const uint8_t *payload, size_t len, rv2_wire_ctl *out);
uint32_t rv2_wire_peer_first_accepted(const rv2_wire_peer *p);
int  rv2_wire_peer_accepted(const rv2_wire_peer *p, uint32_t id);
#endif
