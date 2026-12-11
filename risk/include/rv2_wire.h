#ifndef RV2_WIRE_H
#define RV2_WIRE_H
/*
 * Risk v2 stream layer (Phase 5a). Plain C11, no sockets, no crypto, no clock of its own.
 *
 * Wire format: the stream identity lives INSIDE the plaintext of the existing encrypted data record
 * (MSG_ENCRYPTED_PAYLOAD). Frame types, record header, AEAD associated data and key derivation are unchanged.
 * Router device hops (P1-1): the stream layer sits OUTERMOST, then the route label:  [ stream_id 4 LE ][ route label ][ payload ].
 * The gateway unwraps the stream (decides OPENs, drops records on streams that are not open), then reads the label as usual. Replies from
 * a server ride on the device's first open stream. The server hop keeps its rule "PQ data never travels over a Classical connection":
 * a device hop that escalated (any of its streams needs PQ) sends everything over the PQ server connection, so no PQ stream's record is
 * ever on a Classical connection (a Classical stream on a PQ hop is over-protected, never under-protected). That is why RELAY-1 is not needed here.
 * Always on between gateway.c and server.c: the hello's sender offers WIRE_CAP_STREAMS (session-management/protocol.h).
 * Device firmware without it gets the manifest rule instead (gateway.c, rv2_gw_open).
 *
 *   record plaintext = [ stream_id : 4 LE ][ payload ]
 *   stream_id 0 = control stream. Control payload = [ op : 1 ] ...
 *     OPEN   [1][stream_id 4][initiator 1: 0 device, 1 server][type_len 1][type]   exactly 7 + type_len bytes
 *     CLOSE  [2][stream_id 4]
 *     ACCEPT [3][stream_id 4]
 *     REFUSE [4][stream_id 4][reason 1]
 *   Device-opened ids have the top bit clear, server-opened ids have it set.
 *
 * Stream protocol version 2 (Phase 7). OPEN may carry the stream declaration AFTER the type:
 *     [1][stream_id 4][initiator 1][type_len 1][type][desc_len 2 LE][CBOR map, exactly desc_len bytes]      (desc_len 1..RV2_WIRE_DESC_MAX)
 *   The map (RFC 8949, definite lengths, shortest-form integers, keys in ascending order) has integer keys:
 *     1 stream_type (text, must equal the OPEN type)   2 device_type (uint = ISO/IEEE 11073-10101 code, or text)
 *     3 fields (array of 1..8 uint-or-text, field NAMES only)   4 department (text)   5 direction (optional uint, 0 telemetry, 1 command)
 *     6 kind (optional uint: 0 telemetry, 1 event, 2 bulk upload, 3 configuration; absent = telemetry)
 *     7 retention (optional uint: 0 seconds, 1 days, 2 years, 3 permanent). It may only RAISE the horizon JEV labels the type with:
 *       horizon = max(JEV, hint), never lower, so a device cannot lower its mode by its wording. Both are logged.
 *   Optional keys 5, 6, 7 are each present or absent, always in ascending key order (the map has 4..7 entries).
 *   Text is 1..40 bytes of [A-Za-z0-9 _-/&]. Anything else (unknown key, wrong type, indefinite length, tag, float, trailing byte,
 *   non-shortest integer, desc_len over the cap) is MALFORMED and the OPEN is refused. A uint is kept as the text "mdc:<n>" and turned into
 *   words by the labelling tool (never by this layer). An OPEN with no tail is a version-1 OPEN and parses exactly as before.
 *   The declaration travels only inside the existing encrypted, authenticated records, after Finished; the handshake is not touched.
 *   A device may send it for every stream; for a named type the gateway parses it and ignores it.
 *
 * The agreed "undefined" signal. A device that does not know whether the registry has its stream opens the RESERVED type
 * "undefined" (RV2_WIRE_UNDEFINED_TYPE) and MUST send the declaration; key 1 then carries the name it proposes for the stream
 * (a valid type name, not "undefined"). This, and only this, triggers labelling (JEV): the gateway parks the stream, and
 *   - if the registry already knows the proposed name, rho decides it at once (no JEV call);
 *   - otherwise JEV labels it, the new entry is added to the registry and rho decides it.
 * An OPEN of any other name the registry does not know is refused as type_undefined (no JEV). "undefined" without a
 * declaration, or with key 1 "undefined", is malformed. Only a device may open "undefined".
 * JEV unavailable: the stream stays parked (no ACCEPT, no data) and the request is queued and retried until JEV answers
 * (rv2_wire_label_retry). JEV answered but the label could not be used: the stream is refused (label_failed).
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
#define RV2_WIRE_PROTO_VERSION   2       /* 1 = Phase 5a OPEN; 2 = OPEN with optional description (v1 OPENs still valid) */
#define RV2_WIRE_DESC_MAX        512     /* cap on desc_len */
#define RV2_WIRE_DESC_FIELDS     8
#define RV2_WIRE_DESC_STR        40
#define RV2_WIRE_LABEL_TIMEOUT_MS 0      /* 0 = a parked stream waits until JEV answers; > 0 = refused (label_unavailable) after this long */
#define RV2_WIRE_UNDEFINED_TYPE  "undefined"   /* reserved stream type: "the registry may not know this stream, label it" */
#define RV2_WIRE_CTL_MAX         (4 + 7 + RV2_WIRE_MAX_TYPE + 2 + RV2_WIRE_DESC_MAX)
#define RV2_STREAM_SERVER_BIT    0x80000000u

enum { RV2_OP_OPEN = 1, RV2_OP_CLOSE = 2, RV2_OP_ACCEPT = 3, RV2_OP_REFUSE = 4 };

/* One byte on the wire in REFUSE. 0 is never sent. */
enum {
    RV2_WR_NONE = 0, RV2_WR_TYPE_UNDEFINED, RV2_WR_TYPE_WITHDRAWN, RV2_WR_NOT_IN_MANIFEST, RV2_WR_NOT_ALLOWED_FOR_CLASS,
    RV2_WR_WRONG_INITIATOR, RV2_WR_PEER_CANNOT_PQ, RV2_WR_STREAM_ID_IN_USE, RV2_WR_BAD_SESSION, RV2_WR_ESCALATION_FAILED,
    RV2_WR_MALFORMED, RV2_WR_TABLE_FULL, RV2_WR_HELD_TIMEOUT, RV2_WR_BAD_STREAM_ID,
    RV2_WR_LABEL_FAILED,        /* JEV answered but no usable registry entry came out of it */
    RV2_WR_LABEL_UNAVAILABLE,   /* JEV did not answer within the (optional) label timeout */
    RV2_WR_COUNT
};
/* Name of a refuse reason code. */
const char *rv2_wire_reason_name(unsigned r);

/* ---- codec (both ends) ---- */
int    rv2_wire_type_valid(const uint8_t *s, size_t n);   /* [a-z0-9-], 1..63, no leading/trailing/double '-' */
size_t rv2_wire_put_record(uint8_t *out, size_t cap, uint32_t stream_id, const uint8_t *data, size_t len);   /* returns bytes or 0 */
int    rv2_wire_get_record(const uint8_t *pt, size_t len, uint32_t *stream_id, const uint8_t **data, size_t *dlen);   /* -1 if < 4 B */
/* Each builder writes a complete record plaintext (stream-0 prefix included); returns bytes or 0 if cap too small / bad arg. */
size_t rv2_wire_build_open(uint8_t *out, size_t cap, uint32_t id, int initiator_server, const char *type);
/* Write a CLOSE message for a stream into out. Returns its length, or 0 if cap is too small. */
size_t rv2_wire_build_close(uint8_t *out, size_t cap, uint32_t id);
/* Write an ACCEPT message for a stream into out. Returns its length, or 0 if cap is too small. */
size_t rv2_wire_build_accept(uint8_t *out, size_t cap, uint32_t id);
/* Write a REFUSE message with a reason into out. Returns its length, or 0 if cap is too small. */
size_t rv2_wire_build_refuse(uint8_t *out, size_t cap, uint32_t id, uint8_t reason);
/* The facts a device declares about an unknown type. JEV classifies the data; the registry and rho decide the mode. */
typedef struct {
    int present;
    char device[RV2_WIRE_DESC_STR + 1], data_class[RV2_WIRE_DESC_STR + 1], department[RV2_WIRE_DESC_STR + 1];
    char fields[RV2_WIRE_DESC_FIELDS][RV2_WIRE_DESC_STR + 1]; size_t n_fields;
    int has_direction, direction;   /* key 5: 0 telemetry, 1 command */
    int has_kind, kind;             /* key 6: 0 telemetry, 1 event, 2 bulk upload, 3 configuration (absent: telemetry) */
    int has_retention, retention;   /* key 7: 0 seconds, 1 days, 2 years, 3 permanent: a hint that can only RAISE the horizon JEV gives */
    /* data_class is NOT on the wire: the decoder derives it from key 6 (absent -> "telemetry", the conservative recurring reading:
     * 0 telemetry, 1 event, 2 log (one-off bulk upload), 3 config); the builder ignores it */
} rv2_wire_desc;
/* For an OPEN of "undefined", type holds the PROPOSED name (key 1) and declared_undefined is 1. */
typedef struct { uint8_t op; uint32_t id; int initiator_server; uint8_t reason; char type[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc desc; int declared_undefined; } rv2_wire_ctl;
/* OPEN with a description (returns bytes or 0 if invalid / cap too small). */
size_t rv2_wire_build_open_desc(uint8_t *out, size_t cap, uint32_t id, int initiator_server, const char *type, const rv2_wire_desc *d);
/* Device OPEN of the reserved type "undefined", proposing `name` (key 1). Returns bytes or 0 if invalid / cap too small. */
size_t rv2_wire_build_open_undefined(uint8_t *out, size_t cap, uint32_t id, const char *name, const rv2_wire_desc *d);
/* Strict parse of a control payload (after the 4-byte prefix): exact lengths, valid op, valid type chars. 0 ok, -1 malformed. */
int    rv2_wire_ctl_parse(const uint8_t *payload, size_t len, rv2_wire_ctl *c);

/* ---- gateway side ---- */
typedef enum { RV2_PEER_DEVICE, RV2_PEER_SERVER } rv2_peer_role;
/* Called when an escalation is needed. 0 = done and succeeded, 1 = failed, 2 = started, will finish via rv2_wire_escalation_finished. */
typedef int (*rv2_wire_escalate_fn)(void *ctx, uint32_t trigger_stream);

typedef struct { uint32_t id; uint8_t state; uint64_t held_since_ms; } rv2_wire_slot;   /* state: 0 free, 1 open, 2 held (escalation), 3 parked (unknown type, waiting for a label) */
/* A parked stream the gateway must get labelled: hand it to the labelling adapter, then call rv2_wire_label_ready / rv2_wire_label_failed. */
typedef struct { int used, submitted; uint32_t id; char type[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc desc; char device_class[41];
                 uint64_t retry_at_ms; unsigned attempts; } rv2_wire_pending;   /* submit only when now >= retry_at_ms */
typedef struct {
    rv2_engine *eng; uint64_t sid; rv2_peer_role peer;
    rv2_wire_escalate_fn escalate; void *escalate_ctx;
    rv2_wire_slot slots[RV2_WIRE_MAX_STREAMS];
    uint64_t held_timeout_ms, label_timeout_ms;   /* defaults RV2_WIRE_HELD_TIMEOUT_MS / RV2_WIRE_LABEL_TIMEOUT_MS; settable */
    rv2_wire_pending pend[RV2_MAX_PENDING]; size_t max_pending;
    int escalating;                  /* an escalation is in flight (async) */
    int fatal;                       /* the gateway must close the session (protocol violation or failed escalation) */
    uint64_t dropped, malformed, refused;
    uint8_t out[RV2_WIRE_OUT_MAX][RV2_WIRE_CTL_MAX]; size_t out_len[RV2_WIRE_OUT_MAX]; size_t n_out;
} rv2_wire;

/* Set up the stream layer for one session with one peer. */
void rv2_wire_init(rv2_wire *w, rv2_engine *eng, uint64_t sid, rv2_peer_role peer, rv2_wire_escalate_fn esc, void *esc_ctx);

typedef enum { RV2_WIRE_DELIVER, RV2_WIRE_CONSUMED, RV2_WIRE_DROP, RV2_WIRE_FATAL } rv2_wire_verdict;
/* One decrypted record plaintext in. DELIVER: the out-parameters (stream_id, data, dlen) describe application data to forward.
 * Replies to send (ACCEPT/REFUSE) are queued: read them with rv2_wire_out_* and then rv2_wire_out_clear. */
rv2_wire_verdict rv2_wire_on_plaintext(rv2_wire *w, const uint8_t *pt, size_t len, uint64_t now_ms,
                                       uint32_t *stream_id, const uint8_t **data, size_t *dlen);
int  rv2_wire_poll(rv2_wire *w, uint64_t now_ms);                     /* held-stream timeouts (refused); parked streams past a non-zero label timeout are refused (label_unavailable); returns how many were refused */
void rv2_wire_set_timeouts(rv2_wire *w, uint64_t held_ms, uint64_t label_ms);
void rv2_wire_set_max_pending(rv2_wire *w, size_t n);   /* parked "undefined" streams allowed at once (1..RV2_MAX_PENDING) */
/* Phase 7: unknown type with a description (device-opened). Parked streams, for the labelling adapter. */
size_t rv2_wire_pending_count(const rv2_wire *w);
rv2_wire_pending *rv2_wire_pending_get(rv2_wire *w, size_t i);      /* NULL past the end; set ->submitted = 1 once handed to the adapter */
int  rv2_wire_label_ready(rv2_wire *w, uint32_t id, uint64_t now_ms);   /* registry reloaded with the type: rho decides. If still unknown, same as failed. 0, or -1 if no such parked stream */
int  rv2_wire_label_failed(rv2_wire *w, uint32_t id, uint64_t now_ms);  /* JEV answered but the label is unusable: the stream is refused (label_failed). 0, or -1 */
int  rv2_wire_label_retry(rv2_wire *w, uint32_t id, uint64_t retry_at_ms); /* JEV unavailable: stays parked, resubmitted at retry_at_ms. 0, or -1 */
/* JEV unavailable, the two other policies (the caller keeps the labelling job queued itself):
 *   refuse: the stream is refused now (label_unavailable); the device may open it again once the registry knows the type;
 *   PQ for now: the stream is PQ-required (tier unknown), escalating the session if needed; it never goes back down. 0, or -1 */
int  rv2_wire_label_refuse(rv2_wire *w, uint32_t id);
/* Mark a parked stream as PQ-required while labelling is unavailable. */
int  rv2_wire_label_pq_for_now(rv2_wire *w, uint32_t id, uint64_t now_ms);
int  rv2_wire_escalation_finished(rv2_wire *w, int ok, uint64_t now_ms);   /* completes an async (callback returned 2) escalation */
int  rv2_wire_stream_open(const rv2_wire *w, uint32_t id);            /* 1 if data may be sent/accepted on this stream */
uint32_t rv2_wire_first_open(const rv2_wire *w);                      /* 0 if none */
size_t rv2_wire_out_count(const rv2_wire *w);
/* The i-th message queued for the peer, or NULL past the end. */
const uint8_t *rv2_wire_out_get(const rv2_wire *w, size_t i, size_t *len);
/* Drop the queued messages. */
void rv2_wire_out_clear(rv2_wire *w);
void rv2_wire_close(rv2_wire *w);                                     /* session end: closes the engine session */

/* ---- peer side (server.c / device): which of my streams were accepted ---- */
typedef struct { uint32_t id[8]; uint8_t st[8]; size_t n; } rv2_wire_peer;   /* st: 1 requested, 2 accepted, 3 refused */
void rv2_wire_peer_note_request(rv2_wire_peer *p, uint32_t id);
/* Feed a received control payload; updates state for ACCEPT/REFUSE of requested ids. Returns the op, or -1 if malformed/unknown id. */
int  rv2_wire_peer_on_ctl(rv2_wire_peer *p, const uint8_t *payload, size_t len, rv2_wire_ctl *out);
/* The id of the first stream the peer accepted. */
uint32_t rv2_wire_peer_first_accepted(const rv2_wire_peer *p);
/* Return 1 if the peer accepted this stream. */
int  rv2_wire_peer_accepted(const rv2_wire_peer *p, uint32_t id);
/* "NAME:DEVICE:FIELD,FIELD:DEPARTMENT" -> the proposed name and a declaration (present = 1). 0 ok, -1 malformed. */
int  rv2_wire_parse_undefined_spec(const char *spec, char *name, size_t cap, rv2_wire_desc *d);
#endif
