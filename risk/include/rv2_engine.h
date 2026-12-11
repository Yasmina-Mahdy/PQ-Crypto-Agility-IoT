#ifndef RV2_ENGINE_H
#define RV2_ENGINE_H
/* Risk v2 session engine (Phase 3): sessions, streams, session mode, escalation decisions, decision log.
 * The engine DECIDES; the gateway EXECUTES the key exchange and then calls rv2_escalation_done().
 * Thread-safe: one internal mutex, held only for short pure computation (never across an escalation). */
#include <stdint.h>
#include "rv2_registry.h"
#include "rv2_wear.h"

typedef struct rv2_engine rv2_engine;
typedef void (*rv2_log_fn)(void *ctx, const char *line);   /* called under the engine lock: keep it quick */

/* IF-4. Called by the engine, OUTSIDE its lock, exactly once per session when it goes Classical -> PQ.
 * Runs the gateway's key exchange; return 0 on success, non-zero on failure. May call back into the engine. */
typedef int (*rv2_escalate_fn)(void *ctx, uint64_t session_id, uint32_t trigger_stream_id, const char *reason);

typedef struct {
    const char *policy_path, *registry_path;   /* NULL/unreadable/invalid -> engine starts "undecided" (NFR-6) */
    int test_mode;                             /* allow fixture:true registry entries */
    rv2_clock clock;                           /* zeroed -> system clock */
    rv2_manifest_verifier verifier;
    rv2_log_fn log; void *log_ctx;
    rv2_escalate_fn escalate; void *escalate_ctx;   /* optional; if NULL the gateway drives rv2_escalation_done() itself */
    size_t max_pending;                        /* parked "undefined" streams per session; 0 = RV2_MAX_PENDING (the compiled maximum; larger values are clamped to it) */
} rv2_engine_cfg;

/* NULL only on out-of-memory. err (optional) receives the reason the engine is undecided. */
rv2_engine *rv2_engine_create(const rv2_engine_cfg *cfg, char *err, size_t errlen);
/* Free the engine and everything it tracks. */
void rv2_engine_destroy(rv2_engine *e);
/* Hours between calendar re-evaluations (policy calendar_tick_hours), 0 if no policy is loaded. */
double rv2_engine_tick_hours(rv2_engine *e);
/* P1-3 enrolled_for: (device_id, type) pairs. A type JEV enrolled for a device can be opened by NAME by that device without a re-signed
 * manifest. The gateway holds no signing key: the manifest stays the device's signed permission list, and an offline re-sign
 * (enroll_type.py --sign-manifest) makes the permission permanent. add: 0 ok (or already there), -1 bad argument / full.
 * save writes every pair as JSON; load replaces the list from such a file (0 ok, 1 file absent, -1 invalid: the list is left unchanged). */
int  rv2_enrolled_for_add(rv2_engine *e, const char *device_id, const char *type);
/* Return 1 if JEV enrolled this type for this device. */
int  rv2_enrolled_for_has(rv2_engine *e, const char *device_id, const char *type);
/* the i-th pair into two buffers of at least 64 bytes: 0, or -1 past the end. rv2_enrolled_for_save (src/adapters/enrolled_io.c, the file-writing
 * adapter: the core does no file I/O) writes every pair as JSON atomically (temp file + rename): 0 ok, -1 failed. */
int  rv2_enrolled_for_get(rv2_engine *e, size_t i, char *device, char *type);
/* Write the enrolled pairs to a file. */
int  rv2_enrolled_for_save(rv2_engine *e, const char *path);
/* Replace the enrolled pairs from a file. */
int  rv2_enrolled_for_load(rv2_engine *e, const char *path, char *err, size_t errlen);
/* Number of enrolled (device, type) pairs. */
size_t rv2_enrolled_for_count(rv2_engine *e);
int  rv2_engine_decidable(const rv2_engine *e);   /* 1 if both policy and registry are loaded */

/* RV2_ACT_PENDING_LABEL (Phase 7) is returned only by rv2_open_stream_ex(allow_pending=1): the type is not in the registry,
 * the stream is held with data_allowed == 0 until the registry learns the type (rv2_resolve_pending) or the label fails
 * (rv2_fail_pending, which makes the stream PQ-required, never Classical). */
typedef enum { RV2_ACT_NONE, RV2_ACT_ESCALATE, RV2_ACT_REFUSE, RV2_ACT_PENDING_LABEL } rv2_action_kind;
typedef struct {
    rv2_action_kind action;
    rv2_reason reason;            /* when action == REFUSE */
    rv2_mode stream_mode;
    rv2_mode session_mode;        /* target mode: PQ while an escalation is in flight */
    int data_allowed;             /* 1 only if the session currently runs at >= stream_mode */
    int alert;
} rv2_open_result;

typedef struct { uint32_t stream_id; const char *stream_type; } rv2_decl;
#define RV2_MAX_DECL 16
typedef struct {
    const rv2_manifest *manifest; const char *presented_cert_serial;
    int device_pq, upstream_pq;   /* can the device-gateway / gateway-server peer do PQ? (IF-5 decision side) */
    int start_pq;                 /* the connection already runs PQ (negotiated at connect): committed mode starts PQ, no escalation needed */
    const rv2_decl *decls; size_t n_decls;   /* streams declared at open set the starting mode (no escalation) */
} rv2_session_req;
typedef struct {
    rv2_reason reason;            /* RV2_OK, or manifest_invalid / manifest_expired (no session created) */
    uint64_t session_id; rv2_mode session_mode;
    rv2_open_result streams[RV2_MAX_DECL];
} rv2_session_result;
int rv2_open_session(rv2_engine *e, const rv2_session_req *req, rv2_session_result *res);   /* IF-1 */

/* IF-2. opener = RV2_INIT_DEVICE or RV2_INIT_SERVER. */
int rv2_open_stream(rv2_engine *e, uint64_t sid, uint32_t stream_id, const char *type, rv2_initiator opener, rv2_open_result *res);
/* Phase 7: unknown stream type at open. Same as rv2_open_stream, except that with allow_pending != 0 a DEVICE-opened type that is
 * undefined in the registry is parked (action PENDING_LABEL, data_allowed 0) instead of refused. Known types (withdrawn, not in
 * manifest, wrong class...) are decided/refused exactly as before. At most RV2_MAX_PENDING per session; beyond that: refused as
 * type_undefined. The manifest exemption exists only for streams parked here. The engine never calls JEV or the network. */
#define RV2_MAX_PENDING 4
/* allow_pending = RV2_PENDING_DECLARED_UNDEFINED: the device opened the reserved type "undefined" (it does not know whether the
 * registry has its stream). The stream is parked even if the proposed name is already known; the caller then calls
 * rv2_resolve_pending at once, which decides a known name by rho (manifest exemption, alert) and leaves an unknown one parked. */
#define RV2_PENDING_DECLARED_UNDEFINED 2
/* Like rv2_open_stream, but an unknown type from a device can be parked for labelling (see allow_pending). */
int rv2_open_stream_ex(rv2_engine *e, uint64_t sid, uint32_t stream_id, const char *type, rv2_initiator opener, int allow_pending, rv2_open_result *res);
/* The registry now knows the type (after rv2_reload): decide the parked stream normally (rho decides; manifest check skipped; class and
 * initiator still checked, so the new entry's allowed_classes must include the device class). Returns 0 and fills res; -2 if the type is
 * still undefined (stream stays parked); -1 if there is no such parked stream. */
int rv2_resolve_pending(rv2_engine *e, uint64_t sid, uint32_t stream_id, rv2_open_result *res);
/* Not used by the stream layer any more (a failed label now refuses the stream, a JEV outage keeps it parked and retries; see
 * rv2_wire.h). Kept for callers that want the older rule. Labelling failed or timed out: the parked stream becomes PQ-required (NFR-6 style, tier "unknown"), escalating if the session is
 * Classical, refused only if a hop cannot do PQ. Never Classical. Returns 0, or -1 if there is no such parked stream. */
int rv2_fail_pending(rv2_engine *e, uint64_t sid, uint32_t stream_id, rv2_open_result *res);
/* The device class from the session's manifest (what a new entry's allowed_classes must contain). 0 or -1. */
int rv2_session_device_class(rv2_engine *e, uint64_t sid, char *out, size_t cap);

/* IF-3. Never lowers the session mode. */
int rv2_close_stream(rv2_engine *e, uint64_t sid, uint32_t stream_id);
/* Close a session and forget its streams. */
int rv2_close_session(rv2_engine *e, uint64_t sid);
/* Gateway reports the escalation outcome. ok: session becomes PQ. !ok: waiting PQ streams are closed (refused). Returns 0 or -1. */
int rv2_escalation_done(rv2_engine *e, uint64_t sid, int ok);
int rv2_stream_data_allowed(rv2_engine *e, uint64_t sid, uint32_t stream_id);   /* 1/0, -1 unknown */
int rv2_session_mode(rv2_engine *e, uint64_t sid, rv2_mode *committed);          /* committed mode; 0 or -1 */

/* Re-evaluation events (tick, reload): the gateway must act on them. */
typedef enum { RV2_EV_ESCALATE, RV2_EV_STREAM_CLOSED } rv2_ev_kind;
/* handled=1: the escalate callback already ran and succeeded. With a callback, a failed escalation is reported as STREAM_CLOSED/escalation_failed. */
typedef struct { rv2_ev_kind kind; uint64_t session_id; uint32_t stream_id; char reason[24]; rv2_reason refuse; int handled; } rv2_event;
/* Calendar tick (host calls it every policy calendar_tick_hours). Returns events written (<= cap), -1 on error. */
int rv2_tick(rv2_engine *e, rv2_event *ev, size_t cap);
/* IF-6. NULL path = keep current. Both files are validated before either is applied. Returns events written, -1 on error (old stays active). */
int rv2_reload(rv2_engine *e, const char *policy_path, const char *registry_path, rv2_event *ev, size_t cap, char *err, size_t errlen);

/* IF-7 */
typedef struct {
    char stream_type[64]; rv2_horizon horizon; rv2_reversibility reversibility; rv2_aggregation aggregation;
    int entry_version; char registry_version[64];
    rv2_eval eval; int undecided; rv2_mode stream_mode; char reason[24];
} rv2_explanation;
/* Explain how a stream was decided. Returns 0, or -1 if there is no such stream. */
int rv2_query_stream(rv2_engine *e, uint64_t sid, uint32_t stream_id, rv2_explanation *out);
/* How many alerts the engine has raised. */
uint64_t rv2_alert_count(rv2_engine *e);

/* IF-5: capability report. Hop = which peer. Never lowers a committed session mode; a later stream that needs PQ is refused. */
typedef enum { RV2_HOP_DEVICE, RV2_HOP_UPSTREAM } rv2_hop;
/* Tell the engine whether a hop (device or upstream) can do post-quantum. */
int rv2_set_capability(rv2_engine *e, uint64_t sid, rv2_hop hop, int can_pq);

/* FR-13 / IF-8: wear accounting for the session's current key. Never changes the session mode. */
typedef struct { rv2_wear_state state; uint64_t bytes, records; int fresh_exchange; /* policy flag D-5: 1 = run a fresh exchange, 0 = derive only */ } rv2_wear_report;
/* Add bytes and records sent under the session key and report whether a rekey is due. */
int rv2_account_traffic(rv2_engine *e, uint64_t sid, uint64_t bytes, uint64_t records, rv2_wear_report *out);
int rv2_notify_rekeyed(rv2_engine *e, uint64_t sid);   /* IF-8: resets the counters */
#endif
