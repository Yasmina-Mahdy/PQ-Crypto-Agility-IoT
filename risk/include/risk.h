#ifndef RISK_V2_H
#define RISK_V2_H
/*
 * Risk Engine v2 - public API (one include for gateway code).
 *
 * What it does: for every stream decides Classical (X25519) or PQ (ML-KEM-768) per session, on both hops, and
 * raises the session mode live when a more sensitive stream opens. It never lowers a mode. The engine DECIDES;
 * the gateway EXECUTES the key exchange.
 *
 * Interface map                         Function
 *   IF-1 open session                   rv2_open_session
 *   IF-2 open stream                    rv2_open_stream
 *   IF-3 close stream / session         rv2_close_stream, rv2_close_session
 *   IF-4 escalation callback            rv2_engine_cfg.escalate (or drive rv2_escalation_done yourself)
 *   IF-5 capability report              rv2_set_capability (and rv2_session_req.device_pq / upstream_pq)
 *   IF-6 policy / registry reload       rv2_reload (and rv2_tick for the calendar)
 *   IF-7 explanation                    rv2_query_stream
 *   IF-8 rekey notification             rv2_notify_rekeyed (traffic: rv2_account_traffic)
 *
 * Ownership:
 *   - rv2_engine_create returns an engine the caller frees with rv2_engine_destroy.
 *   - Strings and structs passed IN (paths, manifest, declarations) are copied or used only during the call.
 *   - Output structs are caller-allocated; the engine keeps no pointer into them.
 *   - rv2_event arrays are caller-owned; pass cap large enough (the engine retries what does not fit on the next tick).
 *
 * Thread safety:
 *   - Every rv2_* call on one engine is safe from any thread. One internal mutex, held only for short computation.
 *   - The escalate callback and the log sink are the only calls out of the engine. The callback runs WITHOUT the
 *     lock (it may call back into the engine); the log sink runs WITH the lock and must be quick and non-reentrant.
 *   - Exactly one caller gets action ESCALATE for a session; other concurrent opens of PQ streams get NONE with
 *     data_allowed == 0 and must hold that stream's data until rv2_stream_data_allowed() returns 1.
 *
 * Time: the engine reads "now" only from rv2_engine_cfg.clock (injectable). Never logs key material.
 */
#include "rv2_core.h"
#include "rv2_registry.h"
#include "rv2_wear.h"
#include "rv2_engine.h"

/* Version string of the risk library. */
const char *rv2_version(void);
#endif
