# Risk Engine — Gateway Integration Guide

> **Last updated:** 2026-09-20
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.
> **Role:** Tactical integration checklist. Use this when porting risk wiring into a newer `gateway.c`.

## What to Add to gateway.c

### Include
```c
#include "risk_engine/include/risk_engine.h"
```

### Link flags
```
risk_engine/librisk.a  -lm  -lpthread
```

---

## The Wiring Points (in order)

**Change 1-5 are already live in this branch's `gateway.c`, verified by direct inspection
of the current file (not from an older snapshot — the previous version of this guide's
Change 3 was already stale, missing the `device_ip` argument `risk_evaluate()` has
carried since before this doc's last update).** Changes 6-7 are Phase 2/3 additions,
also live. Change 8 (Phase 4) is **not** wired — see the note at the end.

### Change 1 — Add rekey callback (before main)
```c
static volatile int  g_rekey_pending  = 0;
static uint8_t       g_rekey_sid[16];
static int           g_rekey_new_mode = 0;

static void on_risk_rekey(const uint8_t *session_id, int new_kem_mode) {
    memcpy(g_rekey_sid, session_id, 16);
    g_rekey_new_mode = new_kem_mode;
    g_rekey_pending  = 1;
    // Runs in Risk Engine thread — keep short, set flag only
}
```

### Change 2 — Startup (add to main before accept loop)
```c
risk_engine_init("risk_engine/config/risk_config.json");
if (risk_engine_init(...) == 0) {
    risk_mode_t modes[] = { CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ };
    risk_set_available_modes(modes, 2);
}
risk_register_rekey_callback(on_risk_rekey);
risk_engine_start();
```

### Change 3 — session-open evaluation (`step2_evaluate_risk`)
```c
static void step2_evaluate_risk(gw_ctx_t *g) {
    int kem = risk_evaluate(
        g->sess.session_id,   // uint8_t[16], already set in step 1
        g->trust_boundary,    // 0 = IoT/TB1, 1 = Cloud/TB2
        g->session_created,   // time_t
        g->device_ip          // peer IP string, or NULL to skip iptables tx_pattern counting
    );
    g->kem_mode = (wire_kem_mode_t)kem;
    g->sig_mode = (kem == KEM_PQ) ? SIG_PQ : SIG_CLASSICAL;
}
```
**`risk_evaluate()` takes 4 args, not 3** — `device_ip` is required for iptables-based
tx-pattern counting (pass `NULL` if unavailable, tx_pattern score just stays 0). An
earlier version of this guide's snippet omitted it, matching the exact bug
`risk_engine/gateway_risk_patch.c` still has (calls the old 3-arg form — `make patch`
fails; that file remains stale, not fixed as part of this doc pass).

### Change 4 — check the rekey flag in the data loop (after each recv)
```c
if (g_rekey_pending &&
    memcmp(g_rekey_sid, g->sess.session_id, 16) == 0) {
    g_rekey_pending = 0;
    wire_kem_mode_t new_kem = map_risk_kem_mode(g_rekey_new_mode);
    wire_sig_mode_t new_sig = map_risk_sig_mode(g_rekey_new_mode);
    if (new_kem != g->kem_mode || new_sig != g->sig_mode)
        request_rekey(g, new_kem, new_sig, 0x01);
}
```

### Change 5 — cleanup (before session_destroy)
```c
risk_session_close(g->sess.session_id);
// ... then session_destroy(&g->sess) as usual

// At gateway shutdown:
risk_engine_stop();
```

### Change 6 — key-wear reset after a real rekey completes (Phase 2)
```c
// In BOTH handle_rekey_request() and request_rekey(), right after
// recv_expect(g, MSG_REKEY_DONE, ...) succeeds:
risk_notify_rekeyed(g->sess.session_id);
```
Without this, key-wear scoring (`bytes_under_current_key`/`messages_under_current_key`)
keeps accumulating against the key that was just replaced.

### Change 7 — register the socket for per-connection anomaly scoring (Phase 3)
```c
// In run_handshake(), right after step2_evaluate_risk(g) — session_id must exist first:
risk_register_socket(g->sess.session_id, g->conn_fd);
```
Without this, the anomaly channel falls back to host-wide `/proc/net/snmp` (flagged via
`RiskDecision.anomaly_source = RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED`, not silent, but
also not per-session — see RISK_SYSTEM.md §4.3).

### Change 8 — NOT WIRED: DSS session_type + app-message tracing (Phase 4)

`risk_evaluate_ex()`, `risk_redeclare_session_type()`, and `risk_report_app_msg()` all
exist and work, but **this branch's `gateway.c` does not call them** — deliberately, on
explicit instruction, because `session-management/protocol.h` has no field to carry
`session_type` from device to gateway. If/when that protocol change lands, the wiring
would be:
```c
// In step2_evaluate_risk, once session_type is parsed from the handshake:
int kem = risk_evaluate_ex(g->sess.session_id, g->trust_boundary,
                           g->session_created, g->device_ip, parsed_session_type);

// In the data loop, per application message, alongside risk_report_tx():
risk_report_app_msg(g->sess.session_id, /*direction=*/0, msg_len, /*app_msg_type=*/0);
```
See RISK_SYSTEM.md §3's urgent cross-team note before doing this — it needs a scoped
discussion with the session-management team about the wire format first, not a
mechanical port of the above.

---

## What risk_evaluate()/risk_evaluate_ex() Return

| Return value | Meaning | Cast to |
|---|---|---|
| `0` | Classical | `KEM_CLASSICAL` |
| `1` | PQ | `KEM_PQ` |

Cast directly: `g->kem_mode = (wire_kem_mode_t)kem;`

---

## Session ID Format

`g->sess.session_id` is `uint8_t[16]` — binary, 16 bytes. The Risk Engine uses it as-is.

---

## Current Limitations

| Limitation | Impact | How to fix |
|---|---|---|
| DSS unreachable from the live gateway | `dss_enabled` can be turned on, but every real session gets the worst-case fallback | Change 8 above, blocked on a `session-management/protocol.h` change |
| No cross-session device memory | Each session starts blind | Profile store (`profile_min_sessions`, still unbuilt) |
| iptables rules need root | Traffic counting unavailable without root; tx_pattern still works via `risk_report_tx()` | Run gateway as root, or accept tx_pattern-only-via-app-counters |
| `gateway_risk_patch.c` stale | `make patch` fails | Fix or delete — not addressed in this pass |
