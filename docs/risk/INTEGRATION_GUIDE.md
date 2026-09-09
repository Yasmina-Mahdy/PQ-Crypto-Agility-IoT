# Risk Engine — Gateway Integration Guide

> **Last updated:** 2026-08-07  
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

## The Five Changes to gateway.c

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
risk_register_rekey_callback(on_risk_rekey);
risk_engine_start();
```

### Change 3 — Replace step2_evaluate_risk body
```c
static void step2_evaluate_risk(gw_ctx_t *g) {
    int kem = risk_evaluate(
        g->sess.session_id,   // uint8_t[16], already set in step 1
        g->trust_boundary,    // 0 = IoT/TB1, 1 = Cloud/TB2
        g->session_created    // time_t
    );
    g->kem_mode = (wire_kem_mode_t)kem;
    g->sig_mode = (kem == KEM_PQ) ? SIG_PQ : SIG_CLASSICAL;
}
```

### Change 4 — Check rekey flag in data_loop (after recv_encrypted_payload)
```c
if (g_rekey_pending &&
    memcmp(g_rekey_sid, g->sess.session_id, 16) == 0) {
    g_rekey_pending = 0;
    g->kem_mode = (wire_kem_mode_t)g_rekey_new_mode;
    g->sig_mode = (g_rekey_new_mode == KEM_PQ) ? SIG_PQ : SIG_CLASSICAL;
    if (request_rekey(g) < 0) return -1;
}
```

### Change 5 — Cleanup (before session_destroy)
```c
risk_session_close(g->sess.session_id);
// ... then session_destroy(&g->sess) as usual

// At gateway shutdown:
risk_engine_stop();
```

---

## What risk_evaluate() Returns

| Return value | Meaning | Cast to |
|---|---|---|
| `0` | Classical | `KEM_CLASSICAL` |
| `1` | PQ | `KEM_PQ` |

Cast directly: `g->kem_mode = (wire_kem_mode_t)kem;`

---

## Session ID Format

`g->sess.session_id` is `uint8_t[16]` — binary, 16 bytes.
The Risk Engine uses it as-is. No conversion needed.

---

## What the Risk Engine Handles Automatically

- Session age scoring from `session_created` timestamp
- Behavioral anomaly from `/proc/net/dev` (error/drop/retransmit rates)
- Background full scoring every 30 seconds
- Fast anomaly watch every 5 seconds
- Rekey callback when composite risk score crosses thresholds

## Current Limitations

| Limitation | Impact | How to fix |
|---|---|---|
| No `peer_ip` passed | `tx_pattern` score = 0; only age + anomaly score | Add `char peer_ip[INET_ADDRSTRLEN]` to `gw_ctx_t`, fill after `accept()`, pass as 4th arg to `risk_evaluate()` |
| No cross-session device memory | Each session starts blind | Profile store (next phase) |
| iptables rules need root | Traffic counting unavailable without root | Run gateway as root, or pre-configure rules |

---

## Full See-It-Work Example

See `risk_engine/gateway_risk_patch.c` for a self-contained file that
compiles against both `risk_engine.h` and the gateway types, with all
five changes shown inline with exact copy-paste placement comments.

```bash
make patch   # verifies types compile cleanly against both headers
```
