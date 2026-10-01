# Risk Assessment Module

> **Last updated:** 2026-09-20
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.
> **Role:** API reference and per-file architecture. Read this to understand function signatures and module boundaries.

The Risk Assessment Module sits inside the IoT gateway and continuously scores each
active session to decide which crypto mode to use. It runs a background scoring loop
(fast-watch + full-score threads) that watches session age/freshness, per-socket or
host-wide behavioral anomaly signals, traffic patterns, key wear, and — as of Phase 4,
opt-in — declared data sensitivity, then maps the combined score to a crypto mode.
`gateway.c` calls into this module at session start/end and polls it for the current
decision at any point.

**This entire reference was out of date before this pass** — it previously documented
functions (`risk_session_start`, `risk_get_decision`, `char session_id[16]`) that don't
exist anywhere in the current codebase. Rewritten from `risk_engine/include/risk_engine.h`
directly, function by function, rather than patched.

---

## Public API

The only file other code needs to include is `include/risk_engine.h`.

### Lifecycle

```c
int  risk_engine_init(const char *config_path);   // 0 on success, -1 on failure (uses defaults)
int  risk_engine_start(void);                     // spawns fast-watch + full-score threads
void risk_engine_stop(void);                      // joins both threads, tears down iptables chain
int  risk_register_rekey_callback(risk_rekey_fn callback); // call before risk_engine_start
int  risk_set_available_modes(risk_mode_t *modes, int count); // call after init, before start
```

`risk_engine_init()` also loads the Phase 4 DSS registry (`config->session_registry_path`,
default `risk_engine/config/session_registry.json`) unconditionally — cheap, and ready
the moment `dss_enabled` is turned on without a re-init.

### Session lifecycle

```c
int risk_evaluate(const uint8_t *session_id, int trust_boundary,
                  time_t session_created, const char *device_ip);
```
Register a session and return its initial mode (`0` = Classical, `1` = PQ). Runs one
scoring cycle synchronously. `session_id` is `uint8_t[16]` binary — not a C string.
Thin wrapper: calls `risk_evaluate_ex(..., session_type=NULL)`.

```c
int risk_evaluate_ex(const uint8_t *session_id, int trust_boundary,
                     time_t session_created, const char *device_ip,
                     const char *session_type);
```
Phase 4. Same as `risk_evaluate()` plus a declared `session_type`, so DSS can be
computed at handshake (RISK_SYSTEM.md §5). Only changes behavior when
`config.dss_enabled` is true (default: false). **`session_type` currently has no wire
source in the live gateway** — see RISK_SYSTEM.md §3's urgent note before enabling
`dss_enabled` for real traffic.

```c
void risk_redeclare_session_type(const uint8_t *session_id, const char *session_type);
```
Phase 4. A session later declares a (possibly different) type. DSS can only increase —
a lower redeclaration is logged and ignored. No-op if `dss_enabled` is false.

```c
void risk_register_socket(const uint8_t *session_id, int fd);
```
Phase 3. Registers the session's TCP socket so anomaly scoring reads per-connection
`TCP_INFO` instead of host-wide `/proc/net/snmp`. Call once, right after
`accept()`/`connect()` (in the live gateway: right after `session_id` exists, in
`run_handshake()`). The engine never closes `fd`. Falls back to the host-wide path
(flagged via `RiskDecision.anomaly_source`) if never called or if the fd errors.

```c
void risk_session_close(const uint8_t *session_id);
```
Deregister a session. Call before `session_destroy()`.

### During the session

```c
void risk_report_tx(const uint8_t *session_id, long packets, long bytes);
```
Report bytes/packets sent or received. Feeds tx-pattern's intra-session baseline *and*
(Phase 2) the key-wear counters (`bytes_under_current_key`/`messages_under_current_key`)
— the same call does both, no separate function was needed for key wear.

```c
void risk_report_app_msg(const uint8_t *session_id, int direction, long len, int app_msg_type);
```
Phase 4. Report one application-layer message for `declaration_mismatch` scoring
(observed traffic vs. the declared session type's envelope). `direction`: 0 = device→gateway,
1 = gateway→device. `app_msg_type` is reserved, ignored today. **Not currently called
from `gateway.c`** — same wire-protocol gap as `risk_evaluate_ex`.

```c
void risk_notify_rekeyed(const uint8_t *session_id);
```
Phase 2. Call once a rekey handshake actually completes (e.g. right after
`MSG_REKEY_DONE`), regardless of which side initiated it. Resets the key-wear counters —
without this call, key-wear scoring keeps accumulating against the old key's usage.

```c
int risk_get_session_score(const uint8_t *session_id, RiskDecision *out);
```
Read the most recent `RiskDecision` for a session. Returns -1 if the session doesn't
exist or hasn't been scored yet.

---

### RiskDecision fields

```c
typedef struct {
    uint8_t    session_id[16];
    float      crs_score;                       // CRS (== ERS when dss_enabled is false)
    risk_mode_t recommended_mode;                // CRYPTO_MODE_CLASSICAL or _PQ
    int        rekey_required;
    long       score_timestamp;
    float      component_session_age;
    float      component_anomaly;
    float      component_tx_pattern;
    float      component_key_wear;               // Phase 2
    float      component_declaration_mismatch;   // Phase 4
    float      boundary_weight_applied;
    risk_override_reason_t override_reason;       // Phase 1 — which channel (if any) saturated
    risk_anomaly_source_t  anomaly_source;        // Phase 3 — PER_SOCKET or HOST_WIDE_DEGRADED
    float      dss_score;                         // Phase 4 — 0 if dss_enabled is false
    int        session_type_known;                // Phase 4
    int        floor_applied;                     // Phase 4 — DSS floor forced PQ at t=0
} RiskDecision;
```

`risk_override_reason_t`: `RISK_OVERRIDE_NONE` / `_SESSION_AGE` / `_ANOMALY` /
`_TX_PATTERN` / `_KEY_WEAR` / `_DECLARATION_MISMATCH`.
`risk_anomaly_source_t`: `RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED` (0, the fail-safe
default) / `RISK_ANOMALY_SOURCE_PER_SOCKET` (1).

---

### Decision policy (see RISK_SYSTEM.md §6 for the full detail)

```
mode = PQ  if (DSS floor hit) OR (a channel saturated) OR (CRS > threshold_classical)
       else Classical
```

No-downgrade: once PQ, stays PQ for the rest of the session. Rekey fires exactly when
the mode upgrades relative to the previous cycle (never on the first cycle, never on a
decrease). `threshold_classical` is a single config field (`risk_config.json`), not the
`0-40`/`41-100` split an earlier version of this doc claimed — that range doesn't exist
in the code and never has; see RISK_SYSTEM.md §7 for the real config reference.

---

## File Overview

| File | Purpose |
|---|---|
| `include/risk_engine.h` | Public API — only file other code includes |
| `include/risk_internal.h` | `SessionState`, `GatewayConfig`, `SocketTcpInfo` |
| `include/risk_dss.h` | DSS types, registry, formula (Phase 4) |
| `src/risk_api.c` | Public API implementation + background scoring loop |
| `src/risk_scores.c` | Pure per-component scoring functions |
| `src/risk_ers.c` | Assembles components into ERS (and CRS, for the logit model) |
| `src/risk_decision.c` | ERS/CRS → crypto mode + rekey decision, DSS floor, saturation override |
| `src/risk_session.c` | In-memory session store |
| `src/risk_collect.c` | `/proc`, iptables, and per-socket `TCP_INFO` data collection |
| `src/risk_config.c` | Loads and validates `risk_config.json` |
| `src/risk_dss.c` | DSS formula + `session_registry.json` loader (Phase 4) |
| `config/risk_config.json` | Tunable weights, thresholds, intervals |
| `config/session_registry.json` | 17-type DSS registry + traffic envelopes (Phase 4) |

---

## Known Limitations and Open Items

- **MAX_SESSIONS = 256** — needs revisiting before production deployment.
- **Cross-session device profiles** removed from `score_tx_pattern` — a session-start
  attack is only caught by the anomaly channel, not tx-pattern (`profile_min_sessions`
  config field is reserved but unused).
- **DSS has no wire-protocol path to the live gateway** — see RISK_SYSTEM.md §3's
  urgent note. This is the single biggest open item as of Phase 4.
- **TB2 boundary weight (1.3)**, the per-socket/host-wide anomaly thresholds, the
  key-wear limits, and every Phase 1/4 placeholder weight are explicitly unvalidated
  against real traffic — see RISK_SYSTEM.md §7 for the full list, all marked PLACEHOLDER.
- **Rekey on score decrease** never triggers — confirmed design, not an open question.
- **TB1 (client↔gateway) is dormant** — `gateway.c` hardcodes every session to TB2.
