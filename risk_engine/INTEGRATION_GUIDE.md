# Risk Engine — Session Manager Integration Guide

## What You Need to Include

```c
#include "risk_engine/include/risk_engine.h"
```

Link against:
```
risk_engine/librisk.a  -lm  -lpthread
```

---

## Session ID Format

**Exactly 1–15 printable ASCII characters, null-terminated (fits in `char[16]`).**

```
"sess-iot-00001"   ← valid (14 chars)
"SESS-CLOUD-001"   ← valid (14 chars)
```

`risk_session_start` will return `-1` and reject any ID longer than 15 characters.
Agree on your format before integrating — IDs are used as lookup keys throughout.

---

## Startup (call once when the gateway starts)

```c
risk_engine_init("risk_engine/config/risk_config.json");
risk_register_rekey_callback(your_rekey_handler);
risk_engine_start();
```

**Order matters.** Register the callback before starting the background threads.

---

## When a Session Is Authenticated

Call this immediately after the handshake completes, **before** selecting a crypto algorithm:

```c
risk_session_start(session_id,    /* your unique session ID, max 15 chars  */
                   device_id,     /* stable hardware ID of the IoT device  */
                   device_ip,     /* current IP address of the device      */
                   TB2,           /* TB1 = internal/IoT, TB2 = cloud       */
                   time(NULL));   /* unix timestamp of session start        */
```

---

## Getting the Crypto Mode

```c
RiskDecision d = risk_get_decision(session_id);

/* Use d.recommended_mode to select your algorithm: */
if (d.recommended_mode == CRYPTO_MODE_CLASSICAL) { /* use classical */ }
if (d.recommended_mode == CRYPTO_MODE_PQ)        { /* use PQ       */ }

/* If d.rekey_required == 1, renegotiate with the server immediately. */
if (d.rekey_required) {
    d = risk_get_decision(session_id);   /* get the new mode first */
    /* ... renegotiate ... */
}
```

`risk_get_decision` is synchronous — it reads fresh kernel data and returns a current decision every time you call it.

---

## Rekey Callback (push API)

Implement this function and pass it to `risk_register_rekey_callback`:

```c
void your_rekey_handler(const char *session_id, float new_score) {
    /*
     * IMPORTANT: this is called from the Risk Engine background thread.
     * Do NOT do heavy work here. Set a flag or post to a queue, then
     * handle the renegotiation from your own thread.
     */
    RiskDecision d = risk_get_decision(session_id);
    trigger_renegotiation(session_id, d.recommended_mode);
}
```

---

## When a Session Ends

```c
risk_session_end(session_id, "normal");   /* or "timeout", "reset", etc. */
```

---

## Shutdown

```c
risk_engine_stop();
```

---

## RiskDecision Fields

| Field | Type | Meaning |
|-------|------|---------|
| `session_id` | `char[16]` | Session this decision applies to |
| `crs_score` | `float` | Composite risk score [0.0 – 100.0] |
| `recommended_mode` | `kem_mode_t` | `CRYPTO_MODE_CLASSICAL` or `CRYPTO_MODE_PQ` |
| `rekey_required` | `int` | `1` = renegotiate now, `0` = no action |
| `score_timestamp` | `long` | Unix time when this decision was computed |
| `component_session_age` | `float` | Session age sub-score (for logging) |
| `component_anomaly` | `float` | Behavioral anomaly sub-score (for logging) |
| `component_tx_pattern` | `float` | Traffic pattern sub-score (for logging) |
| `boundary_weight_applied` | `float` | Boundary multiplier used (1.0 or 1.3) |

---

## What the Risk Engine Handles Automatically

- Reading `/proc/net/dev` and `/proc/net/snmp` every 30 seconds
- Fast anomaly detection every 5 seconds
- Per-session `iptables` counting rules (requires root)
- Rekey callback when score crosses thresholds
- Learning window: first 5 minutes of each session builds a traffic baseline

## What You Do Not Need to Know

- How ERS scores are computed
- Which `/proc` fields are read
- Internal session state layout
- Threshold values (configured in `risk_config.json`)

---

## Current Limitations

| Limitation | Impact | Resolution |
|------------|--------|------------|
| First 5 min per session: `tx_pattern` score = 0 | Slightly lower initial sensitivity | Learning window is building baseline — normal |
| No cross-session device memory | New session for known device starts blind | Profile store deferred to next phase |
| iptables requires root | Traffic counting fails if not root | Run gateway process as root, or pre-configure rules |
| Tested with mock data on macOS | May need tuning on Zynq ARM | Full hardware test pending on target board |

---

## Quick Reference

```
risk_engine_init(config_path)
risk_register_rekey_callback(handler)
risk_engine_start()
    ↓
risk_session_start(sid, dev_id, dev_ip, boundary, timestamp)
    ↓
RiskDecision d = risk_get_decision(sid)   ← call anytime
    ↓
risk_session_end(sid, reason)
    ↓
risk_engine_stop()
```
