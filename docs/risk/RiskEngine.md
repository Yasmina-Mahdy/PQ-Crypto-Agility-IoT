# Risk Assessment Module

> **Last updated:** 2026-08-07  
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.  
> **Role:** API reference and per-file architecture. Read this to understand function signatures and module boundaries.

The Risk Assessment Module sits inside the IoT gateway and continuously scores each active session to decide which crypto mode to use. It runs a background scoring loop that watches session age, network anomaly signals, and traffic patterns, then maps the combined score to a crypto mode. The Session Manager calls into this module at session start/end and polls it for the current decision at any point.

---

## Public API

The only file other teams need to include is `include/risk_engine.h`.

### Lifecycle

```c
int risk_engine_init(const char *config_path, const char *db_path);
```

Load config and initialise state. Call once at gateway startup before anything else. `config_path` is the path to `risk_config.json`; `db_path` is reserved (pass NULL).

```c
int risk_engine_start(void);
int risk_engine_stop(void);
```

Start and stop the background scoring loop thread.

---

### Session Manager API

```c
int risk_session_start(const char *session_id,
                       const char *device_id,
                       const char *device_ip,
                       BoundaryID boundary,
                       long start_timestamp);
```

Register a new session. Call immediately after authentication. `boundary` is `TB1` for internal/IoT sessions or `TB2` for external/cloud sessions.

```c
RiskDecision risk_get_decision(const char *session_id);
```

Retrieve the latest risk decision for a session. Safe to call at any time — the scoring loop updates decisions in the background. Returns a `RiskDecision` with `recommended_mode = CRYPTO_MODE_CLASSICAL` if the session is not found or before the first scoring cycle.

```c
int risk_session_end(const char *session_id, const char *reason);
```

Deregister a session on teardown. `reason` is a short string for logging (e.g. `"normal"`, `"timeout"`).

```c
int risk_register_rekey_callback(rekey_callback_fn callback);
```

Register a push-API callback for rekey events. The callback is invoked from the scoring loop thread whenever `rekey_required = 1`. Signature:

```c
typedef void (*rekey_callback_fn)(const char *session_id, float new_score);
```

---

### Crypto Engine API

```c
int risk_set_available_modes(kem_mode_t *modes, int count);
```

Tell the Risk Engine which crypto modes the hardware currently supports. The engine will not recommend a mode that is not in this list, falling back to the next available mode. Call at startup and whenever hardware capability changes.

---

### RiskDecision Fields

`risk_get_decision()` returns a `RiskDecision` struct:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `session_id` | `char[16]` | Session this decision applies to |
| `crs_score` | `float` | Composite risk score [0.0 – 100.0] |
| `recommended_mode` | `kem_mode_t` | `CRYPTO_MODE_CLASSICAL` or `CRYPTO_MODE_PQ` |
| `rekey_required` | `int` | 1 if a rekey should be triggered now |
| `score_timestamp` | `long` | Unix time when the score was computed |
| `component_session_age` | `float` | Session age sub-score [0 – 100] |
| `component_anomaly` | `float` | Behavioral anomaly sub-score [0 – 100] |
| `component_tx_pattern` | `float` | Tx pattern deviation sub-score [0 – 100] |
| `boundary_weight_applied` | `float` | Boundary multiplier used (1.0 or 1.3) |

---

### Crypto Mode Thresholds

| ERS Range | Mode |
| --------- | ---- |
| 0 – 40 | `CRYPTO_MODE_CLASSICAL` |
| 41 – 100 | `CRYPTO_MODE_PQ` |

Thresholds are tunable via `config/risk_config.json` (`threshold_classical`, `threshold_pq`). `CRYPTO_MODE_HYBRID` is defined but not active — stretch goal pending Hardware Team confirmation.

---

## Who Calls What and When

```
Gateway starts up:
  risk_engine_init()              <- called once at startup
  risk_set_available_modes()      <- Crypto Engine calls this
  risk_register_rekey_callback()  <- Session Manager calls this
  risk_engine_start()             <- called once after init

Session starts:
  risk_session_start()            <- Session Manager calls this after auth

Session running:
  [scoring loop runs in background automatically]
  risk_get_decision()             <- Session Manager calls this anytime
  rekey_callback()                <- Risk Engine calls Session Manager if rekey needed

Session ends:
  risk_session_end()              <- Session Manager calls this on teardown

Gateway shuts down:
  risk_engine_stop()
```

---

## How Scoring Works

Each scoring cycle the engine computes an ERS (Effective Risk Score) from four categories:

1. **Session Age** — exponential curve; ~63 at 1 hour, ~87 at 2 hours.
2. **Behavioral Anomaly** — weighted sum of error rate, drop rate, and retransmit rate against fixed thresholds.
3. **Transmission Pattern** — deviation from an intra-session baseline learned during `learning_window_seconds`. The baseline is the running mean of packet rate and packet size sampled every scoring interval (idle intervals aren't sampled, so a quiet start doesn't poison it); once ≥2 samples exist, the boundary is `mean + 2σ` and deviation is scored as excess standard deviations beyond that, saturating at 4σ. With <2 samples the boundary falls back to a flat mean×1.5. The baseline is frozen once the window closes — deviation is re-evaluated fresh every scoring cycle, so freezing doesn't mean the signal goes stale, just that "normal" is anchored to session start rather than drifting. Returns 0 until the window closes.
4. **Boundary Weight** — multiplier applied to the weighted sum: `boundary_risk_weight_tb1`/`boundary_risk_weight_tb2` from config (1.0 / 1.3 by default).

There is a single elevated threshold, `threshold_classical`. Crossing it upward moves the recommended mode from Classical to PQ, and that mode escalation *is* the rekey trigger — there is no separate delta or absolute rekey threshold. Once a session is escalated to PQ it never downgrades mid-session, and a rekey never fires on a score decrease. The very first scoring cycle for a session never triggers a rekey (nothing to escalate from yet).

---

## File Overview

| File | Purpose |
| ---- | ------- |
| `include/risk_engine.h` | Public API — only file other teams include |
| `src/risk_api.c` | Implements the public API and scoring loop thread |
| `src/risk_scores.c` | Pure score functions (age, anomaly, tx pattern, boundary) |
| `src/risk_ers.c` | Assembles sub-scores into one ERS value |
| `src/risk_decision.c` | Maps ERS to a crypto mode and rekey flag |
| `src/risk_session.c` | In-memory session store |
| `src/risk_collect.c` | Reads /proc and iptables for real network data |
| `src/risk_config.c` | Loads and validates `risk_config.json` |
| `config/risk_config.json` | Tunable weights, thresholds, and intervals |

---

## Known Limitations and Open Items

- **MAX_SESSIONS = 256** — needs revisiting before production deployment.
- **Cross-session device profiles** removed from `score_tx_pattern` for now. Without them, session-start attacks are only caught by the anomaly score — the tx pattern channel cannot flag traffic it learned as the baseline. Will be added in a later phase.
- **TB2 boundary weight (1.3)** is an initial estimate — needs validation against real traffic data.
- **Anomaly thresholds** (5% error, 5% drop, 10% retransmit) need tuning against real IoT traffic captures.
- **Rekey on score decrease** is intentionally never triggered — this is a confirmed design decision, not an open question. Escalation only; de-escalation happens only on session restart.
