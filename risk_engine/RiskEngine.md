# Risk Assessment Module

The Risk Assessment Module sits inside the IoT gateway and continuously scores each active session to decide which crypto mode to use. It runs a background scoring loop that watches session age, network anomaly signals, and traffic patterns, then maps the combined score to one of three crypto modes: CLASSICAL, PQ, or HYBRID. The Session Manager calls into this module at session start/end, and polls it for the current decision at any point.

## How It Works

Every scoring interval, the engine computes an Effective Risk Score (ERS) by taking a weighted sum of three sub-scores (session age, behavioral anomaly, and transmission pattern) and multiplying by a boundary weight. The boundary weight amplifies scores for sessions crossing the external (TB2) boundary. The final ERS maps to one of three crypto output tiers: CLASSICAL (low risk), PQ (medium risk), or HYBRID (high risk). If the ERS jumps sharply or crosses an absolute threshold, the engine also sets a rekey flag.

## File Overview

### Configuration
- `config/risk_config.json` — tunable parameters (weights, thresholds, intervals)
- `src/risk_config.c` — loads and validates the config file

### Public API
- `include/risk_engine.h` — the only file other teams need to include
- `risk_api.c` — implements the public functions (not yet built)

### Internal Headers
- `include/risk_internal.h` — internal structs (SessionState, InterfaceStats, DeviceIfaceState, GatewayConfig)

### Scoring
- `include/risk_scores.h` / `src/risk_scores.c` — individual score functions, all pure math
- `include/risk_ers.h` / `src/risk_ers.c` — combines scores into one ERS value
- `include/risk_decision.h` / `src/risk_decision.c` — maps ERS to a crypto mode decision

### Session Management
- `src/risk_session.c` — in-memory store for active session state

### Data Collection (next phase)
- `risk_collect.c` — reads /proc and iptables to get real network data

## Functions

### risk_config.c
- `risk_config_load(path, config)` — reads JSON config file into struct
- `risk_config_validate(config)` — checks weights sum to 1.0, thresholds valid
- `risk_config_set_defaults(config)` — fills in safe default values
- `risk_config_print(config)` — prints current config to stderr

### risk_session.c
- `risk_session_store_init()` — zeroes the session store; call once at startup
- `risk_session_create(session_id, device_id, device_ip, boundary, start_timestamp)` — adds a new session slot
- `risk_session_get(session_id)` — returns a pointer to the session, or NULL if not found
- `risk_session_delete(session_id)` — marks the session slot as free
- `risk_session_count()` — returns the number of currently active sessions
- `risk_session_get_by_index(index)` — used by the scoring loop to iterate all active sessions

### risk_scores.c
- `score_session_age(session_age_seconds)` — Category 1: exponential curve, 0–100
- `score_behavioral_anomaly(inputs)` — Category 2: weighted sum of error, drop, retransmit rates
- `score_tx_pattern(current, session)` — Category 3: deviation from intra-session baseline
- `get_boundary_weight(boundary)` — Category 4: returns 1.0 for TB1, 1.3 for TB2

### risk_ers.c
- `compute_ers(age, anomaly, tx, session, config)` — assembles all four categories into one ERS
- `compute_anomaly_inputs(rx_pkt, rx_err, rx_drop, retransmit)` — derives AnomalyInputs from raw counter deltas
- `compute_tx_inputs(packets, bytes, time_s)` — derives TxPatternInputs from raw counter deltas

### risk_decision.c
- `compute_decision(session_id, ers_result, session, config)` — maps ERS to a RiskDecision with mode and rekey flag

## Who Calls What and When

```
Gateway starts up:
  risk_engine_init()              ← called once at startup
  risk_set_available_modes()      ← Crypto Engine calls this
  risk_register_rekey_callback()  ← Session Manager calls this

Session starts:
  risk_session_start()            ← Session Manager calls this after auth
  risk_get_decision()             ← Session Manager calls this for initial mode

Session running:
  [scoring loop runs in background automatically]
  rekey_callback()                ← Risk Engine calls Session Manager if rekey needed

Session Manager wants current decision:
  risk_get_decision()             ← Session Manager can call this anytime

Session ends:
  risk_session_end()              ← Session Manager calls this on teardown
```

## Crypto Mode Thresholds

| ERS Range  | Crypto Mode |
|------------|-------------|
| 0 – 40     | CLASSICAL   |
| 41 – 70    | PQ          |
| 71 – 100   | HYBRID      |

Thresholds are tunable via `risk_config.json` (`threshold_classical`, `threshold_pq`).

## Notes

- **MAX_SESSIONS** is currently 256 — needs revisiting before production deployment
- **device_id and device_ip** fields are in SessionState but not yet used for anything beyond identification; iptables-based per-device counters are deferred
- **DeviceIfaceState** struct exists in risk_internal.h but the iptables data collection layer (`risk_collect.c`) is not yet built
- **Device profile (cross-session history)** was removed from `score_tx_pattern` and `compute_ers` for now. Will be added back in a later phase to improve tx pattern scoring for session-start attacks.
- **TB2 boundary weight (1.3)** is an initial engineering estimate — needs validation against real traffic data from both boundaries
- **Anomaly thresholds** (5% error, 5% drop, 10% retransmit) need tuning against real IoT traffic captures
- **risk_set_available_modes** and **risk_register_rekey_callback** are stubbed out in the public API — Hardware Team and Session Manager integration is pending (REVIEW LATER)
- **Rekey on score decrease** is not currently triggered — only escalation mid-session, never de-escalation. Confirm with Session Manager team whether downward mode switching should happen mid-session.
