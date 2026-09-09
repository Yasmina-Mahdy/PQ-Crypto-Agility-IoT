# Synthetic Scenario Runner

> **Last updated:** 2026-08-07  
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.  
> **Role:** Test scenario walkthroughs. Use these for regression testing and calibration starting points.

`synthetic_runner.c` is a simulation tool for the Risk Engine scoring pipeline.

## How to Run

```bash
cd risk_engine
make synthetic
```

---

## Output Columns

| Column  | Description |
|---------|-------------|
| `time`  | Minutes elapsed since the session started |
| `lw`    | `[lw]` while the **learning window** is still open; blank once it closes |
| `age`   | Session age sub-score (Category 1). Grows asymptotically: ~63 at 1 h, ~87 at 2 h |
| `anm`   | Behavioral anomaly sub-score (Category 2). Driven by error/drop/retransmit rates |
| `tx`    | Transmission pattern sub-score (Category 3). Deviation from the learned baseline |
| `ERS`   | Final composite risk score after applying the boundary weight |
| `mode`  | Recommended crypto mode (`CLASSICAL` / `PQ`) |
| `rekey` | `1` if a rekey should be triggered this cycle; `0` otherwise |

---

## Active Configuration

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `w_age` | 0.25 | Session age contributes 25% of the weighted score |
| `w_anomaly` | 0.40 | Behavioral anomaly contributes 40% |
| `w_tx` | 0.35 | Transmission pattern contributes 35% |
| `threshold_classical` | 40.0 | ERS ≤ 40 → CLASSICAL |
| `threshold_pq` | 70.0 | ERS > 40 → PQ |
| `rekey_delta_threshold` | 15.0 | Score jump ≥ 15 in one cycle triggers rekey |
| `rekey_absolute_threshold` | 70.0 | Score crossing 70 upward triggers rekey |
| `learning_window` | 300 s | 5 minutes of traffic before intra-session baseline is trusted |
| `TB2 boundary weight` | 1.3× | External (cloud) boundary amplifies the score by 30% |

---

## Scenarios

### Scenario 1 — Normal Quiet Session (30 min, TB1)

**Traffic:** 100 pps, 500 B/pkt, zero errors, drops, and retransmits throughout.  
**Boundary:** TB1 (internal/IoT) — no amplification.  
**Print interval:** every 5 minutes.

**What to observe:**
- Only session age drives the score. Anomaly and tx pattern stay at 0.
- ERS grows slowly following the exponential curve.
- Score stays comfortably below 40 for the entire session → `CLASSICAL` throughout.
- No rekey events.

**Expected outcome:** `CLASSICAL` from start to finish, peak ERS ≈ 10, zero rekeys.

---

### Scenario 2 — Mid-Session DoS Spike (20 min, TB2)

**Traffic:**
- t = 0–10 min: 100 pps, no anomaly (learning window runs during this phase)
- t = 10 min+: 800 pps, err=0.15, drop=0.10, retx=0.20

**Boundary:** TB2 (external/cloud) — 1.3× amplification.  
**Print interval:** every minute.

**What to observe:**
- During the first 5 minutes `[lw]` is shown — the learning window is building
  a baseline from the normal 100 pps traffic.
- After the window closes (t=5 min) the baseline is locked at ~100 pps.
- At t=10 min the attack begins. All three anomaly components (err, drop, retx)
  saturate at their maximums. The tx score spikes because 800 pps far exceeds
  the 150 pps upper bound (100 × 1.5).
- TB2 weight multiplies the weighted score by 1.3, pushing ERS sharply upward.
- The large single-step delta (≥ 15) triggers rekey immediately.

**Expected outcome:** `CLASSICAL` → `PQ` at t=10 min, rekey triggered at spike.

---

### Scenario 3 — Session-Start Attack, No Prior Profile (15 min, TB2)

**Traffic:** 1000 pps, 1000 B/pkt, err=0.15, drop=0.10, retx=0.20 from t=0.  
**Boundary:** TB2.  
**Print interval:** every minute.

**What to observe:**
- The anomaly score is high from the very first step — err/drop/retx all exceed
  their thresholds, so `anm` is near 100 throughout.
- The `tx` score stays **0 the entire time**, even after the learning window
  closes. This is the **known limitation of intra-session baseline**: the window
  collects the attack traffic as normal, so the baseline is "1000 pps" and the
  current rate never appears to deviate.
- The risk engine still detects the attack through the anomaly channel alone and
  recommends `PQ`. However, the tx pattern channel provides no additional signal.

> **Known limitation:** A session-start attack is caught only by the anomaly score.
> The tx pattern score cannot flag traffic that it learned as the baseline.
> Cross-session device profiles (next phase) solve this by providing historical
> bounds from past sessions before the attack started.

**Expected outcome:** `PQ` throughout, anomaly high, tx = 0 throughout.

---

### Scenario 4 — Gradual Escalation (30 min, TB2)

**Traffic:**
- t = 0–5 min: 100 pps, no anomaly (learning window)
- t = 5–25 min: all anomaly signals and packet rate ramp **linearly** from 0 to 2× their maximum thresholds

**Boundary:** TB2.  
**Print interval:** every 2 minutes.

**What to observe:**
- During the learning window `[lw]` is shown and tx = 0.
- After t=5 min the escalation begins. Each metric rises slowly — the per-cycle
  delta stays below the delta rekey threshold (15) for most of the escalation.
- Around t=12 min the weighted score (amplified by TB2's 1.3×) crosses 40 →
  mode transitions from `CLASSICAL` to `PQ`.
- Around t=19 min the score first crosses the absolute rekey threshold (70) in
  an upward direction → rekey is triggered once.
- After that the score continues to rise but no further rekey fires (the crossing
  already happened; the score is now above 70 and staying there).

**Expected outcome:** `CLASSICAL` → `PQ` around t=12 min, single rekey event near t=19 min.
