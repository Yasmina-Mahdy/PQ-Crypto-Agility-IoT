# Synthetic Scenario Runner

> **Last updated:** 2026-09-20
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.
> **Role:** Test scenario walkthroughs. Use these for regression testing and calibration starting points.

`synthetic_runner.c` is a simulation tool for the Risk Engine scoring pipeline.

**Correction (Phase 5, 2026-09-20):** the "Active Configuration" table below was
completely stale — it described `w_age=0.25`/`w_anomaly=0.40`/`threshold_pq=70`/a
delta-and-absolute rekey trigger, none of which have existed in the scoring code since
before this redesign started (`risk_decision.c` has only ever had the single-threshold,
upgrade-only trigger — see `RISK_SYSTEM.md §6`). **The tool's actual scoring was never
wrong** — `synthetic_runner.c`'s `sim_config()` calls the real
`risk_config_set_defaults()`, so it has always picked up whatever the real engine
defaults to, including every Phase 1-4 change, automatically. Only the **printed
startup banner** (`synthetic_runner.c` lines ~278-280, a hardcoded `printf`) is stale —
it's a test-harness file, out of scope to edit here (per this redesign's "no testing
work" rule), so this doc now documents the real values it actually runs with instead of
what it prints.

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

`sim_config()` calls `risk_config_set_defaults()` — the actual compiled-in defaults, as
of Phase 4 (note: these are `risk_config.c`'s **defaults**, which differ slightly from
the three *deployed* `risk_config*.json` files on `threshold_classical` — 40.0 here vs.
25.0 deployed; flagged as a pre-existing discrepancy in Phase 0's report, not something
this tool controls):

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `w_session_age` | 0.05 | Session age/freshness weight |
| `w_anomaly` | 0.25 | Behavioral anomaly weight |
| `w_tx_pattern` | 0.25 | Transmission pattern weight |
| `w_key_wear` | 0.25 | Key-wear weight (Phase 2) |
| `w_declaration_mismatch` | 0.20 | Declaration-mismatch weight (Phase 4) — always 0 here, since this tool never calls `risk_report_app_msg()` |
| `threshold_classical` | 40.0 | CRS/ERS ≤ this → CLASSICAL (compiled-in default, not the deployed 25.0) |
| `ers_model` | `"linear"` | Default model (Phase 1's `"logit"` opt-in exists but isn't exercised here) |
| `saturation_override_threshold` | 90.0 | Any channel ≥ this forces PQ (Phase 1) — not previously documented here at all |
| `dss_enabled` | false | DSS/floor logic (Phase 4) inactive — `risk_evaluate()`, not `_ex()`, is what this tool would need to exercise it, and it doesn't |
| `learning_window_seconds` | 60 | Real value — the old table's "300 s" never matched any config file |
| `boundary_risk_weight_tb2` | 1.3× | External (cloud) boundary multiplier (linear model only) |

**Not real, never existed in the scoring code:** `threshold_pq`, `rekey_delta_threshold`,
`rekey_absolute_threshold`. The only rekey trigger is upgrade-only mode-crossing
(`RISK_SYSTEM.md §6`) — no delta or absolute score thresholds have ever driven a rekey
in `risk_decision.c`. The scenario walkthroughs below predate that correction and should
be read for their qualitative shape (what each traffic pattern does to which channel),
not their exact numeric crossing points, which won't reproduce under the real
single-threshold rule.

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

---

## New scenarios worth adding (Phase 5 — description only, not implemented)

Per this redesign's scoping, test work is out of scope, but the four scenarios above
don't cover any of Phases 1-4. Descriptions only, for whoever picks up the test-suite
rewrite:

- **Scenario 5 — DSS floor at t=0.** `dss_enabled=true`, a `patient-vitals-stream`
  session opens via `risk_evaluate_ex()`. Expect `floor_applied=1` and mode `PQ` from
  the very first scoring cycle, before any traffic — the point being that this is the
  one case none of Scenarios 1-4 can produce, since they all only exercise
  `risk_evaluate()` (`session_type=NULL`).
- **Scenario 6 — saturation override without threshold crossing.** Hold every channel
  at a moderate, sub-threshold level except one pinned at exactly
  `saturation_override_threshold` (90). Expect `override_reason` set to that channel and
  mode `PQ`, and — separately — a case where lowering the pinned channel to 89
  flips back to whatever the plain weighted sum says, to prove the override is a real
  boundary condition, not always-PQ once channels are non-zero.
- **Scenario 7 — key-wear-only escalation.** Zero age/anomaly/tx/declaration-mismatch,
  drive `bytes_under_current_key` up to `key_wear_bytes_limit` via repeated
  `risk_report_tx()` calls with no other traffic shape. Expect `key_wear` alone to cross
  `threshold_classical`, and `risk_notify_rekeyed()` mid-scenario to reset it back to 0
  — this is the case Phase 2 was built for (the critique doc's "idle 4h session that
  sent 12 packets" no longer scores as risky, but a session that legitimately sent a lot
  under one key should).
- **Scenario 8 — per-socket vs. host-wide anomaly isolation.** Two sessions, one with
  `risk_register_socket()` called and one without, both experiencing the *same*
  unrelated background retransmit noise on the host. Expect the registered session's
  `anomaly_source=PER_SOCKET` and an anomaly score unaffected by the noise; the
  unregistered session's `anomaly_source=HOST_WIDE_DEGRADED` and an anomaly score that
  does pick up the noise — this is `risk_demo.c` Run 2's gap #9 false positive, but as a
  controlled A/B instead of an unprompted one.
- **Scenario 9 — declaration mismatch.** A session declares `device-heartbeat` (small,
  low-rate envelope) but sends `imaging-upload`-sized messages via
  `risk_report_app_msg()`. Expect `declaration_mismatch` to rise and (depending on
  weight) contribute to or trigger escalation — the case the redesign prompt's Phase 4
  part 3 names explicitly: "a low-sensitivity declaration that carries bulk data must
  escalate."
