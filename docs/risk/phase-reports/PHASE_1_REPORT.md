# Phase 1 Report — Flaw C: log-odds ERS scoring and saturation overrides

**Date:** 2026-09-20
**Branch:** `risk/redesign-risk-arch`
**Scope:** `risk_engine/` only. No `gateway.c`, `session-management/`, or protocol changes.

---

## 1. What changed

**Files:**
- `risk_engine/include/risk_engine.h` — added `risk_override_reason_t` enum
  (`RISK_OVERRIDE_NONE/SESSION_AGE/ANOMALY/TX_PATTERN`) and `RiskDecision.override_reason`
  field. Additive; no existing field renamed or removed.
- `risk_engine/include/risk_internal.h` — added to `GatewayConfig`: `ers_model[16]`, the
  two per-boundary logit weight blocks (`ers_logit_tb{1,2}_{w0,w_age,w_anomaly,w_tx}`),
  `boundary_logit_bias_tb{1,2}`, `saturation_override_threshold`. Added
  `SessionState.override_reason` so the last decision's override reason survives into
  `risk_get_session_score()`.
- `risk_engine/include/risk_scores.h` / `src/risk_scores.c` — new
  `get_boundary_logit_bias(BoundaryID, config)`, mirroring the existing
  `get_boundary_weight()`.
- `risk_engine/src/risk_ers.c` — new numerically-stable `sigmoidf()`; `compute_ers()` now
  branches on `config->ers_model` ("linear" = unchanged existing formula, "logit" = new
  log-odds combination). Fails closed (`ERS = 100`) if the logit is ever non-finite.
- `risk_engine/src/risk_decision.c` — `compute_decision()` now checks the three raw
  sub-scores against `saturation_override_threshold` before the normal threshold
  comparison, forcing `PQ` and recording `override_reason` if any one channel saturates.
  Applies under both `ers_model` settings — it's a decision-layer safety net, not part of
  the ERS formula itself.
- `risk_engine/src/risk_api.c` — propagates `override_reason` from `RiskDecision` into
  `SessionState` and back out through `risk_get_session_score()`, matching the existing
  pattern for every other per-cycle output field.
- `risk_engine/src/risk_config.c` — defaults, JSON loading, and validation for all new
  fields. `ers_model` defaults to `"linear"`; validated as one of `"linear"`/`"logit"`.
  `saturation_override_threshold` validated to `(0, 100]`.
- `risk_engine/config/risk_config.json`, `risk_demo_config.json`, `risk_attack_config.json`
  — all three updated identically with the new fields, `"ers_model": "linear"`.
- `docs/risk/RISK_SYSTEM.md` — §4.1 rewritten to document both models and the
  saturation override; §7 config table extended with all new fields, marked
  **PLACEHOLDER** where not calibrated; changelog entry added.

**No changes to:** `gateway.c`, `session-management/protocol.h`, any test file, any
existing function signature (only additions).

## 2. Before/after scores on illustrative inputs

All computed by hand from the formulas as written in the code (not run — see Phase 0
report's build-status note; deferred to the Ubuntu device).

| Case | Linear (existing, unchanged) | Logit (new, opt-in) |
|---|---|---|
| Quiet session, all sub-scores 0, TB1 | ERS=0.00 → Classical | logit_p=-4.6 → ERS=1.00 → Classical |
| **Dilution flaw: anomaly=70 alone, age=0, tx=0, TB1** | weighted=0.35×70=24.5 → ERS=24.5 → **Classical** (the flaw) | logit_p=-4.6+5.8×0.70=-0.54 → ERS=36.8 → **PQ (fixed)** |
| Stale session, age=86.47 (7200s), age alone, TB1 (Phase 0 baseline case) | weighted=0.30×86.47=25.94 → ERS=25.94 → PQ | logit_p=-4.6+4.6×0.8647=-0.62 → ERS=34.98 → PQ (same decision, reproduces Phase 0 baseline) |
| Same stale session, TB2 | weighted×1.3=33.72 → PQ | logit_p += ln(1.3)=0.2624 → -0.62+0.26=-0.36 → ERS=41.1 → PQ (same decision) |
| Single channel saturates: tx_pattern=92, others 0, TB1 | weighted=0.35×92=32.2 → PQ already (saturation override redundant here) | logit_p=-4.6+5.8×0.92=0.74 → ERS=67.6 → PQ; **override_reason=RISK_OVERRIDE_TX_PATTERN also recorded** even though the plain threshold check alone would already have escalated |

**Honest caveat on the saturation override:** under the *current* weights and
`threshold_classical=25`, any single sub-score ≥90 already forces PQ through the
ordinary weighted-sum/threshold check on its own (even the smallest weight, 0.30,
gives `0.30×90=27>25`). The override is a correctness *floor* that stays true if
weights are later recalibrated downward (Part III of the critique doc), not something
that changes today's decisions — I did not find an input where it flips an otherwise-
Classical decision to PQ under the current config. Flagging this rather than presenting
it as more consequential than it is.

## 3. Doc updates made

- `docs/risk/RISK_SYSTEM.md` §4.1 (both formulas + saturation override), §7 (all new
  config fields, placeholder-derivation note), §13 changelog, "Last updated" date.

## 4. Cross-team touch points

**None.** Everything in this phase is inside `risk_engine/` — confirmed by design (§10
R4 of `RISK_CRITIQUE_AND_CALIBRATION.md`) and by the diff (§1 above lists every changed
file; none are outside `risk_engine/`).

## 5. Open questions / things found

- The placeholder logit weights (§7 derivation note in `RISK_SYSTEM.md`) are a
  documented judgment call, not a fit — same caveat the redesign prompt requires
  ("not calibrated"). They reproduce every Phase 0 baseline decision I checked by hand
  (quiet session, the two stale-session cases) and fix the named dilution case, but a
  full sweep across more of the Phase 0 CSV's inputs should happen on Ubuntu once the
  code actually runs, before anyone flips `ers_model` to `"logit"` by default.
- Per §4.1's design item 1, "Structure config so each boundary can have its own weight
  block" — implemented as flat dotted key names (`ers_logit.tb1.w0`, etc.) rather than
  real nested JSON objects, because `risk_config.c`'s JSON reader (`find_key()`) is a
  flat string-search parser, not a structured one (same reason `boundary_risk_weight_tb1`
  is already flat, not nested, in the existing config). This satisfies the letter of the
  requirement (each boundary has its own addressable block) without rewriting the config
  parser, which the redesign prompt doesn't ask for. Noting the reasoning here so a
  future reader doesn't mistake the dotted names for a parser bug.
- No inconsistency found between `RISK_SYSTEM.md`'s new text and the code — every
  formula in §4.1 was checked against `risk_ers.c` line-by-line while writing the doc
  update.

---

**STOP gate — awaiting review before starting Phase 2 (key-wear counters).**
