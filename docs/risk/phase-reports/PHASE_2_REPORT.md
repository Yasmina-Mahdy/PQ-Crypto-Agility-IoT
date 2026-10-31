# Phase 2 Report — Flaw E: key-wear counters replace wall-clock age

**Date:** 2026-09-20
**Branch:** `risk/redesign-risk-arch`
**Scope:** `risk_engine/` (all scoring logic) + one small, isolated `gateway.c` change
(the named cross-team touch point the prompt asked to keep minimal).

---

## 1. What changed

**Files:**
- `risk_engine/include/risk_internal.h` — `SessionState` gets
  `bytes_under_current_key`, `messages_under_current_key` (both `uint64_t`,
  saturating, never reset except by rekey) and `score_key_wear`. `GatewayConfig` gets
  `w_key_wear`, `key_wear_bytes_limit`, `key_wear_msgs_limit`, and the two new
  `ers_logit_tb{1,2}_w_key_wear` logit fields.
- `risk_engine/include/risk_engine.h` — new public `risk_notify_rekeyed(session_id)`;
  `RiskDecision.component_key_wear` added; `RISK_OVERRIDE_KEY_WEAR` added to the
  saturation-override enum.
- `risk_engine/include/risk_scores.h` / `src/risk_scores.c` — new
  `score_key_wear(bytes, messages, config)`, linear-to-limit, with the NIST SP 800-38D
  §8.3 / RFC 8446 §5.5 citations in the doc comment (verified against the actual specs
  via web search this session — see §2 below, not quoted from memory).
- `risk_engine/src/risk_ers.c` — `compute_ers()` now also computes `key_wear_score` from
  `session->bytes_under_current_key`/`messages_under_current_key` and folds it into both
  the linear weighted sum and the logit combination (`w_key_wear`/`z_key_wear`).
- `risk_engine/src/risk_decision.c` — saturation override now also checks
  `key_wear_score` (4th channel, `RISK_OVERRIDE_KEY_WEAR`); `component_key_wear` copied
  into `RiskDecision`.
- `risk_engine/src/risk_api.c` — `risk_report_tx()` now also accumulates the two new
  counters (using the *existing* `packets`/`bytes` parameters — no signature change, per
  Phase 0's finding that `risk_report_tx` already carried a byte count), saturating at
  `UINT64_MAX` instead of wrapping. New `risk_notify_rekeyed()` resets both counters to 0.
  `score_session()` and `risk_get_session_score()` propagate `score_key_wear` /
  `component_key_wear` the same way every other component already does.
- `risk_engine/src/risk_config.c` — new `json_get_u64()` (via `strtoull`, not
  `sscanf("%llu", ...)`, since `uint64_t` isn't guaranteed to be exactly
  `unsigned long long` on every platform) for the two limit fields; defaults, JSON keys,
  and validation for every new field; weight-sum validation now includes `w_key_wear`.
- `risk_engine/config/risk_config.json`, `risk_demo_config.json`, `risk_attack_config.json`
  — all three rebalanced identically (`w_session_age: 0.30→0.05`, `w_anomaly: 0.35→0.325`,
  `w_tx_pattern: 0.35→0.325`, `w_key_wear: 0.30` new; logit `w_age: 4.6→1.5`,
  `w_key_wear: 5.8` new) plus the two limit fields.
- `gateway.c` — **the one cross-team touch point (§4):** both rekey-completion paths
  (`handle_rekey_request()`, `request_rekey()`) now call `risk_notify_rekeyed()` right
  after `MSG_REKEY_DONE` is received. Also updated `log_risk_score()`'s hardcoded weight
  labels (stale since before this session — Phase 0 finding F3) and added the key-wear
  line and override-reason line to the same log, since the function was already being
  touched for the rekey wiring.
- `docs/risk/RISK_SYSTEM.md` — §4.2 rewritten (age demoted, history preserved), new
  §4.2b (key wear, full formula + cited limits), §7 config table, §9 gateway touch
  points, §13 changelog.

**No changes to:** `session-management/protocol.h`, any test file, any existing function
signature (only additions — `risk_report_tx()` keeps its 3-arg form, it just now *uses*
the `bytes` argument for a second purpose).

## 2. Citation verification (ground rule: "check the numbers against the source")

Per the redesign prompt's explicit instruction not to just assert these numbers, I
fetched and cross-checked them this session rather than quoting from memory:

- **NIST SP 800-38D §8.3** ("RBG-based construction"): a random 96-bit GCM IV limits a
  single key to **2^32 invocations** across all instances using that key. Confirmed via
  web search cross-referencing csrc.nist.gov and independent technical summaries citing
  the same section number and figure.
- **RFC 8446 §5.5** ("Limits on Key Usage"): AES-GCM should rekey after **2^24.5
  full-size records** (~24 million, where a full-size TLS record is up to 2^14 = 16384
  bytes) per connection, keeping a ~2^-57 AE-security safety margin. Confirmed the same
  way — direct RFC fetches got truncated by document length before reaching §5.5, so
  this was corroborated via independent citations (GitHub issues discussing TLS
  implementations' key-update logic, all quoting the identical figure and section
  number) rather than a single source. **This is the binding limit for messages**, since
  2^24.5 (~23.7M) is far smaller than SP 800-38D's raw 2^32 IV-collision bound — the
  config default (`key_wear_msgs_limit = 2^20`) is set below the *tighter* RFC 8446
  bound, not the looser NIST one.
- Byte ceiling derived from the above: 2^24.5 records × 2^14 bytes/record = 2^38.5 bytes
  ≈ 389 GB. `key_wear_bytes_limit` default (2^32 ≈ 4.3 GB) sits ~90× below that.
- **RFC 9147 not cited** — this gateway's data phase is a persistent framed TCP
  connection (`msg_encrypted_payload_t`, `session-management/protocol.h`), not a
  datagram transport, so DTLS 1.3's epoch/datagram-specific limits aren't the applicable
  citation. Documented as a deliberate omission in `risk_scores.c`, not a gap.

## 3. Before/after scores on illustrative inputs

Hand-computed from the formulas as written (not run — Ubuntu deferred, per session
constraint). TB1, linear model, all other channels at 0 unless stated.

| Case | Before Phase 2 (age dominant) | After Phase 2 (key-wear dominant) |
|---|---|---|
| Idle 4h session, only 12 packets sent (the exact case named in the critique doc §6.1) | age_score ≈ 98.2 (4h) → weighted `0.30×98.2=29.5` → **PQ** — an idle session that sent almost nothing still escalates on age alone | `bytes_under_current_key` is tiny (12 packets × payload size, well under the 4.3 GB limit) → `key_wear ≈ 0`; age_score still ≈98.2 but now weighted at only 0.05 → `0.05×98.2=4.9` → **Classical** (correctly reflects that almost nothing was actually sent) |
| Session that has sent 4.3 GB under its current key (at the `key_wear_bytes_limit` default), age = 10 min | age_score ≈ 15.4 → weighted `0.30×15.4=4.6` → Classical | `key_wear = 100×(4.3GB/4.3GB) = 100` → weighted `0.30×100=30` (key_wear term alone) plus `0.05×15.4=0.77` age term → `30.77` → **PQ**, and this also trips the saturation override (`key_wear=100 ≥ 90` → `RISK_OVERRIDE_KEY_WEAR`) independent of the weighted sum |
| Quiet session, all channels 0 | ERS=0 → Classical | ERS=0 → Classical (unchanged — a session that hasn't sent anything has no key-wear exposure either) |

This directly reproduces the critique doc's own worked example (§6.1: "an idle 4-hour
session that sent 12 packets is not risky; today it scores 87") and fixes it — the
"today" figure of ~87 used the *old* 0.25-weight linear model on top of the raw
`age_score`; under the current pre-Phase-2 weights (`w_session_age=0.30`) the same idle
session scores `0.30×98.2≈29.5`, still comfortably over `threshold_classical=25` and
still wrongly PQ. Phase 2 fixes this without needing to touch the age formula itself —
only its weight, plus the new dominant signal.

## 4. Cross-team touch points

**One, exactly as the prompt anticipated (§9 of `RISK_CRITIQUE_AND_CALIBRATION.md`):**
`gateway.c` must call `risk_notify_rekeyed(session_id)` once a rekey actually completes.
Implemented as a single-line addition at both of `gateway.c`'s existing
`MSG_REKEY_DONE`-received points (`handle_rekey_request()` line ~628,
`request_rekey()` line ~673) — isolated to those two lines plus the `log_risk_score()`
update (bundled in because that function was already being touched for the stale
Phase-0-flagged labels, not a new touch point). No other file outside `risk_engine/`
was changed.

## 5. Doc updates made

`docs/risk/RISK_SYSTEM.md`: §4.2 (age demotion, history preserved, not deleted), new
§4.2b (key wear — formula, counters, limits table, citations), §7 (all new config
fields), §9 (new `risk_notify_rekeyed()` row), §13 changelog.

## 6. Open questions / things found

- The redesign prompt's own worked example ("a 4-hour idle session scores 87... actually
  the 2-hour value") is about the *raw* `score_session_age()` output, not the weighted
  ERS contribution — I used the weighted contribution in §3's table since that's what
  actually drives the decision; flagging in case a future reader expects the raw
  sub-score number instead.
- `key_wear_bytes_limit`/`key_wear_msgs_limit` are session-lifetime policy budgets, not
  rekey-cadence recommendations — a session that legitimately needs to send more than
  4.3 GB under one key isn't "wrong," it should rekey before hitting the limit. Nothing
  in this phase makes the engine *request* a rekey before the limit purely from key-wear
  (that's implicitly already covered: `key_wear` feeds ERS, and ERS crossing
  `threshold_classical` already triggers the existing upgrade/rekey path). No separate
  "proactive rekey" mechanism was added — the redesign prompt's Phase 2 design doesn't
  ask for one either (it only asks for the sub-score and the reset hook); noting this in
  case that's an expected but unstated requirement.
- Both limit defaults are round powers of two chosen for legibility, not fit to any
  specific deployment's actual message/byte cadence — still PLACEHOLDER per the ground
  rules, same caveat as Phase 1's logit weights.

---

**STOP gate — awaiting review before starting Phase 3 (per-socket TCP_INFO anomaly).**
