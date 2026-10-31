# Phase 4 Report — Flaw A + DSS integration: t=0 policy floor and application packet tracing

**Date:** 2026-09-20
**Branch:** `risk/redesign-risk-arch`
**Scope:** `risk_engine/` only, by explicit decision (see §1). No `gateway.c` or
`session-management/protocol.h` changes in this phase.

---

## 🚨 URGENT — action needed before this can go live

**There is no wire-protocol field for `session_type`.** Everything in this phase is
implemented and testable, but the live gateway cannot pass a real `session_type` to it
without a change to `session-management/protocol.h`, and **that change was explicitly
scoped out of this phase** (see §1). Concretely:

- `risk_evaluate_ex()`, `risk_redeclare_session_type()`, and `risk_report_app_msg()` all
  exist, all work, and are all callable today by anything that has a `session_type`
  string or a message to report — tests, a standalone tool, or a future gateway.
- `gateway.c` was **not modified** in this phase and still only calls the plain
  `risk_evaluate()` (which forwards `session_type = NULL`).
- If `dss_enabled` is ever turned on for the live gateway **before** the protocol change
  lands, every real session will get the worst-case DSS fallback (fails closed
  correctly — not a security bug — but provides no actual differentiation between
  session types, defeating the point of DSS).

**Next step:** schedule a discussion with the session-management team about the wire
format — length-prefixed vs. fixed-size `session_type` field, versioning, bounds-checking
— before touching `protocol.h`. This is flagged in three places so it isn't missed:
this report, `RISK_SYSTEM.md §3` (with a callout box), and the doc comment on
`risk_evaluate_ex()` in `risk_engine.h`.

---

## 1. Why gateway.c and protocol.h weren't touched

The redesign prompt's own contingency for this ("If protocol changes are not approved,
implement the engine side fully and leave the gateway wiring as a documented TODO") was
exercised here, on explicit instruction: don't touch `session-management/`, add an
urgent coordination note instead. Since `gateway.c` has no source for a real
`session_type` without the protocol change, there was nothing for it to newly parse or
pass through — `gateway.c` needed zero changes to remain fully backward compatible.

## 2. What changed

**New files:**
- `risk_engine/include/risk_dss.h`, `risk_engine/src/risk_dss.c` — DSS formula
  (`risk_dss_score()`), the registry loader/lookup (`risk_dss_load_registry()`,
  `risk_dss_lookup()`), all config-driven (every constant — the three axis tables and
  the 17-entry registry — comes from config/JSON, nothing hardcoded).
- `risk_engine/config/session_registry.json` — the 17-type registry ported from
  `feat/application-specific-parameter-sharing`, plus a Phase-4-new expected traffic
  envelope per entry (message size range, rate range, direction ratio — all
  **PLACEHOLDER**, see §6).

**Engine changes:**
- `risk_engine.h` — `risk_evaluate_ex()` (new, `risk_evaluate()` is now a 1-line
  wrapper forwarding `session_type=NULL`), `risk_redeclare_session_type()` (new),
  `risk_report_app_msg()` (new); `RiskDecision` gets `dss_score`,
  `session_type_known`, `floor_applied`, `component_declaration_mismatch`;
  `risk_override_reason_t` gets `RISK_OVERRIDE_DECLARATION_MISMATCH`.
- `risk_internal.h` — `SessionState` gets `session_type`, `session_type_known`,
  `dss_score`, and the app-message running counters (`app_msg_count`/`app_msg_bytes`/
  `app_msg_bytes_dev_to_gw`, O(1), reset every cycle — no ring buffer needed, satisfies
  "bound all memory" without one). `GatewayConfig` gets `dss_enabled`, `alpha`/`beta`,
  `dss_pq_required_floor`, `session_registry_path`, the three DSS axis-table arrays,
  and the `declaration_mismatch` sub-weights/tolerances.
- `risk_scores.c`/`.h` — new `score_declaration_mismatch()`, same tolerance-style
  approach as `score_tx_pattern`'s flat-tolerance fallback, applied against a
  **declared** prior (the registry envelope) instead of a **learned** one.
- `risk_ers.c` — `compute_ers()` now also computes `declaration_mismatch_score` and
  folds it into both models; for the logit model, DSS is folded in as **another
  log-odds term** (`w_dss·z_dss`, gated by `dss_enabled`) rather than a post-hoc blend,
  per the redesign prompt's explicit instruction — meaning `compute_ers()`'s output
  literally **is** CRS for the logit model. **Signature unchanged** (still reads
  everything it needs from the `session` pointer it already receives, matching Phases
  1-3's pattern, since `test_ers.c` calls it directly in 10 places).
- `risk_decision.c` — `compute_decision()` now computes the linear-model CRS blend
  (`alpha*dss + beta*ers`, only when `dss_enabled`), the t=0 floor, and decides mode via
  `floor → saturation override → CRS threshold`, in that order. **Signature unchanged**
  for the same reason (`test_decision.c`, 15 call sites).
- `risk_api.c` — `risk_evaluate_ex()` (session_type lookup at handshake, gated by
  `dss_enabled`), `risk_redeclare_session_type()` (DSS may only increase — a lower
  redeclaration is logged and ignored), `risk_report_app_msg()`, and a new
  `update_declaration_mismatch()` helper called from `collect_and_compute()` alongside
  the Phase 2/3 helpers. `risk_engine_init()` loads the registry unconditionally
  (cheap; ready the moment `dss_enabled` flips without a re-init).
- `risk_config.c` — defaults, JSON keys, validation for every new field
  (`alpha+beta==1`, `w_decl_rate+size+direction==1`, `dss_pq_required_floor∈(0,100]`,
  etc.) — same pattern as every prior phase.
- **ERS weights rebalanced again** (5 channels now): `w_session_age=0.05` (unchanged),
  `w_anomaly`/`w_tx_pattern`/`w_key_wear` trimmed from 0.325/0.325/0.30 to 0.25 each,
  `w_declaration_mismatch=0.20` new. Still sums to 1.0.

**No changes to:** `gateway.c`, `session-management/protocol.h`, any test file, any
existing function's signature.

## 3. A real bug found and fixed while porting

While writing `RISK_SYSTEM.md §5.3`'s registry table, I checked it line-by-line against
the actual prototype source (`git show
feat/application-specific-parameter-sharing:src/common/session_registry.c`) rather than
trusting the doc's existing table. **The doc's own table was wrong**:
`physiological-alarm` was listed as long-term/irreversible/recurring (DSS 97.5); the
prototype's actual source has it as **short-term/partially-recoverable/recurring**
(DSS 40.0). I made the same mistake once myself while first writing
`session_registry.json` (copied the doc's wrong value instead of the verified source),
caught it by re-deriving all 17 DSS values from the formula and cross-checking, and
fixed both the config file and the doc. Several other DSS values in the doc's old table
were also arithmetically wrong (e.g. `waveform-snapshot` should clamp to 100, the doc
said 37.5) — the corrected table in `RISK_SYSTEM.md §5.3` is now derived directly from
`risk_dss_score()`'s formula, not hand-computed.

## 4. Before/after on the illustrative case from the flaw description

Flaw A: "a `patient-vitals-stream` session runs classical for 61 minutes before the age
term trips PQ" — the engine had the DSS information to know PQ was required at t=0, but
used it reactively instead.

| | Before Phase 4 (`dss_enabled=false`) | After Phase 4 (`dss_enabled=true`, hypothetically — not live, see urgent note) |
|---|---|---|
| `patient-vitals-stream` session opens | `risk_evaluate()` → ERS≈0 at t=0 → **Classical**, escalates reactively later (§4.2's ~76 min TB1 crossing under the logit weights, or whenever anomaly/tx trips) | `risk_evaluate_ex(..., "patient-vitals-stream")` → DSS = 100 (clamped) ≥ `dss_pq_required_floor=90` → **`floor_applied=1`, PQ from t=0**, before any application byte |
| `device-heartbeat` session opens | Same as above — starts Classical, escalates only on behavior | DSS = 13.5, well under the floor → starts Classical, exactly as before — **this is the one deliberately-kept classical→PQ escalation path** the critique doc's §2.4 asks for (low-DSS types where reactive ERS escalation is the right tense) |

This is the case Phase 4 part 2 was scoped to fix, and it's fixed **in the engine** —
the only thing standing between this and being true for a real device is the wire
protocol gap in the urgent note above.

## 5. §5.4 open questions — answered with recommendations, not decided silently

Per the redesign prompt's explicit instruction not to decide these unilaterally,
recommendations only (full reasoning in `RISK_SYSTEM.md §5.4`, items 3-4):

- **Threshold split (item 3):** recommend **against** splitting `threshold_classical`
  into separate DSS/ERS thresholds for now — it adds a second free parameter with
  nothing to calibrate it against yet (same non-identifiability concern the critique
  doc raises for the ERS weights). Adjust `alpha`/`beta` first if the "13-15 of 17
  types resolve to PQ" behavior proves too aggressive once real data exists.
- **`dss_flags` to device (item 4):** recommend **not** returning it — it's an
  information-disclosure surface (lets a device probe exactly how it was classified)
  for a debugging convenience a server-side log already covers.

## 6. Doc updates made

`docs/risk/RISK_SYSTEM.md`: §3 (CRS, now implemented, urgent callout), §4.1 (5-channel
ERS formula for both models), §5 (DSS status, corrected registry table, new §5.3b
envelope section, §5.4 recommendations), §6 (decision order: floor → override →
threshold), §7 (all new config fields), §8 (Requirement 2 status updated), §9 (gateway
row marked "deliberately not wired, blocked on protocol"), §12 (new files), §13
(changelog), top-of-doc status banner.

## 7. Cross-team touch points

**None landed this phase** — the one real touch point (`session-management/protocol.h`
+ `gateway.c` handshake parsing) is exactly the urgent item above, deliberately
deferred pending a scheduled discussion, not implemented as a guess.

## 8. Open questions / things found

- `app_msg_type` (the third parameter to `risk_report_app_msg()`) is accepted and
  ignored — there's no per-message-type envelope yet, and no wire field to carry it
  even if there were. Reserved for whenever the protocol discussion happens, per the
  redesign prompt's "may be 0 if the protocol doesn't carry one yet" allowance.
- The 17 traffic envelopes in `session_registry.json` are genuinely order-of-magnitude
  guesses from each type's description (e.g. "imaging-upload gets a large one-off
  size"), not measured — flagged inline in the registry's own `_comment` field and in
  `RISK_SYSTEM.md §5.3b`. `declaration_mismatch` will not produce meaningful scores
  until these are replaced with real captures.
- `risk_redeclare_session_type()`'s "DSS may only increase" rule compares the *new*
  type's DSS score directly against the session's *current* `dss_score` — this is a
  simpler rule than tracking the actual (horizon, reversibility, aggregation) triple
  and re-deriving monotonicity per-axis, but is faithful to the prototype's stated
  intent ("DSS may only go up") and is easy to audit.
- Every new placeholder constant in this phase (DSS floor, declaration_mismatch
  weights/tolerances, alpha/beta) carries the same "not calibrated" caveat as every
  prior phase's placeholders — tracked collectively, not repeated per-field here.

---

**STOP gate — final review (Phase 4 was the last content phase in the redesign
prompt; Phase 5 is documentation consolidation, and most of that consolidation has
already been done incrementally in each phase's own `RISK_SYSTEM.md` updates).**
