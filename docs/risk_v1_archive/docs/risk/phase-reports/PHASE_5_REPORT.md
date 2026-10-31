# Phase 5 Report — Documentation consolidation and timestamps

**Date:** 2026-09-20
**Branch:** `risk/redesign-risk-arch`
**Scope:** documentation only. No code changes.

---

## 1. What changed

Each of Phases 1-4 already updated `RISK_SYSTEM.md` incrementally as it landed
(§4.1-§4.4b formulas, §7 config reference, §9 gateway touch points, §13 changelog).
This phase's job was the remaining consolidation: the reference docs that don't get
touched phase-by-phase, and a final grep for anything those incremental updates missed.

- **`docs/risk/RiskEngine.md` — full rewrite.** This was not just stale, it described
  an API that never existed alongside the current one (`risk_session_start`,
  `risk_get_decision`, `char session_id[16]`, a `db_path` init parameter) — predates
  even the pre-redesign baseline. Rewritten from `risk_engine.h` directly, function by
  function, rather than patched around the wrong parts.
- **`docs/risk/INTEGRATION_GUIDE.md` — fixed a real bug, added Phases 2-4.** Its
  "Change 3" snippet called `risk_evaluate()` with 3 arguments, missing `device_ip` —
  the exact same stale-signature bug `gateway_risk_patch.c` has (confirmed broken since
  Phase 0). Fixed the snippet, added Change 6 (`risk_notify_rekeyed`, Phase 2), Change 7
  (`risk_register_socket`, Phase 3), and Change 8 documented as **not wired** (Phase 4,
  blocked on protocol.h) with the snippet it *would* need, clearly labeled as
  hypothetical.
- **`docs/risk/SYNTHETIC_RUNNER.md` — fixed the Phase 0-flagged stale config table,
  added 5 new scenario descriptions.** Traced the discrepancy to its actual source:
  `synthetic_runner.c`'s `sim_config()` calls the real `risk_config_set_defaults()`, so
  the tool's *scoring* was never wrong — only its hardcoded startup banner `printf`
  (lines ~278-280) is stale, and that's a test-harness file out of scope to edit. Added
  descriptions (not implementations) for scenarios covering the DSS floor, saturation
  override, key-wear escalation, per-socket-vs-host-wide anomaly isolation, and
  declaration mismatch — none of which any of the 4 original scenarios exercise.
- **`docs/risk/PROGRESS.md` — new "Phases 0-4" narrative section, gap updates.** Added
  the "why" behind each phase (condensed from the phase reports, not duplicating them).
  Closed gap #9 (anomaly host-wide) as fixed-with-fallback. Added gap #11 (DSS wire
  protocol — the urgent one), #12 (registry envelopes uncalibrated), #13 (the
  duplicated mini-JSON-parser in `risk_dss.c`, documented as deliberate, not a defect).
  Left gaps #3, #4, #5, #6, #8 as still open/unchanged, since the redesign didn't touch
  any of them.
- **`docs/risk/parameter-sharing.md` — dated merged banner added, body untouched.** Now
  explicitly says the DSS design is merged into `risk_engine` (pointing at
  `RISK_SYSTEM.md §5`), including the one correction made while porting
  (`physiological-alarm`'s classification), while keeping the rest as the original
  prototype snapshot — per instruction, historical reference, not rewritten.
- **`RISK_CRITIQUE_AND_CALIBRATION.md` — new "Resolution status" table.** Maps flaws A,
  C, D, E to the phase that addressed them and what's still open per flaw (not just "is
  it done"); flaws B and F explicitly marked not addressed (out of scope for this
  redesign); Parts II-III (testing architecture, weight derivation) marked fully open —
  the redesign changed *what* the engine computes, not how it's calibrated.
- **`RISK_SYSTEM.md` — remaining stale spots found by the final grep pass:** §1's
  status table and §2.2 ("Two branches, one system") still said DSS was
  prototype-only/unmerged — both predate Phase 4 and were never touched by it since
  they're early, scene-setting sections rather than the formula sections Phase 4 did
  update. Rewrote both. §10 (Progress Snapshot) hadn't been touched by *any* phase and
  still described the pre-redesign state exactly — rewritten. §11's "what exists today"
  bullet and "immediate next actions" checklist still listed the old 3-weight set and
  the DSS port as future work — updated, with the DSS-port item checked off and the
  protocol gap promoted to the top item. Top-of-doc "Older reference docs" timestamp
  line updated to match the docs actually touched this phase.

## 2. The grep methodology

Per the redesign prompt's explicit instruction ("grep the docs for stale claims —
`crs_score = ers`, `/proc/net/snmp` as the primary anomaly source, `w_session_age`-only
age, 'DSS not merged' — and fix every hit"), ran that grep across every file in
`docs/risk/`, not just `RISK_SYSTEM.md`. Every hit was checked individually — most were
correct, historically-accurate uses of those exact phrases (e.g. "`crs_score = ers`
remains the actual default behavior" is a true statement about the gated default, not a
stale claim). The false-positive rate was high enough that a blind find-replace would
have corrupted correct sentences; each hit was read in context before deciding whether
to leave it (historical narrative, correctly dated) or fix it (a present-tense claim
that's no longer true).

## 3. Open questions / things found

- No new code-level findings this phase — it was a documentation pass. The two
  "new" doc bugs found (`INTEGRATION_GUIDE.md`'s missing `device_ip` arg,
  `RISK_SYSTEM.md §1`/§2.2/§10's un-updated DSS status) were both cases of a section
  existing outside the specific sections each content phase's incremental update
  touched — worth remembering for any future phase: grepping for the *specific* stale
  string (e.g. the exact old formula) catches formula-level staleness, but doesn't catch
  a status adjective ("prototype only") sitting in a scene-setting paragraph that
  doesn't repeat the formula at all. A full-document read at the end (this phase) is
  what caught those, not the incremental per-phase greps.
- `gateway_risk_patch.c` remains stale and uncompiled — confirmed again, not fixed.
  Every phase report and now three separate docs (`PROGRESS.md`, `RISK_SYSTEM.md`,
  `INTEGRATION_GUIDE.md`) note this consistently; it was never in scope to fix as part
  of this redesign (it's a reference file outside the compiled `risk_engine` target).

---

**Redesign complete (Phases 0-5).** The one item that carries forward as genuinely
urgent, repeated across every doc that touches it: **DSS needs a
`session-management/protocol.h` field for `session_type` before it can reach a real
device.** Everything else the original five-phase prompt asked for is implemented,
documented, and consistent across `RISK_SYSTEM.md`, `RiskEngine.md`,
`INTEGRATION_GUIDE.md`, `SYNTHETIC_RUNNER.md`, `PROGRESS.md`,
`RISK_CRITIQUE_AND_CALIBRATION.md`, and `parameter-sharing.md`.
