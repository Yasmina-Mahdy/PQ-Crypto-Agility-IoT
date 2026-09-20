# Phase 0 Report — Recon and Baseline

**Date:** 2026-09-20
**Branch:** `risk/phase-0-recon` (cut from `feat/session-risk-monitoring`)
**Scope:** no behaviour changes. Verification + baseline only, per
`CLAUDE_CODE_RISK_REDESIGN_PROMPT.md` Phase 0.

---

## 1. What changed

Nothing in `risk_engine/`, `gateway.c`, or `session-management/`. New files only:

- `docs/risk/baseline/phase0_baseline.csv` — hand-computed baseline score trace.
- `docs/risk/phase-reports/PHASE_0_REPORT.md` — this file.

## 2. Build status

**Not run.** This environment is macOS; `risk_engine/src/risk_collect.c` targets
`/proc/net/dev`, `/proc/net/snmp`, and iptables via `popen()`, none of which exist on
macOS, and the project is Ubuntu-targeted. Per explicit instruction for this session,
compiling/running is deferred to the Ubuntu device; do that before trusting any of the
numbers below beyond hand-arithmetic. Nothing in Phases 1–4 as planned should be
macOS-blocked to *write* (all pure scoring-function changes), only to *run*.

## 3. Baseline score trace

`docs/risk/baseline/phase0_baseline.csv`. Hand-computed from the verified formulas below
against `risk_attack_sim.c`'s two most precisely-specified isolations (age, anomaly —
exact deltas are in the source) and a recomputation of `SYNTHETIC_RUNNER.md` Scenarios
1–2 under the *actually deployed* config (see finding F1 below — the doc's own worked
numbers use a stale weight set that doesn't match any `risk_config*.json` in the repo).
`tx_pattern` and `boundary` isolations are timing-sensitive (depend on exactly which
full-score cycles land inside the 8s send bursts) and are left for a real run on Ubuntu
rather than guessed by hand — RISK_SYSTEM.md §4.5 already has an empirically-verified
TB1=35.1/TB2=45.7 pair for the boundary case, which is the number to diff against, not
hand-derive again.

## 4. Verified against real code (Ground rule: "verify before you assume")

Read directly, not from docs:

- `risk_engine/include/risk_engine.h`, `risk_internal.h`, `risk_decision.h`, `risk_ers.h`,
  `risk_scores.h`, `risk_collect.h`
- `risk_engine/src/risk_scores.c`, `risk_ers.c`, `risk_decision.c`, `risk_api.c`,
  `risk_config.c`, `risk_session.c`
- `risk_engine/config/risk_config.json`, `risk_demo_config.json`, `risk_attack_config.json`
- `gateway.c` (risk wiring: lines ~150-293, ~678-750, ~755-880)
- `session-management/protocol.h` (full file, 173 lines)
- `feat/application-specific-parameter-sharing`: `src/common/protocol.h`,
  `src/common/session_registry.{h,c}`, `src/mock_gateway/main.c` (via `git show`, no
  checkout/merge)
- `risk_attack_sim.c` (all four isolation scenarios), `docs/risk/SYNTHETIC_RUNNER.md`,
  `docs/risk/RISK_SYSTEM.md` (full)

**Confirmed matching the redesign prompt's "current state" summary:**
- `ERS = clamp((0.30·age + 0.35·anomaly + 0.35·tx) × boundary_weight, 0, 100)`, TB1=1.0,
  TB2=1.3, `threshold_classical=25`, strict `>` (`risk_decision.c:41`).
- `risk_decision.c:71` — `d.crs_score = ers;` exactly. No DSS term anywhere on this branch.
- `gateway.c:765` — `g->trust_boundary = TB2;` hardcoded, unconditionally, every session.
- Decisions are upgrade-only: `risk_decision.c:46-47` (no-downgrade rule) and `:67-69`
  (rekey fires only `recommended > last_recommended_mode`).
- `risk_evaluate(session_id, trust_boundary, session_created, device_ip)` — 4 args,
  confirmed in `risk_engine.h:118` and the only live call site `gateway.c:281`.
- `risk_report_tx(session_id, packets, bytes)` — **already takes a byte count.** This
  matters for Phase 2: the prompt's "if `risk_report_tx` doesn't currently receive a byte
  count, add a new function" branch does not apply. `bytes_under_current_key` can
  accumulate from the existing `bytes` parameter; no new function needed for that part.
  A new function *is* still needed for `risk_notify_rekeyed()` (Phase 2 step 2), which
  doesn't exist yet in any form.
- `risk_session_close(session_id)` — 1 arg, matches.

## 5. DSS prototype inventory (`feat/application-specific-parameter-sharing`)

Read via `git show`, not checked out, not merged. Files: `src/common/protocol.h`,
`src/common/session_registry.{h,c}`, `src/mock_gateway/main.c`, `src/device_cli/main.c`,
`src/common/net.{h,c}`, `PARAMETER_SHARING.md`, `README.md`.

- **Formula** (`session_registry.c`): `DSS = clamp(horizon_base[h] ×
  reversibility_modifier[r] + aggregation_addend[a], 0, 100)`.
  `horizon_base = {5.0, 30.0, 70.0, 95.0}`,
  `reversibility_modifier = {0.70, 1.00, 1.25, 1.00}` (index 3 unused/"reserved", commented
  "treated as partial per spec 3.2" — confirms the redesign prompt's flag about a 4th
  entry for 3 documented levels; it is intentional, not a bug, per the prototype's own
  comment, but still worth a `RISK_SYSTEM.md` note once ported).
  `aggregation_addend = {0.0, 10.0}`.
- **Registry**: 17 medical `session_type` entries, exactly matching `RISK_SYSTEM.md §5.3`'s
  table.
- **Fail-closed fix**: `mock_gateway/main.c` — unregistered `session_type` maps to
  `(HORIZON_PERMANENT, REV_IRREVERSIBLE, AGG_RECURRING)` with `known=0` flagged in the
  response, explicitly *not* an all-zero default. Confirmed present, exactly as
  `RISK_SYSTEM.md §5.4` item 1 describes.
- **Escalation scope**: the mock gateway is a stateless request/response server — each
  connection is scored independently with no session store, so there is no cross-session
  ratchet to inherit in the first place. The "per-session, not per-device" property is
  true *by construction* in the prototype (nothing to port here beyond "don't build a
  cross-session ratchet when this merges" — the real engine's `SessionState` store
  already ratchets per-session-id, which is the correct scope; just don't key anything by
  `device_id` when DSS lands).
- **CLI / handshake**: `MSG_DEVICE_HELLO` (device→gateway: `device_id`, `session_type`,
  32 bytes each) → `MSG_GATEWAY_HELLO` (gateway→device: `dss_flags` (1 byte, packed
  `[000|H1H0|R1R0|A]`), `ers_score`, `crs_score`, `crypto_suite`, `session_type_known`).
  `CRS = alpha·DSS + beta·ERS`, `alpha=beta=0.5` default, all four values CLI flags, not
  config.
- **Confirmed, as the prompt warns:** `src/common/protocol.h` is explicitly documented in
  its own header comment as "NOT the real protocol.h ... a best-effort reconstruction" —
  do not port this file; only the registry/formula files are portable content.

## 6. Discrepancies found (docs vs. code, or code vs. code)

- **F1 — `SYNTHETIC_RUNNER.md` is stale and self-admits nothing about it.** Its "Active
  Configuration" table (`w_age=0.25`, `w_anomaly=0.40`, `threshold_classical=40.0`,
  `threshold_pq=70.0`, `rekey_delta_threshold=15.0`, `rekey_absolute_threshold=70.0`,
  `learning_window=300s`) matches **none** of the three deployed configs
  (`risk_config.json`, `risk_demo_config.json`, `risk_attack_config.json` all agree on
  `0.30/0.35/0.35`, `threshold_classical=25.0`) and describes a **delta/absolute rekey
  trigger that does not exist in `risk_decision.c`** (the only trigger is
  `recommended > last_recommended_mode`, i.e. upgrade-only, no threshold-crossing-delta
  logic at all). `RISK_SYSTEM.md §6` already documents this correctly and even says "docs
  have since been corrected to match" — but `SYNTHETIC_RUNNER.md` itself was never
  updated and still describes the removed design. This is exactly the kind of stale claim
  Phase 5 §9 asks to grep for; flagging now so it isn't missed later. Recommend
  `SYNTHETIC_RUNNER.md`'s parameter table and worked walkthroughs get regenerated once
  its scenarios become machine-checkable (already on the redesign prompt's list), not
  patched by hand.
- **F2 — `risk_config_set_defaults()` disagrees with every deployed config on
  `threshold_classical`.** `risk_config.c:109` sets the compiled-in default to `40.0f`,
  but all three JSON files set `25.0`. Since `risk_engine_init()` always loads a JSON
  path in every real call site (`gateway.c:855`, `risk_demo.c`, `risk_attack_sim.c`), this
  default is only reachable if config loading or validation fails, at which point the
  engine silently runs at a different threshold than every documented/tested value. Not
  a Phase 1-4 blocker, but worth a one-line fix (make the default match the deployed
  value, or document why it deliberately doesn't) — flagging per the ground rule "record
  it" rather than fixing silently mid-recon.
- **F3 — `gateway.c`'s `log_risk_score()` prints hardcoded, wrong weight labels.**
  `gateway.c:187-189` prints `(w=0.25)` for session age, `(w=0.40)` for anomaly, `(w=0.35)`
  for tx — these are the *old*, pre-2026-08-07 weights. The actual weights in every config
  are `0.30/0.35/0.35`. Purely cosmetic (doesn't affect scoring), but will confuse anyone
  reading the live demo output. Cross-team touch point (`gateway.c`) — noted, not fixed,
  per the "keep gateway.c changes minimal and isolated" rule; a one-line log-string fix is
  low-risk enough to bundle into Phase 1's gate if approved, otherwise deferred.
- **F4 — `gateway_risk_patch.c` confirmed stale, confirmed non-compiling by inspection.**
  It calls a 3-arg `risk_evaluate(session_id, trust_boundary, session_created)` — the real
  signature has taken 4 args (`..., device_ip`) since `RISK_SYSTEM.md §9` says it does.
  Matches `PROGRESS.md` gap #5 exactly. Out of scope to fix per the redesign prompt's
  "out of scope" list (testing/tooling cleanup) unless it blocks the build — since it's a
  reference file (`risk_engine/gateway_risk_patch.c`, not part of the compiled
  `risk_engine` target per `Makefile`/`CMakeLists.txt`), it shouldn't block `make`. Confirm
  on Ubuntu.
- **F5 — the DSS prototype's `reversibility_modifier` has 4 entries for 3 documented
  levels, and it's intentional, not a bug.** Confirmed by the prototype's own comment
  (`/* index 3 = reserved, treated as partial per spec 3.2 */`). The redesign prompt
  flagged this as something to check; answer is: it's a deliberate reserved slot, value
  1.00 (== partial), not an indexing bug. Worth carrying the same comment into
  `risk_config.json`/`RISK_SYSTEM.md §7` once ported so the next reader doesn't re-flag it.

## 7. Signature confirmations for Phase 1-4 planning

- `risk_evaluate(session_id, trust_boundary, session_created, device_ip)` → stays;
  Phase 4 adds `risk_evaluate_ex(session_id, boundary, created, device_ip,
  session_type)` alongside it per the prompt, with the old function forwarding
  `session_type = NULL`.
- `risk_report_tx(session_id, packets, bytes)` → already carries bytes; Phase 2 only needs
  to *use* the existing `bytes` param to accumulate `bytes_under_current_key` in
  `SessionState`, plus a new `risk_notify_rekeyed(session_id)` to reset it (doesn't exist
  yet — genuinely new).
- No `risk_register_socket()` exists yet (Phase 3, genuinely new).
- No `risk_report_app_msg()` exists yet (Phase 4 part 3, genuinely new).
- `RiskDecision` (`risk_engine.h:42-52`) has no room yet for `dss_score`,
  `session_type_known`, `floor_applied`, `override_reason`, `anomaly_source` — all new
  fields, additive, no existing field renamed (satisfies "don't break the public API").

## 8. Cross-team touch points identified (for later phases, not touched now)

- `gateway.c:765` — hardcoded `TB2`; Phase 3/4 wiring will need real classification, but
  that's explicitly out of scope per the redesign prompt's "Out of scope" section
  ("Dynamic TB1/TB2 classification in gateway.c beyond what Phase 4 needs").
  `risk_register_socket` (Phase 3) and `session_type` parsing + `risk_evaluate_ex` +
  `risk_report_app_msg` (Phase 4) are the two real gateway.c touch points ahead.
- `session-management/protocol.h` — confirmed no `session_type` field exists anywhere in
  the real 173-line file (only `msg_gateway_hello_t`, `msg_server_hello_t`,
  `msg_confirm_mode_t`, `msg_key_exchange_t`, `msg_signed_certificate_t`,
  `msg_finished_t`, `msg_encrypted_payload_t`, `msg_rekey_request/ack/done_t`,
  `msg_error_t`). Phase 4's protocol change is real, additive work, not yet started.

## 9. Implementation plan for Phases 1-4 (reflecting what was actually found)

No corrections needed to the redesign prompt's phase structure — everything it assumes
about the current code checked out true (§4 above). Plan, in order:

1. **Phase 1 (logit ERS + saturation override):** pure change inside `risk_ers.c` /
   `risk_scores.c` / `risk_config.{c,json}`. Add `sigmoid()` + numerically-stable variant,
   `ers_model` switch defaulting to `"linear"`, per-boundary logit weight blocks,
   saturation override reading the three raw sub-scores before they're combined. No
   gateway/protocol touch. Buildable and hand-verifiable without Ubuntu (pure functions),
   though execution still deferred to Ubuntu per this session's constraint.
2. **Phase 2 (key-wear counters):** add `bytes_under_current_key` /
   `messages_under_current_key` to `SessionState`, accumulate from the existing
   `risk_report_tx()` byte/packet params (no signature change needed there — see F-note
   in §7), add `risk_notify_rekeyed()` (new, additive), new `key_wear` sub-score, config
   limits cited against SP 800-38D / RFC 8446 §5.5 / RFC 9147, wall-clock age demoted to a
   small freshness term. Cross-team touch point: gateway must call
   `risk_notify_rekeyed()` after a real rekey completes — `maybe_trigger_risk_rekey()` in
   `gateway.c:678` is the call site to extend, isolated to its own commit.
3. **Phase 3 (per-socket TCP_INFO):** add `risk_register_socket(session_id, fd)`
   (additive), per-socket `getsockopt(IPPROTO_TCP, TCP_INFO, ...)` collection with a
   fallback to the current `/proc` path plus `anomaly_source = HOST_WIDE_DEGRADED`
   flagging. Cross-team touch point: gateway calls `risk_register_socket` right after
   `accept()`/`connect()` — isolated commit, `gateway.c` only, minimal.
4. **Phase 4 (DSS port + t=0 floor + app tracing):** port `risk_dss.c` +
   `session_registry.json` from the prototype (formula + 17-type table, fail-closed fix,
   per-session scope already correct in `SessionState`), add `risk_evaluate_ex()`
   (additive, old function forwards `session_type=NULL`), extend `RiskDecision`, replace
   `crs_score = ers` with the real combine, add `declaration_mismatch` scoring and
   `risk_report_app_msg()` (additive). Cross-team touch points: `protocol.h` needs a
   versioned `session_type` field (real change, not the prototype's reconstruction), and
   `gateway.c` needs to parse it and call the new functions — both isolated, and per the
   prompt, gateway wiring can be left as a documented TODO if the protocol change isn't
   approved yet.
5. **Phase 5:** documentation consolidation once 1-4 land; not started.

No open questions block starting Phase 1.

---

**STOP gate — awaiting review/approval before starting Phase 1.**
