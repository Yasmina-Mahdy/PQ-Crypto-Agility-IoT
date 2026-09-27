# Claude Code Task: Risk Module Redesign, DSS Integration, and Documentation

> **How to use this file:** give Claude Code this whole file. Then run it **one phase per
> session**, e.g. "Execute Phase 0 of `CLAUDE_CODE_RISK_REDESIGN_PROMPT.md`". Each phase ends
> with a **STOP gate**. Do not start the next phase until a human approves.
>
> **Note:** testing is intentionally out of scope for this prompt and will be handled
> separately. Implement each design fully and correctly, but do not write or run tests
> as part of these phases.

---

## 0. Context you must load first

Read these before touching any code:

1. `docs/risk/RISK_SYSTEM.md` is the **canonical source of truth**. If code and this doc
   disagree, trust the code, then fix the doc.
2. `docs/risk/RISK_CRITIQUE_AND_CALIBRATION.md` (or `claude/RISK_CRITIQUE_AND_CALIBRATION.md`)
   is the adversarial review. Parts I–III are risk-engine-only. Part IV lists deferred
   cross-team work.
3. `docs/risk/PROGRESS.md`, `docs/risk/RiskEngine.md`, `docs/risk/INTEGRATION_GUIDE.md`,
   `docs/risk/SYNTHETIC_RUNNER.md`, `docs/risk/parameter-sharing.md`.
4. Code: `risk_engine/include/*.h`, `risk_engine/src/*.c`, `risk_engine/config/*.json`,
   `risk_demo.c`, `risk_attack_sim.c`, `synthetic_runner.c`,
   the risk wiring in `gateway.c`, and `session-management/protocol.h`.
5. The DSS prototype on branch `feat/application-specific-parameter-sharing`. Read it with
   `git show feat/application-specific-parameter-sharing:<path>` or `git worktree`.
   **Do not merge that branch wholesale.** Its `protocol.h` is a reconstruction, not the
   real one.

**Current state, in brief:**
- ERS = `clamp((0.30·age + 0.35·anomaly + 0.35·tx) × boundary_weight, 0, 100)`.
  TB1 = 1.0, TB2 = 1.3. `threshold_classical = 25`, strict `>`.
- `risk_decision.c` sets `crs_score = ers`. DSS does not exist on this branch.
- `gateway.c` hardcodes every session to TB2.
- Decisions are upgrade-only (Classical → PQ). A rekey callback fires on upgrade.

---

## 1. Ground rules (apply to every phase)

- **Verify before you assume.** Check file names, function signatures, and line numbers
  in the real code. The docs may be stale. If a doc claim is wrong, record it.
- **Work on a branch per phase**, cut from `feat/session-risk-monitoring`:
  `risk/phase-N-<short-name>`. Commit in small, logically separate commits.
- **Keep the old behaviour reachable.** New scoring models go behind config switches
  (e.g. `"ers_model": "linear" | "logit"`). Then old and new can be compared on the same
  scenarios. The old path is removed only in a later, explicit phase.
- **No silent threshold or weight changes.** Every numeric constant you add or change must:
  (a) live in `risk_config.json`, (b) be validated in `risk_config.c`, (c) be listed in
  `RISK_SYSTEM.md §7`, and (d) be marked `PLACEHOLDER — not calibrated against real data`
  unless it truly was calibrated.
- **Stay inside the risk engine where possible.** If a change needs `gateway.c`,
  `session-management/`, or `protocol.h`, keep that change minimal, isolate it in its own
  commit, and list it in the phase report under "Cross-team touch points".
- **Do not break the existing public API.** Add new functions (e.g. `risk_evaluate_ex`)
  instead of changing existing signatures. The one exception is an explicit deprecation
  that you document.
- **Use real dates.** Get timestamps from `date +%F`. Never hardcode or guess a date.
- **Security-sensitive defaults fail closed.** Unknown, missing, or malformed input must
  push toward PQ, never toward Classical.
- **No testing work.** Don't add, modify, or run test files, test targets, or test
  harnesses as part of these phases — that will be handled separately. Just make sure
  the code builds.

### Per-phase deliverable (required at every STOP gate)

Write `docs/risk/phase-reports/PHASE_N_REPORT.md` containing:
1. What changed (files, functions, config fields).
2. Before/after scores on illustrative inputs, where scoring changed (hand-computed or via
   a quick manual run — not a formal test).
3. Doc updates made (see the final phase's rules; each phase does its own doc updates too).
4. Cross-team touch points and open questions.
5. Anything in the docs you found to be wrong.

Then **stop and wait for approval.**

---

## Phase 0 — Recon and baseline (no behaviour changes)

**Goal:** a verified picture of the code as it is today, plus a frozen baseline to compare
every later phase against.

Tasks:
1. Build everything and confirm it compiles cleanly.
2. Capture a **baseline score trace** by hand or with a small scratch script: for each
   `SYNTHETIC_RUNNER.md` scenario and each `risk_attack_sim` isolation, record the
   age/anomaly/tx/ERS/mode/rekey-fired values into
   `risk_engine/docs/baseline/phase0_baseline.csv` (or JSON). Later phases diff against this.
3. Inventory the DSS prototype. List its files, the formula, the registry, the CLI, the
   handshake messages, and the fixes it already contains (fail-closed unknown type,
   per-session escalation scope).
4. Confirm the current signatures of `risk_evaluate`, `risk_report_tx`, and
   `risk_session_close`. Confirm what `risk_report_tx` actually receives (bytes? direction?
   fd?).
5. Write a short **implementation plan** for the phases that follow that reflects what you
   found. Flag anything in this prompt that doesn't match the real code.

**STOP gate.**

---

## Phase 1 — Flaw C: replace linear addition with log-odds scoring and saturation overrides

**Flaw:** ERS adds three sub-scores that aren't on the same scale, using fixed weights.
One strong signal gets diluted by two quiet ones. Concrete case: `anomaly = 70` alone
contributes `0.35 × 70 = 24.5` on TB1, which is below 25, so a clearly anomalous session
stays Classical.

**Design:**
1. Map each sub-score `s ∈ [0,100]` to a feature `z` (start with `z = s/100`; document the
   choice). Compute
   `logit_p = w0 + w_age·z_age + w_anom·z_anom + w_tx·z_tx + b_boundary`
   and `ERS = 100 · sigmoid(logit_p)`.
   - Weights are **log-odds ratios**. Put them in config as `ers_logit.w0`, `w_age`,
     `w_anomaly`, `w_tx`.
   - Replace the boundary multiplier with an **additive log-odds bias per boundary**
     (`boundary_logit_bias_tb1`, `_tb2`). Keep the old multiplier for the linear model.
   - Structure config so each boundary **can** have its own weight block
     (`ers_logit.tb1 {...}`, `ers_logit.tb2 {...}`). This is the first step toward the
     "different scoring per boundary" requirement in `RISK_SYSTEM.md §8`. Both blocks may
     hold identical values for now.
2. **Saturation override:** if any single channel's sub-score is ≥
   `saturation_override_threshold` (config, placeholder 90), the decision is PQ no matter
   what the combined score says. Record which channel triggered it in `RiskDecision`
   (e.g. `override_reason`).
3. **Initial weights:** choose placeholder log-odds values that (a) reproduce the Phase 0
   baseline decisions on every scenario where the old decision was correct, and (b) fix
   the dilution case. Document how you derived them. They are **not calibrated**.
4. Add `"ers_model": "linear" | "logit"` to config. The default stays `linear` until the
   Phase 1 gate approves the switch.
5. Keep `clamp` and NaN/Inf guards. `sigmoid` must be numerically stable for large |x|.

**STOP gate.**

---

## Phase 2 — Flaw E: replace the wall-clock age timer with key-wear counters

**Flaw:** `age_score = 100·(1 − e^(−t/3600))` depends only on the clock. An idle session
with a dozen packets scores the same as a saturated one of the same age. Real HNDL
exposure and key-wear risk grow with **bytes and messages encrypted under the current
key**, not with time.

> Note for the implementer: the prompt author's example said a 4-hour idle session scores
> 87. Actually `100·(1−e^−4) ≈ 98.2`, and 87 is the 2-hour value. The point still stands.
> Use the correct numbers in the docs.

**Design:**
1. Track per-session `bytes_under_current_key` and `messages_under_current_key`, updated
   in `risk_report_tx()`. If `risk_report_tx` doesn't currently receive a byte count,
   add a new function rather than changing the old signature.
2. Add `risk_notify_rekeyed(session_id)` to reset both counters when a rekey completes.
   (The gateway calls this; list it as a cross-team touch point.)
3. New sub-score:
   `key_wear = 100 · max(bytes / key_wear_bytes_limit, msgs / key_wear_msgs_limit)`, clamped.
   Pick the curve (linear or exponential) and document why.
4. Limits are config fields. Derive defaults from published AEAD usage limits and cite the
   exact source in the doc comment and `RISK_SYSTEM.md`: NIST SP 800-38D for AES-GCM, and
   the AEAD limits in RFC 8446 §5.5 / RFC 9147 where applicable. **Check the numbers
   against the source.** Set the defaults well below the hard limits and mark them as
   policy placeholders.
5. Wall-clock age stays as a **small freshness term** (re-auth freshness only), with its
   own low weight in both models.
6. Linear and logit models both use the new sub-score. Update the weight blocks.
7. Use 64-bit counters and guard against overflow near the top of the range.

**STOP gate.**

---

## Phase 3 — Flaw D: per-socket `TCP_INFO` instead of host-wide `/proc/net/snmp`

**Flaw:** the anomaly sub-score reads host-wide counters. One noisy session inflates
every other session's score. `risk_demo.c` Run 2 already showed `anomaly = 40.0` with no
injected fault.

**Design:**
1. Add `risk_register_socket(session_id, int fd)` (preferred over changing
   `risk_report_tx`). The engine stores the fd per session and never closes it.
   `risk_session_close` drops the reference.
2. Each scoring cycle, call `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)` and compute
   per-interval deltas from `tcpi_total_retrans` (or `tcpi_retrans` / `tcpi_lost`, check
   what the target kernel provides), `tcpi_rtt` / `tcpi_rttvar`, and segment counters
   (`tcpi_segs_in` / `tcpi_segs_out` where available). Wrap kernel-version differences
   behind a small compatibility layer.
3. Redefine the anomaly inputs on a per-socket basis: retransmit rate, loss rate, and an
   RTT-variance spike term. Keep the `anomaly_min_packet_sample` gate.
4. **Fallback:** if no fd is registered or `getsockopt` fails, fall back to the current
   `/proc` path **and** set an `anomaly_source = HOST_WIDE_DEGRADED` flag in the decision
   and logs. If the fd is invalid (e.g. `EBADF`), log once and don't crash.
5. Keep `/proc/net/dev` for interface-level fast-watch only, labelled as host-wide.
6. Cross-team touch point: `gateway.c` must call `risk_register_socket` right after
   `accept()`/`connect()`. Make this a single, isolated commit.

**STOP gate.**

---

## Phase 4 — Flaw A plus DSS integration: t = 0 policy floor and application packet tracing

**Flaw A (HNDL exposure):** confidentiality is decided reactively from session behaviour.
Every classical byte sent before an anomaly trips is readable later by a
store-now/decrypt-later adversary.

**Design, part 1 — port DSS into `risk_engine`:**
1. Add `risk_engine/src/risk_dss.c` + header. Port the formula
   `DSS = clamp(horizon_base[h] × reversibility_modifier[r] + aggregation_addend[a], 0, 100)`
   and the 17-type medical registry from the prototype.
2. Move **all** DSS constants and the registry into config (`risk_config.json`, or a
   separate `session_registry.json` referenced from it). Nothing stays hardcoded.
3. Keep the prototype's fixes: an unknown `session_type` maps to the worst case
   (permanent/irreversible/recurring) with `session_type_known = 0`, and escalation is
   scoped per session, never per device.
4. Add `alpha` and `beta` to config.

**Design, part 2 — t = 0 floor:**
1. Add `risk_evaluate_ex(session_id, boundary, created, device_ip, const char *session_type)`.
   The old `risk_evaluate` calls it with `session_type = NULL`, which is treated as unknown
   and therefore fails closed. Document this behaviour change clearly and gate it with a
   config flag (`dss_enabled`) so current deployments don't flip unexpectedly.
2. DSS is evaluated **once, at handshake, before any application byte**. If
   `DSS ≥ dss_pq_required_floor` (config), the session's initial posture is
   `PQ_REQUIRED`. Behaviour cannot lower it (this matches the existing no-downgrade rule).
3. Combine as: `mode = PQ if (DSS floor hit) OR (saturation override) OR (CRS > threshold)`,
   where CRS is the blend of DSS and ERS. For the logit model, add DSS as another log-odds
   term instead of a raw weighted sum; document the choice. Replace the
   `crs_score = ers` placeholder.
4. Update `RiskDecision` with `dss_score`, `session_type_known`, `floor_applied`, and
   `override_reason`.
5. Answer the open questions from `RISK_SYSTEM.md §5.4` in the phase report (threshold
   split, whether `dss_flags` goes back to the device) with a recommendation. Don't decide
   them silently.

**Design, part 3 — application packet tracing (declared vs. observed):**
The declared `session_type` is a claim from the device. The gateway should check it.
1. Extend each registry entry with an **expected traffic envelope** (message size range,
   rate range, direction ratio). Mark all values as placeholders.
2. Add a per-session application-layer trace fed from the gateway data loop: message
   count, sizes, inter-arrival times, and direction. Use a new
   `risk_report_app_msg(session_id, direction, len, app_msg_type)` call (the
   `app_msg_type` is optional and may be 0 if the protocol doesn't carry it yet).
3. New sub-score `declaration_mismatch`: how far observed traffic falls outside the
   declared envelope (use the same z-score/tolerance style as tx_pattern). It feeds ERS as
   a channel and is eligible for the saturation override. A low-sensitivity declaration
   (e.g. `device-heartbeat`) that carries bulk data must escalate.
4. **Re-declaration:** if a session later declares a higher-sensitivity type, DSS may only
   go up. A lower declaration is ignored and logged.
5. Bound all memory. Traces use fixed-size ring buffers or running stats, never unbounded
   lists.

**Cross-team touch point (keep minimal and isolated):**
- `session-management/protocol.h`: add a versioned handshake field for `session_type`
  (length-prefixed or fixed-size, null-terminated, bounds-checked). Reconcile against the
  **real** header, not the prototype's reconstruction.
- `gateway.c`: parse it, call `risk_evaluate_ex`, and call `risk_report_app_msg` in the
  data loop.
- If protocol changes are not approved, implement the engine side fully and leave the
  gateway wiring as a documented TODO.

**STOP gate.**

---

## Phase 5 — Documentation consolidation and timestamps

Each earlier phase must already have updated its own docs. This phase makes sure it all
fits together.

Rules:
1. `docs/risk/RISK_SYSTEM.md`:
   - Update **Last updated** to `date +%F`.
   - Rewrite §3 (CRS), §4 (ERS: logit model, key wear, per-socket anomaly, declaration
     mismatch, saturation override), §5 (DSS is now merged: floor, registry in config,
     tracing), §6 (decision order: floor → override → CRS threshold; upgrade-only; rekey),
     §7 (every new config field with value, meaning, and PLACEHOLDER status), §8 (the gap
     table with the new status), §9 (new gateway touch points: `risk_register_socket`,
     `risk_evaluate_ex`, `risk_report_app_msg`, `risk_notify_rekeyed`), §10 (progress),
     and §12 (new files).
   - Every formula in the doc must match the code **exactly**. Cite the file and function
     for each.
   - Add one changelog row per phase in §13, dated, linking to the phase report.
2. `docs/risk/RiskEngine.md`: new API functions, new struct fields, and deprecations.
   Update its timestamp.
3. `docs/risk/INTEGRATION_GUIDE.md`: the new wiring points, in order, with snippets.
   Update its timestamp.
4. `docs/risk/SYNTHETIC_RUNNER.md`: note any new scenarios worth adding (description only —
   don't implement them), and update its timestamp.
5. `docs/risk/PROGRESS.md`: a dated narrative entry per phase (the "why"). Close or
   update gaps #3, #5, #9 and add any new gaps.
6. `docs/risk/parameter-sharing.md`: add a dated banner saying the DSS design is now
   merged into `risk_engine`, and point to `RISK_SYSTEM.md §5`. Keep it as historical
   reference.
7. `RISK_CRITIQUE_AND_CALIBRATION.md`: add a dated "Resolution status" table mapping
   flaws A, C, D, E to the phase and commit that addressed them, plus what is still open
   (real-traffic calibration and other Part IV items).
8. Update the timestamp header line at the top of `RISK_SYSTEM.md` that lists the older
   reference docs and their dates.
9. Final check: grep the docs for stale claims (`crs_score = ers`, `/proc/net/snmp` as the
   primary anomaly source, `w_session_age`-only age, "DSS not merged") and fix every hit.

**STOP gate — final review.**

---

## Out of scope (record, don't do)

- All testing (unit, integration, live, root-level) — handled separately.
- Real-traffic calibration of final weights (blocked on real IoT captures, gap #8).
- Cross-session device profiling (`profile_min_sessions`). Recommend build-or-drop only.
- FPGA/KR260 cost characterization and the crypto-agility posture ladder
  (critique Part IV).
- Dynamic TB1/TB2 classification in `gateway.c` beyond what Phase 4 needs.
