# Brief for Claude Code: finish the risk component (hybrid Risk v2 + JEV) and run the evaluation

Read this whole brief before doing anything. Then read the attached files listed in section 2.
Work phase by phase, and **stop at every gate** (section 6) to report and wait for Arwa.

---

## 1. Goal in one paragraph

The gateway uses **Risk v2** (`risk_v2/`): for each stream, look up the stream type in the data
registry and apply `rho = P_Q / q`; PQ iff `rho >= 1`. We are adding **JEV** (Open-Jev-9B, a local
classifier on a GPU PC) as the **labeller for stream types the registry does not know**. JEV never
decides the mode. It produces registry labels (horizon, reversibility, aggregation); the existing rho
rule decides. Then we evaluate this hybrid against JEV-only and registry-only, and write up the result.

**Rule to keep in every file, comment and doc:** "JEV classifies the data; the registry and rho decide the mode."

---

## 2. Files to read first (attached or in the repo)

1. `PLAN.md` — the wrap-up plan (exported from the Claude Doc). It is the source of truth for phases,
   test sets and experiments. This brief tells you how to execute it.
2. `ONBOARDING_RISK_MODEL.md` — Risk v2: the rho rule, registry, manifest, engine API, wire layer,
   invariants, known stale tests (section 9.2).
3. `JEV_ONBOARDING.md` — Open-Jev setup, question set v2.1, rules R1–R7, `jev_adapter.py`, the
   49-row set. **Its section 2 describes the old v1 engine (DSS/ERS); ignore that part — v2 is current.**
4. In the repo: `docs/risk_v2/STATE.md`, `REQUIREMENTS.md`, `DECISIONS.md`, `STATUS.md`,
   `risk_v2/config/policy.json`, `risk_v2/config/registry/medical_catalogue.json`,
   `risk_v2/include/risk_v2.h`, `risk_v2/src/core/rv2_core.c`, `risk_v2/src/engine/rv2_engine.c`,
   `risk_v2/include/rv2_wire.h`, `docs/risk_v2/PROTOCOL_5A.md`.
5. JEV code: `jev-risk-v2/` (`questions.py`, `decision.py`, `jev_adapter.py`, `evaluate.py`,
   `compare_sessions.py`, `labels.csv`, `session_types/`). On the thesis PC it is `C:\thesis\jev-risk-v2`.

First action: list where each of these actually is in your environment and tell me anything missing.

---

## 3. Decisions already made (do not reopen)

| Topic | Decision |
|---|---|
| Approach | Hybrid: registry + rho decides every stream; JEV labels new types |
| Unknown type at stream open | **Not refused.** Stream is held (`data_allowed = 0`), JEV labels the type, the entry is added with `rv2_reload`, rho decides. If no valid entry in time, the stream is **PQ-required** (like NFR-6). Never Classical. |
| Human check on JEV labels | **No** (H-trust is the design). H-strict exists only as an evaluation comparison. |
| Answer key | Arwa's labels for the 32 types; a second blind labeller agreed on all 32. File: `answer_key_v1.csv` (create it from `session_types/label_session_types_filled.md` if it doesn't exist; record its SHA-256). |
| Policy | v2 `policy.json` (literature-fit curve, optimistic reading, q = 0.5/0.2/0.05, y = 0). Z = 15/margin 5 only in sensitivity runs. |
| Data owner (prototype) | Arwa (stand-in) |

Still open (ask, don't guess): final labels for the 3 Unsure types; what "PQ" means (pure ML-KEM-768
or hybrid X25519 + ML-KEM-768); label changes in Phase 2.

---

## 4. Hard rules

**Ownership and repo**
- Write only in `risk_v2/`, `tests/risk_v2/`, `tools/risk_v2/`, `docs/risk_v2/`, and a new `jev/` or
  `tools/risk_v2/jev/` folder for the Python tools.
- In other teams' files (`gateway.c`, `server.c`, `Makefile`): additions inside `#ifdef RISK_V2` only.
  `session-management/` is off limits.
- Never edit v1 (`risk_engine/`, `docs/risk/`, `docs/risk_v1_archive/`). `verify_v1_untouched.sh`
  and `prove_default_identical.sh` must keep passing.
- Strict ISO C11 in `risk_v2/src/{core,registry,engine,rekey,wire}`; OS things go in `src/adapters/`.
  The engine stays pure: **it never calls JEV or the network.**
- No git writes (no commit, push, branch, reset). Arwa commits.
- Update `docs/risk_v2/STATUS.md` in the same change as the code; add new requirement IDs for new work.

**Safety invariants (tests must prove each)**
- Nothing lowers a stream's or session's mode. No rule, label, mapping or reload may turn PQ into Classical for an open stream.
- No data of a held stream flows before its mode is decided and, if PQ, both hops run PQ.
- JEV timeout, error or invalid output ⇒ PQ-required, never Classical.
- Policy values (curve, q, horizon years, Z, thresholds, level table) never appear in text sent to JEV.
- Device-supplied names are sanitised before reaching JEV; raw device text is never forwarded.
- Same input + same versions ⇒ same decision (deterministic log, T-30).

**Evaluation hygiene**
- Do not decide or change any label in the answer key or the registry yourself. Propose; Arwa decides.
- Tune JEV thresholds and the mapping **only on S0** (the 49 rows). Freeze them (write the SHA-256 of
  the mapping/rules files) before any run on S1–S5.
- `registry_v0.json` (snapshot of today's `medical_catalogue.json`, version `2026-10-29-proposed`) is
  never edited. Option 2 is evaluated on v0.
- Every result file records: model version, question-set version, policy version, registry version, seed.
- Never write tokens or keys into files, logs or docs.

**Environment**
- The thesis PC is Windows 11 + PowerShell; the C build needs Linux tools, so use WSL (Ubuntu).
- Open-Jev server: `http://127.0.0.1:8791/v1/systemone` (started by Arwa from `C:\thesis\Open-Jev\.venv`).
  If you can't reach it, use the `--mock` paths and say so; never invent JEV answers.
- Give Arwa step-by-step PowerShell commands for anything she must run herself. Keep wording plain.

---

## 5. Work packages (in order)

### WP1 — Baseline (Plan Phase 1a)
1. Set up WSL build deps (gcc, make, libsodium, liboqs per repo README); build `risk_v2` with `-DRISK_V2`.
2. Run `tools/risk_v2/run_all_tests.sh` and the four check scripts. Report pass/fail counts.
3. Expected failures from the policy change (`catalogue_expected_modes_match_policy`, COV-5, Asset-tag
   profile: `equipment-asset-scan` is now PQ at rho 1.082). Explain each failure; propose pinning to
   a frozen policy or regenerating expectations. Don't regenerate until Arwa approves.
4. Write a small Python port of `rv2_evaluate` (`tools/risk_v2/jev/rv2_eval.py`) and check it against
   the C results for all 32 types (rho values in ONBOARDING_RISK_MODEL.md section 5.6). The evaluation
   scripts use this port; it must match C exactly in mode.
→ **Gate 1**

### WP2 — Registry (Plan Phase 2)
1. Create `registry_v0.json` (read-only snapshot) and `answer_key_v1.csv` (+ SHA-256).
2. Produce a disagreement report: answer key vs v0 decision, with rho and the label that drives it.
3. After Arwa decides each change, write `registry_v1.json`: new version string, signed fields
   (`approved_by`, `approved_on`, `review_by`), changed `label_rationale`, a changelog in `docs/risk_v2/`.
4. Validate with the v2 loader, regenerate expectations, rerun the suite.
→ **Gate 2**

### WP3 — Labelling tool (Plan Phase 3, top row)
`tools/risk_v2/jev/enroll_type.py`: input = 4 facts (+ data class, device class, initiator) →
`jev_adapter` call → mapping → complete registry entry → validate with the v2 loader → write the new
registry file (and optionally sign a manifest via `rv2_manifest_tool`). Mapping (freeze after S0 tuning):
- horizon from `data_kind` level: 0 ephemeral, 1 short-term, 2 long-term, 3 permanent (after R3-style
  probability aggregation; backup rules R4'–R7 may only raise);
- reversibility: `lifelong_sensitive` or (patient health + identifiable/linkable) → irreversible;
  patient health alone → partial; else recoverable;
- aggregation from data class: waveform / telemetry / numeric → recurring; else one-off.
Also: H-strict flag (stop before writing if the entry would be Classical), auditor mode (report only),
answer cache keyed by device, type, sorted fields, department, question-set version, model version;
keep raw answers. Unit tests with the mock server.
→ **Gate 3**

### WP4 — Unknown type at stream open (Plan Phase 3, new engine/wire work)
Propose the design in a short doc first (`docs/risk_v2/PHASE_7_PROPOSAL.md`), then implement after approval:
1. Optional description in the OPEN control message (device type, field names, department; length-prefixed);
   bump the stream protocol version; OPEN for an unknown type without a description is still refused.
2. New engine result "pending label" with `data_allowed = 0`; held-stream limit made configurable and
   raised to cover JEV warm-up.
3. Adapter (gateway side, `src/adapters/`) that calls the JEV service asynchronously, runs the WP3
   mapping, applies via `rv2_reload`; on timeout/error → PQ-required.
4. Manifest rule: a device may open a type outside its manifest only if the registry doesn't know the
   type; new entry `allowed_classes` = that device class; alert logged. A known type not in the
   manifest is still refused.
5. Tests: decided after labelling; timeout ⇒ PQ; second session doesn't call JEV; no data before decision;
   known-but-not-in-manifest refused; mode never lowered; determinism after the entry exists.
→ **Gate 4**

### WP5 — Test sets (Plan Phase 4)
Generate what can be generated: S2 hidden draws (10/25/50%, 20 seeds each, from v0), S5 perturbation
script (renames, abbreviations, reorder, other-language names, changed department). Provide CSV
templates for S3 (written by a person who hasn't seen the catalogue — **you must not write S3**) and
a markdown attack tree for S4 marking which defences exist today and which are deferred
(NFR-1, T-26–T-28, IF-11, cert-serial from CLI flag).
→ **Gate 5**

### WP6 — Evaluation harness and runs (Plan Phase 5)
One script per experiment E1–E8, writing a results CSV each. Candidates: 1, 1b, 2-refuse, 2-PQ,
3 H-trust, 3 H-strict. Report counts with 95% Wilson intervals, McNemar for paired comparisons,
mean/spread over draws for E4, Unsure rows and refusals separately. Run E1, E2, E6 first, then E5, E7,
then E4, E8. JEV runs happen on the thesis PC; give Arwa the exact PowerShell commands.
→ **Gate 6**

### WP7 — Write-up support (Plan Phase 6)
Apply the decision procedure from the plan to the results; produce tables and figures for the thesis
chapter and a `RESULTS.md` where every number links to its CSV. Update `STATE.md`, `STATUS.md`, `DECISIONS.md`.

---

## 6. Gates (stop and report each time)

At each gate send: what changed (file list), test results (counts), anything that failed or that you
assumed, and the exact question you need answered. Do not start the next WP until Arwa says go.

---

## 7. Out of scope

Two-hop gateway runtime (RELAY-1), ESP32 firmware (WIRE-6), live cert-serial binding, FR-9 key
derivation, downgrade/replay hardening (NFR-1/2, IF-11), signature-mode choice (L-6), hosted TypeSafe Jev.
Mention them as future work; do not implement.
