# Overnight report (2026-11-02): gates 1 to 6 in one pass

> **Later:** the real Open-Jev-9B runs were done (`../RESULTS.md`, 2026-11-01 data), and on 2026-11-02 v2 became the system's only risk engine (`../GATEWAY_INTEGRATION.md`). The "not run" statements below are the state at the time of writing.

Rule for everything here: JEV classifies the data; the registry and rho decide the mode. Nothing is committed. The real Jev model was NOT run (GPU in use by another project; the server was not started). Every Jev-dependent result below is a pipeline test against a MOCK keyword server and is labelled so.

## Test totals (LF copy in WSL, gcc 13, repo's own `-Werror` flags)
| Suite | Passed | Failed |
|---|---|---|
| Unit (`make test`, 14 binaries) | 444 | 4 |
| Crypto-backed (`test-crypto`, libsodium + liboqs built from `extern/`) | 57 | 1 |
| Phase 7 end to end (real `enroll_type.py` + MOCK Jev + C engine/wire/adapter) | 8 | 0 |
| Python tools (`tools/risk_v2/jev/tests`, 36 tests, real v2 loader used) | 36 | 0 |
| `check_portable_core.sh`, `status_check.sh` (111 IDs) | PASS | |

The 5 failures are the known ones (all from `equipment-asset-scan` now being PQ, rho 1.082); see `WP1_BASELINE.md`. Baseline before this work was 365 + 57 passed, same 5 failed, so there is no regression and +79 new passing C tests.
`verify_v1_untouched.sh` still fails 3 checks that predate this work and are not v2's to fix (other teams changed `risk_config.json` and `risk_internal.h` after the v1 archive; `librisk.a` is missing from the archive).

## Gate 1 (baseline): done
`WP1_BASELINE.md`. Python port `tools/risk_v2/jev/rv2_eval.py` matches C on all 32 types (mode and rho) at years 0, 1.7, 5 and 20. gcc `-Werror` build fixed with braces in `test_coverage.c:102`.

## Gate 2 (registry): done up to your decisions
`registry_v0.json` (read-only byte copy of `medical_catalogue.json`, version `2026-10-29-proposed`, sha256 `df258c7a...`), `answer_key_v1.csv` (17 PQ, 12 Classical, 3 Unsure; sha256 in `data/answer_key_v1.sha256`), `WP2_DISAGREEMENTS.md` (25 of 29 hard labels agree). **Not done, needs Arwa:** the label decisions. `make_registry_v1.py` builds `registry_v1.json` and its changelog from a decisions file she writes; it was tested only with throwaway files in a temp directory.

## Gate 3 (labelling tool): done, tested on the mock
`enroll_type.py`, `mapping.py` (version `map-1`, a proposal not yet tuned on S0), `mock_jev_server.py` (port 8792, marked MOCK in every response), 17 tests. H-strict, auditor mode, cache, raw answers, manifest signing hook all present. **Not done:** tuning on S0 and freezing the mapping (needs the real model).

## Gate 4 (unknown type at open): implemented ahead of approval
`PHASE_7_PROPOSAL.md` explains the design and lists 9 points for your review (section 8). Files changed: `rv2_engine.h/.c`, `rv2_wire.h/.c`; added `rv2_label.h`, `src/adapters/rv2_label.c`, `test_unknown_type.c` (50 checks), `test_label.c` (29 checks), `tests/risk_v2/e2e/`. Relay (two-hop) untouched.

## Gate 5 (test sets): done except S3
S1 (32), S2 (60 seeded draws), S5 (203 perturbations) generated deterministically (`make_test_sets.py`); S3 template left EMPTY on purpose; S4 attack tree in `S4_ATTACK_TREE.md` (14 attacks; E3 headline: 6 with a missing or partial defence that end in Classical if it fails: A1 downgrade, A4 forged manifest, A6 misleading names, A7 registry governance, A9 invented type name, A12 name squatting).

## Gate 6 (harness): built, not run on the model
E1 to E8 scripts with Wilson intervals, exact McNemar, provenance in every row, mock outputs kept apart, and a freeze gate: a real run refuses to start until `freeze_hashes.py` has recorded the hashes. `RUN_TOMORROW.md` has the exact PowerShell commands.

## What I could not do, and why
- Run Jev: GPU busy, server not running. No Jev number exists. Do not quote anything from `results_mock/` (deleted) or from the mock runs above.
- Decide any label, the 3 Unsure types, or "what PQ means".
- Write S3 (it must come from someone who has not seen the catalogue).
- Tune the mapping/thresholds on S0 (needs the model).
- Run `gateway_v2`/`server_v2` (never built; other owners' blockers RELAY-1, WIRE-6).

## Files changed or added (all inside `risk_v2/`, `tests/risk_v2/`, `tools/risk_v2/`, `docs/risk_v2/`)
Modified: `docs/risk_v2/{REQUIREMENTS,STATUS,DECISIONS,STATE}.md`, `risk_v2/include/{rv2_engine,rv2_wire}.h`, `risk_v2/src/{engine/rv2_engine,wire/rv2_wire}.c`, `tests/risk_v2/unit/test_coverage.c`.
Added: `risk_v2/include/rv2_label.h`, `risk_v2/src/adapters/rv2_label.c`, `risk_v2/config/registry/registry_v0.json`, `tests/risk_v2/unit/{test_unknown_type,test_label}.c`, `tests/risk_v2/e2e/e2e_unknown_type.c`, `tools/risk_v2/wsl_run_all.sh`, `tools/risk_v2/jev/` (tool, tests, data, sets, experiments), `docs/risk_v2/{PHASE_7_PROPOSAL,S4_ATTACK_TREE}.md`, `docs/risk_v2/phase-reports/{WP1_BASELINE,WP2_DISAGREEMENTS,OVERNIGHT_REPORT}.md`.
The brief and plan (prompt documents) were removed from the repo on 2026-11-02.
