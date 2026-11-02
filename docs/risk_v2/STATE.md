# STATE (read first)

## Update 2026-11-02, afternoon: v2 is the risk engine of the whole system (read this first)
- **v1 removed.** The gateway and server always build with `risk_v2/`; v1 lives only in `docs/risk_v1_archive/`. How it all runs: `GATEWAY_INTEGRATION.md`. Decisions: `DECISIONS.md` "v2 becomes the only risk engine".
- **Wired end to end:** connect-time decision (manifest + registry + rho), per-stream decisions and live PQ escalation with stream-layer peers, manifest maximum for device firmware without the stream layer, JEV labelling of `undefined` streams in the gateway loop (held and retried while JEV is down), calendar re-evaluation, wear rekeys, router device hops from `--manifest-dir`.
- **Last run (WSL, LF copy, 2026-11-02):** v2 unit 487 passed / 4 failed (the known `equipment-asset-scan` ones, WP1_BASELINE); crypto-backed 57 / 1 (same cause); Phase 7 e2e (mock Jev) 10/10; Python 40 OK; `status_check` PASS (111 IDs); `make test-risk-e2e` 26/26 (real binaries, mock Jev); `make test-e2e` all passed; `make test-gateway-negotiate` all passed. **Not run here:** `test-l2-e2e`, `test-l2-e2e-pq`, `test-router-e2e`, `test-router-load` (need wolfSSL, `make deps-wolfssl`); they were updated for manifests.
- **Real JEV results** exist since 2026-11-01 (`RESULTS.md`); the "not run" lines in `phase-reports/OVERNIGHT_REPORT.md` and below predate them.
- **Still waiting for Arwa:** label decisions (`WP2_DISAGREEMENTS.md`), the 3 Unsure types, what "PQ" means (pure vs hybrid), S3 authorship.

## Update 2026-11-02 (hybrid approach; the lines below this section are the 2026-10-30 state and are partly stale)
- **Approach:** hybrid. The registry and rho decide every stream; JEV (Open-Jev-9B, on the GPU PC) only labels types the registry does not know. JEV classifies the data; the registry and rho decide the mode.
- **Added:** Phase 7 (`PHASE_7_PROPOSAL.md`): unknown type at OPEN is parked, labelled, reloaded, decided by rho; timeout or error means PQ-required. `tools/risk_v2/jev/` holds the enrolment tool, mapping, mock server, test sets, E1-E8 scripts and `RUN_TOMORROW.md`. **No real-model (Jev) result exists yet**; everything was tested against a mock server.
- **Last run (LF copy in WSL, gcc 13, `tools/risk_v2/wsl_run_all.sh`):** unit 444 passed / 4 failed; crypto-backed 57 passed / 1 failed; `check_portable_core` PASS; `status_check` PASS (111 IDs); Phase 7 end to end PASS (mock Jev); Python tests 36 PASS. `prove_default_identical` PASS (before the Phase 7 change; it does not read the files Phase 7 touched). `verify_v1_untouched` FAIL (3, pre-existing, see DECISIONS).
- **The 5 failures** all come from `equipment-asset-scan` becoming PQ under the 2026-10-30 policy (rho 1.082) while expectations say Classical. Explained in `phase-reports/WP1_BASELINE.md`; not regenerated on purpose.
- **Waiting for Arwa:** the 7 label disagreements (`phase-reports/WP2_DISAGREEMENTS.md`), the 3 Unsure labels, what "PQ" means, approval of Phase 7, S3 authorship by someone who has not seen the catalogue.
- **Waiting for the GPU:** tune on S0, freeze, run E1-E8 (`tools/risk_v2/jev/RUN_TOMORROW.md`).

- **Phase:** ALL PHASES 0-6 COMPLETE at the level the repo allows. Phase 5b relay exists as tested module logic only (`rv2_relay`), not joined to a real gateway. Stopped on four items needing others: device firmware (WIRE-6), two-session gateway (RELAY-1), live manifest-to-certificate binding, FR-9 old-context binding. Read `phase-reports/PHASE_6.md` first.
- **Last green run:** 2026-10-30, `tools/risk_v2/run_all_tests.sh` -> `RV2 SUMMARY: 441 passed, 0 failed, 0 skipped-suites`. `verify_v1_untouched.sh` PASS. `status_check.sh` PASS (98 IDs). `prove_default_identical.sh` PASS. `check_portable_core.sh` PASS.
- **NOT verified:** `gateway_v2` / `server_v2` never built or run (no Linux/PKI here); Linux build of risk_v2 untested. `server.c` at HEAD does not compile (pre-existing, not fixed).
- **In progress:** IF-9, IF-10, FR-8/10/12 wire side, FR-9, T-24 (see STATUS.md). **Blocked:** WIRE-6.
- **Run all v2 tests:** `tools/risk_v2/run_all_tests.sh` (crypto tests need libsodium+liboqs, else SKIP); then `verify_v1_untouched.sh`, `status_check.sh`, `prove_default_identical.sh`, `check_portable_core.sh`. Cost evaluation: `make -C risk_v2 tool-replay && risk_v2/build/rv2_replay`.
- **Rules:** no git writes; never edit v1; in other teams' files only additions inside `#ifdef RISK_V2`; stop at each gate.
