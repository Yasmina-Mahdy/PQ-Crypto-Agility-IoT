# STATE (read first)

- **Phase:** ALL PHASES 0-6 COMPLETE at the level the repo allows. Phase 5b relay exists as tested module logic only (`rv2_relay`), not joined to a real gateway. Stopped on four items needing others: device firmware (WIRE-6), two-session gateway (RELAY-1), live manifest-to-certificate binding, FR-9 old-context binding. Read `phase-reports/PHASE_6.md` first.
- **Last green run:** 2026-10-30, `tools/risk_v2/run_all_tests.sh` -> `RV2 SUMMARY: 441 passed, 0 failed, 0 skipped-suites`. `verify_v1_untouched.sh` PASS. `status_check.sh` PASS (98 IDs). `prove_default_identical.sh` PASS. `check_portable_core.sh` PASS.
- **NOT verified:** `gateway_v2` / `server_v2` never built or run (no Linux/PKI here); Linux build of risk_v2 untested. `server.c` at HEAD does not compile (pre-existing, not fixed).
- **In progress:** IF-9, IF-10, FR-8/10/12 wire side, FR-9, T-24 (see STATUS.md). **Blocked:** WIRE-6.
- **Run all v2 tests:** `tools/risk_v2/run_all_tests.sh` (crypto tests need libsodium+liboqs, else SKIP); then `verify_v1_untouched.sh`, `status_check.sh`, `prove_default_identical.sh`, `check_portable_core.sh`. Cost evaluation: `make -C risk_v2 tool-replay && risk_v2/build/rv2_replay`.
- **Rules:** no git writes; never edit v1; in other teams' files only additions inside `#ifdef RISK_V2`; stop at each gate.
