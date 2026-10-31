# Phase 6 report - evaluation, cleanup, documentation

**Built**
- `risk_v2/tools/rv2_replay.c` (`make -C risk_v2 tool-replay`): hospital trace replayer. Replays a mixed device population through the real engine and the real Crypto API (X25519, ML-KEM-768, HKDF, AES-256-GCM) in three scenarios: risk-v2, all-Classical, all-PQ. Counts two exchanges for an escalated session. Reports share escalated, exchanges, kex bytes, 4-byte stream-id cost, CPU time (gateway and peer side), and latency stream-open -> first PQ record.
- `tests/risk_v2/crypto/test_hospital_trace.c` (T-31, NFR-8): identities only (counts from `device_profiles.json`, bytes from the crypto header sizes). No policy number, no timing threshold.
- `tests/risk_v2/unit/test_coverage.c` (T-32): every catalogue entry + the fixture entry (opens with the expected escalation behaviour and rejects its three negatives), every fixture file (unclassified files fail), every profile (types defined and allowed for the class), every `RV2_REJ_*` reason (enum-driven: a new reason fails until covered).
- `tools/risk_v2/check_portable_core.sh` (NFR-9): core includes only ISO headers, compiles with strict C11 `-pedantic-errors` and no feature macros, calls no OS function. This needed one change: `strncasecmp` (POSIX) in `rv2_registry.c` replaced by a small `tolower` loop. `run_all_tests.sh` now also prints this check as `PASS NFR-9_core_is_iso_c11`.
- `risk_v2/README.md`.

**Measured (this Mac, PLACEHOLDER mix of 268 devices, 100 records/stream, live PLACEHOLDER policy; run it yourself, numbers vary run to run)**
| | sessions | PQ at start | escalated | exchanges | kex bytes | stream-id bytes |
|---|---|---|---|---|---|---|
| all-Classical | 268 | 0 | 0 | 268 classical | 17,152 | 0 |
| risk-v2 | 268 | 20 | 88 (32.8%) | 248 classical + 108 PQ | 261,248 | 338,400 |
| all-PQ | 268 | 268 | 0 | 268 PQ | 608,896 | 0 |
- Escalation latency (stream open -> first PQ record): about 0.1 ms, **CPU only, no network round trips**.
- CPU: a software ML-KEM-768 exchange was not slower than the X25519 exchange here (v2's extra CPU comes from escalated sessions doing two exchanges, not from PQ being slow). This says nothing about the target hardware; the FPGA/ESP32 numbers are not measured.
- The 33% escalation share comes from the placeholder mix and placeholder policy. It is NOT a finding about any hospital.
- Not measured: certificates/signatures, rekey request/ack messages, network latency.

**Tracker:** Done: T-31, T-32, NFR-8, NFR-9, NFR-11. Phase 6 items complete. Whole suite: 441 passed, 0 failed .

**Final verification (2026-10-30):** `run_all_tests.sh` 441 passed, 0 failed, 0 skipped; `verify_v1_untouched` PASS; `status_check` PASS (98 IDs); `prove_default_identical` PASS; `check_portable_core` PASS; `test_engine_stress` 3 clean runs. `gateway.c` +179, `server.c` +82, `Makefile` +18 lines: additions only, unchanged since 5a.

**Remaining (nothing silently dropped)**
- Blocked / needs another owner: RELAY-1 (two-session gateway), WIRE-6 (device firmware), manifest-to-certificate binding, FR-9 old-context binding. In progress because of them: FR-9, FR-10, FR-12, IF-9, IF-10, T-24 (live side).
- Not verified: `gateway_v2` / `server_v2` never built or run; Linux build of risk_v2 untested; `server.c` at HEAD does not compile (pre-existing).
- Open decisions: D-2/D-3 (placeholder sign-off), D-5, Q-3, `sequencer` class added to `qc-calibration-result`.
- Deferred (tracked, not built): IF-11, NFR-1, NFR-2, T-25..T-28. Later: FR-14, L-1..L-10.

## Every file added (excluding build output)
- docs/risk_v1_archive/MANIFEST.sha256
- docs/risk_v1_archive/README.md
- docs/risk_v1_archive/RISK_SYSTEM.md
- docs/risk_v1_archive/docs/risk/INTEGRATION_GUIDE.md
- docs/risk_v1_archive/docs/risk/PROGRESS.md
- docs/risk_v1_archive/docs/risk/RISK_SYSTEM.md
- docs/risk_v1_archive/docs/risk/RiskEngine.md
- docs/risk_v1_archive/docs/risk/SYNTHETIC_RUNNER.md
- docs/risk_v1_archive/docs/risk/baseline/phase0_baseline.csv
- docs/risk_v1_archive/docs/risk/parameter-sharing.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_0_REPORT.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_1_REPORT.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_2_REPORT.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_3_REPORT.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_4_REPORT.md
- docs/risk_v1_archive/docs/risk/phase-reports/PHASE_5_REPORT.md
- docs/risk_v1_archive/risk_engine/CMakeLists.txt
- docs/risk_v1_archive/risk_engine/Makefile
- docs/risk_v1_archive/risk_engine/config/risk_attack_config.json
- docs/risk_v1_archive/risk_engine/config/risk_config.json
- docs/risk_v1_archive/risk_engine/config/risk_demo_config.json
- docs/risk_v1_archive/risk_engine/config/risk_live_demo_config.json
- docs/risk_v1_archive/risk_engine/config/risk_test_config.json
- docs/risk_v1_archive/risk_engine/config/server_session_registry.json
- docs/risk_v1_archive/risk_engine/config/session_registry.json
- docs/risk_v1_archive/risk_engine/gateway_risk_patch.c
- docs/risk_v1_archive/risk_engine/include/risk_collect.h
- docs/risk_v1_archive/risk_engine/include/risk_decision.h
- docs/risk_v1_archive/risk_engine/include/risk_dss.h
- docs/risk_v1_archive/risk_engine/include/risk_engine.h
- docs/risk_v1_archive/risk_engine/include/risk_ers.h
- docs/risk_v1_archive/risk_engine/include/risk_internal.h
- docs/risk_v1_archive/risk_engine/include/risk_scores.h
- docs/risk_v1_archive/risk_engine/librisk.a
- docs/risk_v1_archive/risk_engine/src/risk_api.c
- docs/risk_v1_archive/risk_engine/src/risk_collect.c
- docs/risk_v1_archive/risk_engine/src/risk_config.c
- docs/risk_v1_archive/risk_engine/src/risk_decision.c
- docs/risk_v1_archive/risk_engine/src/risk_dss.c
- docs/risk_v1_archive/risk_engine/src/risk_ers.c
- docs/risk_v1_archive/risk_engine/src/risk_scores.c
- docs/risk_v1_archive/risk_engine/src/risk_session.c
- docs/risk_v1_archive/risk_engine/tests/synthetic_runner.c
- docs/risk_v1_archive/risk_engine/tests/test_collect.c
- docs/risk_v1_archive/risk_engine/tests/test_config.c
- docs/risk_v1_archive/risk_engine/tests/test_decision.c
- docs/risk_v1_archive/risk_engine/tests/test_ers.c
- docs/risk_v1_archive/risk_engine/tests/test_integration.c
- docs/risk_v1_archive/risk_engine/tests/test_scores.c
- docs/risk_v1_archive/risk_engine/tests/test_session.c
- docs/risk_v1_archive/risk_engine/tests/test_utils.h
- docs/risk_v2/DECISIONS.md
- docs/risk_v2/PROTOCOL_5A.md
- docs/risk_v2/PROTOCOL_PROPOSAL.md
- docs/risk_v2/REPO_MAP.md
- docs/risk_v2/REQUIREMENTS.md
- docs/risk_v2/STATE.md
- docs/risk_v2/STATUS.md
- docs/risk_v2/phase-reports/PHASE_0.md
- docs/risk_v2/phase-reports/PHASE_1.md
- docs/risk_v2/phase-reports/PHASE_2.md
- docs/risk_v2/phase-reports/PHASE_3.md
- docs/risk_v2/phase-reports/PHASE_4.md
- docs/risk_v2/phase-reports/PHASE_5.md
- docs/risk_v2/phase-reports/PHASE_5A.md
- docs/risk_v2/phase-reports/PHASE_5B.md
- risk_v2/Makefile
- risk_v2/README.md
- risk_v2/config/policy.json
- risk_v2/config/registry/medical_catalogue.json
- risk_v2/include/risk_v2.h
- risk_v2/include/rv2_core.h
- risk_v2/include/rv2_engine.h
- risk_v2/include/rv2_platform.h
- risk_v2/include/rv2_registry.h
- risk_v2/include/rv2_relay.h
- risk_v2/include/rv2_wear.h
- risk_v2/include/rv2_wire.h
- risk_v2/optional/manifest_verify_cryptoapi.c
- risk_v2/optional/manifest_verify_cryptoapi.h
- risk_v2/src/adapters/clock_sys.c
- risk_v2/src/adapters/file_load.c
- risk_v2/src/adapters/mutex_pthread.c
- risk_v2/src/core/rv2_core.c
- risk_v2/src/core/rv2_json.c
- risk_v2/src/core/rv2_json.h
- risk_v2/src/core/rv2_policy.c
- risk_v2/src/core/rv2_version.c
- risk_v2/src/engine/rv2_engine.c
- risk_v2/src/registry/rv2_manifest.c
- risk_v2/src/registry/rv2_registry.c
- risk_v2/src/rekey/rv2_wear.c
- risk_v2/src/wire/rv2_relay.c
- risk_v2/src/wire/rv2_wire.c
- risk_v2/tools/rv2_explain.c
- risk_v2/tools/rv2_manifest_tool.c
- risk_v2/tools/rv2_registry_report.c
- risk_v2/tools/rv2_replay.c
- tests/risk_v2/crypto/test_hndl.c
- tests/risk_v2/crypto/test_hospital_trace.c
- tests/risk_v2/crypto/test_manifest_ed25519.c
- tests/risk_v2/device_profiles.json
- tests/risk_v2/expected_modes.json
- tests/risk_v2/fixtures/policy_acceptance.json
- tests/risk_v2/fixtures/policy_early_curve.json
- tests/risk_v2/fixtures/policy_late_curve.json
- tests/risk_v2/fixtures/policy_saturated.json
- tests/risk_v2/fixtures/registry_bad_duplicate_type.json
- tests/risk_v2/fixtures/registry_bad_missing_label.json
- tests/risk_v2/fixtures/registry_bad_unknown_value.json
- tests/risk_v2/fixtures/registry_with_fixture.json
- tests/risk_v2/unit/mock_gateway.h
- tests/risk_v2/unit/stub_verifier.h
- tests/risk_v2/unit/test_api.c
- tests/risk_v2/unit/test_core.c
- tests/risk_v2/unit/test_coverage.c
- tests/risk_v2/unit/test_engine.c
- tests/risk_v2/unit/test_engine_stress.c
- tests/risk_v2/unit/test_explain_cli.c
- tests/risk_v2/unit/test_lookup.c
- tests/risk_v2/unit/test_placeholder.c
- tests/risk_v2/unit/test_profiles.c
- tests/risk_v2/unit/test_registry.c
- tests/risk_v2/unit/test_relay.c
- tests/risk_v2/unit/test_wire.c
- tests/risk_v2/unit/tm.h
- tests/risk_v2/unit/tu.h
- tools/risk_v2/check_portable_core.sh
- tools/risk_v2/prove_default_identical.sh
- tools/risk_v2/run_all_tests.sh
- tools/risk_v2/status_check.sh
- tools/risk_v2/verify_v1_untouched.sh
