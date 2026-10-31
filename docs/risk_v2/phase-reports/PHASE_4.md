# Phase 4 report - public API, mock harness, wear-rekey manager

**Built (our files only):** `include/risk_v2.h` (single public header, documents the IF-1..IF-8 map, ownership and thread-safety); `include/rv2_wear.h` + `src/rekey/rv2_wear.c` (FR-13, saturating counters, request-before-limit, reset); engine additions: IF-4 callback (outside the lock), IF-5 `rv2_set_capability`, IF-8 `rv2_account_traffic` / `rv2_notify_rekeyed`; policy field `wear.request_fraction`; `tests/risk_v2/unit/mock_gateway.h` (drives sessions through the public API like gateway.c would).
**Tests:** `test_api.c` (46 checks): callback success/failure/once-per-session/re-entrancy/tick/reload/concurrency, capability report, wear unit + engine-level, mode never changed by wear, D-5 flag reported, policy fraction validation, end-to-end mock gateway. Whole suite: 225 checks; ASan+UBSan and TSan clean on `test_api` and `test_engine` (local), 40 repeat runs of `test_api` clean.
**Tracker:** Done: FR-13, IF-4, IF-5, IF-8, API-1. In progress: T-21 (HNDL decryption half is Phase 5).
**Design fix found while writing it:** tick/reload could previously lose an escalation if the caller's event array was too small (session stuck "escalating"); now deferred and retried.
**Not touched:** gateway.c, session-management/, Crypto/, root Makefile. The mock gateway lives only in tests.
**Open for Phase 5:** D-1 (protocol approval), D-5 (derive-only vs fresh exchange on wear rekey), per-direction wear counters.
