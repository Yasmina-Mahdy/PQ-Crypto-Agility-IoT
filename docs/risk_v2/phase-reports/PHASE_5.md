# Phase 5 report - step 1 only (protocol proposal)

**Done:** read-only study of `session-management/*`, `gateway.c`, `server.c` (rekey and record paths), `Crypto/include/crypto_api.h`, `Crypto/src/kdf.c`; wrote `docs/risk_v2/PROTOCOL_PROPOSAL.md` (draft).
**Not done on purpose:** everything after the approval gate (implementation, HNDL harness, T-21..T-24). Tracker rows unchanged (IF-9, IF-10, FR-9, NFR-3, NFR-4 stay Not started; T-21 stays In progress).
**Key findings:** existing rekey flow can be reused for escalation; it pauses data and does not bind the old context (fixable in the caller without touching `Crypto/`); no stream concept on the wire; no relay joining the two hops; no resumption code; hello version never checked (feature flag goes in an unused capability bit).
**Decisions needed:** Q1-Q6 in the proposal (device-side scope conflict, topology, pause vs concurrent switch, signature mode, flag bit, D-5).
**Files touched:** only `docs/risk_v2/*`.
