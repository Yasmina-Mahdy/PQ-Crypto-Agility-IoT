# Phase 5b report - relay (both hops), module level

**Built**
- `risk_v2/include/rv2_relay.h`, `risk_v2/src/wire/rv2_relay.c`: relay logic joining the device hop and the upstream hop. Same wire format as 5a. No sockets, no crypto, no clock; the gateway wraps/sends the queued control records and forwards `DELIVER` data to the other hop.
- `tests/risk_v2/unit/test_relay.c`: 57 checks - forwarding and ACCEPT only after the other hop accepts, server-initiated streams, T-20 (either hop cannot do PQ: refused, alert, nothing forwarded), FR-10 (both hops escalate once each before anything is forwarded; async completion in either order), T-24 on both hops (sync, async, unknown/missing callback), peer refusal, closes, timeouts, validation, table cap, drop limit, belt check, and a random-traffic invariant (1500 rounds: a PQ-mode stream is never forwarded unless both hops run PQ; 29 PQ and 244 classical forwards, 0 violations).
- No change to `gateway.c`, `server.c`, `Makefile`, or anything of other teams in 5b.

**Verification (2026-10-30):** `run_all_tests.sh` 418 passed, 0 failed (360 unit + 58 crypto); `verify_v1_untouched` PASS; `status_check` PASS (98 IDs); `prove_default_identical` PASS.

**Tracker:** RELAY-2 Done. T-20 evidence extended. FR-10, FR-12, T-24 stay In progress (not joined to a real gateway). RELAY-1 Blocked.

**NOT done / stopped on**
- RELAY-1: `gateway.c` handles one peer per process. Joining two real connections needs a two-session gateway (structural change). Gateway owner.
- Not verified: only mock peers; no real sockets, no Linux build; the earlier 5a gaps (gateway_v2/server_v2 never run, WIRE-6 device firmware, cert binding, FR-9 old-context) are unchanged.
- Not in the relay: calendar tick / reload events are not wired anywhere yet.
**Next gate:** your decision on RELAY-1 and the 5a stop items, then Phase 6 (evaluation) on "go phase 6".
