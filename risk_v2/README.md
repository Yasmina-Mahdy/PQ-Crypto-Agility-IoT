# Risk Engine v2

Per data stream, decides classical X25519 or post-quantum ML-KEM-768 for the session, on both hops, and raises the session to PQ live when a more sensitive stream opens. The mode only goes up. The old risk work (v1) is untouched.

**Rule:** `tier = max(tier_r, tier_a)`, `L = horizon + y`, `P_Q = (F(now+L) - F(now)) / (1 - F(now))` (saturation at 0.99), `rho = P_Q / q[tier]`, PQ iff `rho >= 1`. Every number in `config/policy.json` and every label in `config/registry/medical_catalogue.json` is a **PLACEHOLDER** awaiting sign-off.

## Layout
| Path | What |
|---|---|
| `include/risk_v2.h` | the one public header (interface map IF-1..IF-10, ownership, thread safety) |
| `src/core` `src/registry` `src/engine` `src/rekey` | portable ISO C11 core: policy, registry + manifest, session engine, wear manager |
| `src/wire` | stream layer (`rv2_wire`, one hop) and relay (`rv2_relay`, both hops) - pure logic, no sockets |
| `src/adapters`, `optional/` | files, system clock, pthread mutex; Ed25519 manifest check via the repo's Crypto API |
| `tools/` | `rv2_explain`, `rv2_registry_report`, `rv2_manifest_tool`, `rv2_replay` |
| `../tests/risk_v2`, `../tools/risk_v2` | tests and verification scripts |
| `../docs/risk_v2` | `STATE.md` (start here), `STATUS.md` (tracker), `DECISIONS.md`, `PROTOCOL_5A.md`, phase reports |

## Build and test
```
tools/risk_v2/run_all_tests.sh            # unit tests + crypto-backed tests (need libsodium + liboqs; else SKIP)
tools/risk_v2/verify_v1_untouched.sh      # v1 files unchanged
tools/risk_v2/status_check.sh             # tracker is consistent with the tests
tools/risk_v2/prove_default_identical.sh  # default gateway.c/server.c build identical to git HEAD
tools/risk_v2/check_portable_core.sh      # NFR-9: core is plain ISO C11
make -C risk_v2 tool-replay && risk_v2/build/rv2_replay     # hospital trace evaluation (T-31, NFR-8)
```
Gateway/server integration is behind `-DRISK_V2` (`make gateway_v2 server_v2`, Linux; **never built or run in this repo's dev setup**). The default build is byte-identical to before.

## Not done
See `docs/risk_v2/STATE.md`: two-session gateway for the relay (RELAY-1), device firmware (WIRE-6), manifest-to-certificate binding, FR-9 old-context binding. Deferred: IF-11, NFR-1, NFR-2, T-25..T-28. Later: FR-14, L-1..L-10.
