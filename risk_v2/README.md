# Risk Engine v2

Per data stream, decides classical X25519 or post-quantum ML-KEM-768 for the session, on both hops, and raises the session to PQ live when a more sensitive stream opens. The mode only goes up. This is the system's only risk engine (v1 is retired, see `docs/risk_v1_archive/`). JEV classifies the data; the registry and rho decide the mode: a stream a device opens as the reserved type `undefined` is labelled by JEV, added to the registry, and then decided by rho.

**Rule:** `tier = max(tier_r, tier_a)`, `L = horizon + y`, `P_Q = (F(now+L) - F(now)) / (1 - F(now))` (saturation at 0.99), `rho = P_Q / q[tier]`, PQ iff `rho >= 1`. Every number in `config/policy.json` and every label in `config/registry/medical_catalogue.json` is a **PLACEHOLDER** awaiting sign-off.

## Layout
| Path | What |
|---|---|
| `include/risk_v2.h` | the one public header (interface map IF-1..IF-10, ownership, thread safety) |
| `src/core` `src/registry` `src/engine` `src/rekey` | portable ISO C11 core: policy, registry + manifest, session engine, wear manager |
| `src/wire` | stream layer (`rv2_wire`, one hop) and relay (`rv2_relay`, both hops) - pure logic, no sockets |
| `src/adapters`, `optional/` | files, system clock, pthread mutex, the JEV labelling adapter (`rv2_label`); Ed25519 manifest check via the repo's Crypto API |
| `tools/` | `rv2_explain`, `rv2_registry_report`, `rv2_manifest_tool`, `rv2_replay` |
| `../tests/risk_v2`, `../tools/risk_v2` | tests and verification scripts |
| `../docs/risk_v2` | `GATEWAY_INTEGRATION.md` (start here), `NEGOTIATION_PROTOCOL_OVERVIEW.md`, `REQUIREMENTS.md`, `STATUS.md` (tracker), `RESULTS.md` |

## Build and test
```
tools/risk_v2/run_all_tests.sh            # unit tests + crypto-backed tests (need libsodium + liboqs; else SKIP)
tools/risk_v2/wsl_run_all.sh              # the same from a Windows checkout (LF copy in WSL, see the script header)
tools/risk_v2/status_check.sh             # tracker is consistent with the tests
tools/risk_v2/check_portable_core.sh      # NFR-9: core is plain ISO C11
make test-risk-e2e                        # (repo root) the whole system with the real gateway/server binaries + mock Jev
make -C risk_v2 tool-replay && risk_v2/build/rv2_replay     # hospital trace evaluation (T-31, NFR-8)
```
`apps/gateway.c` and `apps/server.c` always link this library (`make gateway server`). How the gateway uses it: `docs/risk_v2/GATEWAY_INTEGRATION.md`.

## Not done
Open items: two-session gateway for the relay (RELAY-1), device firmware stream layer (WIRE-6), FR-9 old-context binding. The manifest is bound to the certificate by name. Deferred: IF-11, NFR-1, NFR-2, T-25..T-28. Later: FR-14, L-1..L-10.
