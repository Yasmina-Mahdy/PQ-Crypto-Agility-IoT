# Phase 5a report - stream mechanism on the wire (relay = 5b not started)

**Scope source:** the owner's approval message. The "revised (lite)" proposal text was not in the repo; `PROTOCOL_5A.md` records what was built.

**Built**
- `risk_v2/include/rv2_wire.h`, `src/wire/rv2_wire.c`: stream id inside the encrypted record plaintext, control stream 0 (OPEN/CLOSE/ACCEPT/REFUSE), strict type validation, table cap, held-stream timeout, drop limits, failure rule, peer-side helpers. Engine got `start_pq`.
- `-DRISK_V2` hooks (additions only) in `gateway.c` (+179) and `server.c` (+82), Makefile targets `gateway_v2` / `server_v2` (+18 appended lines).
- `risk_v2/tools/rv2_manifest_tool.c` (keygen / sign / check with the real Ed25519 `sign`/`verify`), `risk_v2/optional/manifest_verify_cryptoapi.{c,h}` now actually run.
- Tests: `test_wire.c` (78 checks), crypto-backed `test_hndl.c` (45) and `test_manifest_ed25519.c` (13) using the real Crypto API (X25519, ML-KEM-768, HKDF, AES-256-GCM). Whole suite: **361 passed, 0 failed** (303 unit + 58 crypto), ASan/UBSan clean on the wire and HNDL tests.
- `tools/risk_v2/prove_default_identical.sh`: for gateway.c and server.c the preprocessed text and the compiled object are byte-identical to git HEAD without `-DRISK_V2` (with a determinism control and a negative control that `-DRISK_V2` differs); Makefile only appended; `session-management/ Crypto/ hal/ trust/ ca/ client.c esp32/ CMakeLists.txt` identical to HEAD.

**Tracker:** Done: WIRE-1, 2, 3, 4, 5, 7; NFR-3, NFR-4; T-21, T-22, T-23 (harness level, real crypto). In progress: IF-9, IF-10, FR-8/10/12 (wire), FR-9, T-24. Blocked: WIRE-6 (device side).

**What was NOT verified (be careful)**
- `gateway_v2` / `server_v2` were never built or run (no Linux, no PKI, no extern deps here). Only `-fsyntax-only` (zero warnings, default and RISK_V2) and an object build of `gateway.c`. The Makefile targets are untested. T-21..T-23 are proven at harness level with the real Crypto API replaying gateway.c's key schedule, not through the binaries. T-24 is a model of `request_rekey`'s key handling plus the wire-layer failure rule, not a real peer kill.
- Linux: the risk_v2 code was built only with macOS clang.

**Stopped on (needs another owner / decision):** device firmware (`client.c` has no data path); live peer-certificate binding of the manifest (needs a hook in handshake step 10); FR-9 old-context binding (key derivation off-limits).
**Found:** `server.c` at HEAD does not compile (merge leftover). Not fixed.
**Next:** your review of `PROTOCOL_5A.md`, a Linux run, answers on the stop items. Phase 5b (relay) not started.
