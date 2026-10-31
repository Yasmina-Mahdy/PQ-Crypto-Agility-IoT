# Phase 5a - what was built (stream layer inside the existing encrypted record)

**Source of scope:** the owner's approval message for Phase 5a. The "revised (lite)" `PROTOCOL_PROPOSAL.md` mentioned there is **not in the repository** (the file on disk is still my first draft), so this document records exactly what was implemented; please compare it with your revised text. Where the draft and the approval differ, the approval won: no capability bit, no new frame type, no change to AD, no key-derivation change.

## Wire format (enabled only with `-DRISK_V2` on BOTH ends)
Record plaintext = `[stream_id u32 LE][payload]`. Frame type, record header, AEAD associated data (`[0x10][seq]`), keys and the handshake are unchanged, so the stream id is encrypted and authenticated by the existing AES-GCM tag.
`stream_id 0` = control. Control payloads: `OPEN [1][id 4][initiator 1][type_len 1][type]` (exactly 7+len bytes), `CLOSE [2][id 4]`, `ACCEPT [3][id 4]`, `REFUSE [4][id 4][reason 1]`. Device-opened ids have the top bit clear, server-opened ids set it. Reason bytes: see `rv2_wire.h` (`RV2_WR_*`).
A v1 build and a RISK_V2 build do **not** interoperate (no negotiation, by design); mixing them shows up as a malformed/failed record and closes the session.

## Behaviour (gateway side, `risk_v2/src/wire/rv2_wire.c`)
- Every `OPEN` is validated (length, initiator byte, id space, role, type charset 1..63 `[a-z0-9-]`) and then given to the risk engine; engine refusals become `REFUSE` with a reason byte; accepted streams get `ACCEPT`.
- Table cap 32 streams per session (`table_full`), duplicate id (`stream_id_in_use`), held-stream timeout 5 s (`held_timeout`), data on a stream that is not open is dropped and counted, more than 256 such drops closes the session. Garbage on stream 0 (short record, unknown op, malformed CLOSE) closes the session; a malformed OPEN is refused. All limits are PLACEHOLDERs.
- Escalation uses the **existing rekey flow**: `request_rekey(g, KEM_PQ, <current sig mode>, reason 0x03)`, run from `data_loop` (never nested in a record handler). Streams that need PQ are held until it finishes. **Failure rule:** any failure closes the session and nothing more is sent (the keys may be mid-switch); the engine is told, the triggering stream is refused in the engine.
- While our own rekey runs, replies are queued and sent afterwards.
- The peer (`server.c`) opens streams with `--open-stream <type>` (repeatable); `--l2` makes it the device (device-initiated ids), otherwise it plays the server (server-initiated ids). It sends data only on accepted streams.

## Gateway options (RISK_V2 build only; it refuses to run a data phase without the first three)
`--risk-v2-manifest FILE`, `--risk-v2-issuer-pk FILE` (64 hex chars), `--risk-v2-cert-serial SERIAL`, optional `--risk-v2-policy`, `--risk-v2-registry`. Make manifests with `make -C risk_v2 tool-manifest` then `build/rv2_manifest_tool keygen|sign|check`.

## Files touched in other people's components (all inside `#ifdef RISK_V2`, additions only)
`gateway.c` (+179 lines), `server.c` (+82), `Makefile` (+18 appended lines: targets `gateway_v2`, `server_v2`). Not touched: `session-management/`, `Crypto/`, `hal/`, `trust/`, `ca/`, `client.c`, `esp32/`, `CMakeLists.txt`. Proof: `tools/risk_v2/prove_default_identical.sh`.

## NOT done / stopped on (needs another owner or a decision)
1. **Device firmware / `client.c`:** `client.c` is a certificate verifier with no session or record layer, and no device firmware with a record layer exists in this repo, so there is nothing to add `STREAM_OPEN` to. The device role over `--l2` is `server.c`, which is done. Real device firmware: device owner.
2. **Certificate binding of the manifest:** the manifest names a `certificate_serial`; the gateway compares it with `--risk-v2-cert-serial` (configured), not with the live peer certificate, because reading the serial in `step10` is a change inside the handshake code. A 4-line read-only hook (`der_cert_serial` already exists) would close this; needs the gateway owner's OK.
3. **FR-9 "AND the old context":** needs a change to key derivation; not done. The new PQ keys come from the fresh ML-KEM secret only (still not derivable from the classical secret).
4. **Calendar tick / policy reload** are not wired into the gateway loop (engine supports them).
5. **Both hops (FR-10 wire):** the relay is Phase 5b, not started.
6. **Not run here:** `gateway_v2` / `server_v2` were not built or run (this Mac has no PKI, no extern deps, no Linux). Both files compile cleanly (`-Wall -Wextra`) in default and RISK_V2 mode via `-fsyntax-only` and an object build of `gateway.c`. **`server.c` at git HEAD does not compile at all** (two stray lines `if (argc > 1) host = argv[1];` in `run_session`, a merge leftover); I did not fix it. The Makefile targets are untested.

## Live test on Linux (UNTESTED - for the owner)
```
make deps && make pki-demo && make gateway_v2 server_v2        # server.c needs its stray-lines bug fixed first
make -C risk_v2 tool-manifest
build=risk_v2/build/rv2_manifest_tool
$build keygen /tmp/issuer                                       # -> /tmp/issuer.pk /tmp/issuer.sk
# write /tmp/m.json: {"device_id":"d1","device_class":"bedside-monitor","certificate_serial":"SN-1","stream_types":["device-heartbeat","ecg-waveform-stream"],
#   "registry_version":"x","issued_by":"ca","issued_on":"2026-10-01","expires_on":"2027-06-01","signature":"x"}
$build sign /tmp/issuer.sk /tmp/m.json > /tmp/manifest.json
./server_v2 9000 --open-stream firmware-image-download        # server role: opens a SERVER-initiated stream (listens)
./gateway_v2 127.0.0.1 9000 --risk-v2-manifest /tmp/manifest.json --risk-v2-issuer-pk /tmp/issuer.pk --risk-v2-cert-serial SN-1
# device role (device-initiated streams such as ecg-waveform-stream) needs the layer-2 path: server_v2 --l2 <iface> --open-stream ecg-waveform-stream with gateway_v2 --l2 <iface> ...
```
Expected in the gateway log: `[RV2] ev=stream_open ... action=escalate`, then `REKEY FLOW`, then `ev=escalation_done ok=1`.
