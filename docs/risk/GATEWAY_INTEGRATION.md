# Risk v2 in the gateway: how the hybrid model runs end to end

Written 2026-11-02. This replaces the v1 risk engine everywhere: `risk_engine/` is gone (archived under
`docs/risk_v1_archive/` at git tag `risk-v1-archive`), and `gateway.c` / `server.c` always build with `risk/` (there is no `-DRISK_V2`
switch and no `gateway_v2` / `server_v2` target any more).

**Rule:** JEV classifies the data; the registry and rho decide the mode. A stream type that is in the registry is
decided by rho. The session runs at the highest mode of its streams and never goes down. A stream type that is
not in the registry is opened as the reserved type `undefined`. JEV labels it, the new entry is added to the
registry, and rho decides it like any other stream.

## 1. What decides what

| Situation | Who decides | Result |
|---|---|---|
| Peer speaks the stream layer (`WIRE_CAP_STREAMS` in its hello: `server.c`, also in its `--l2` device role) | each OPEN: registry + manifest + rho (`rv2_wire` → engine) | ACCEPT at the stream's mode; if the stream needs PQ and the session is Classical, the gateway escalates through the existing rekey flow first (data held until then) |
| Peer without the stream layer (device firmware today: `device_session.c`, ESP32) | at connect: registry + rho over **every stream type in its manifest** | the session runs at the highest of those modes (it may send any of them and nothing tells us which) |
| Device opens `undefined` with a CBOR declaration (key 1 = proposed name) | registry knows the name: rho at once; otherwise JEV (`enroll_type.py`) → new registry entry → rho | as any known stream |
| JEV unreachable / times out (`--jev-down`) | nobody yet | `queue` (default): the stream is refused (`label_unavailable`) and the labelling job stays queued until JEV answers, so the next OPEN is decided by rho; `pq`: PQ for now (PQ-required until JEV is back), job queued; `hold`: parked, no data, retried every `--jev-retry` s |
| JEV answered but the label is unusable | — | the stream is refused (`label_failed`); nothing is written to the registry |
| Any other name the registry does not know | — | refused (`type_undefined`); JEV is never asked |
| No manifest, manifest invalid / expired, or signed for another device | — | session refused (fail closed) |
| PQ needed but the peer did not offer PQ | — | refused with `GW_ERR_PEER_KEM_CAP` (a MSG_ERROR tells the peer) |
| Router server connections | fixed by design | one Classical and one PQ connection per server, no engine session |
| `--device-mode pq|classical` (router) | the operator | every device hop fixed, no engine session |

"PQ" means the ML-KEM-768 key exchange (what protects the data against harvest-now-decrypt-later). The signature
follows it when the peer offers ML-DSA, otherwise it stays Ed25519. Escalation changes only the KEM.

## 2. The agreed "undefined" signal

```
OPEN [1][stream_id 4][initiator 1 = device][type_len 1]["undefined"][desc_len 2 LE][CBOR map]
     map: 1 proposed stream name   2 device type (text or 11073 code)   3 field names   4 department   5 direction (optional)
```

The declaration is mandatory for `undefined`, and key 1 must be a valid name other than `undefined`. Only a device
may open it. Builder: `rv2_wire_build_open_undefined`. Decoder: `rv2_wire_ctl_parse` sets `declared_undefined` and
puts the proposed name in `type`. A named OPEN may still carry a declaration, but it is ignored and never triggers
JEV. Details are in `risk/include/rv2_wire.h`.

`enroll_type.py` exit codes, as the gateway reads them: 0 written, 5 already exists → **ready**; 3 JEV unavailable,
a timeout or a failure to start → **retry**; 2, 4, 6 (bad input, H-strict stop, invalid JEV output) → **refused**
(`rv2_label_finish`).

## 3. Manifests

The signed manifest (`rv2_manifest_tool keygen | sign`) lists the stream types a device may open and its device
class. The gateway checks the signature (`--manifest-issuer-pk`) and the expiry. It then binds the manifest to the
authenticated peer: the manifest's `device_id` must equal the name its CA-issued certificate proved in step 11.
`certificate_serial` is not compared, because one node has two certificates (Classical and PQ).

- single peer: `--manifest FILE` (read at step 2, so the starting mode is known before the handshake);
- router: `--manifest-dir DIR`, file `<certificate name>.json` (read after authentication). Before that the
  device starts at the last decision for its L2 address, or PQ if it offers PQ, and is escalated before any of
  its data is read if the manifest needs more.

## 4. Command line

```
gateway <server_ip> [port] [stream_type ...] --manifest F --manifest-issuer-pk F
        [--policy F] [--registry F] [--jev-script P] [--jev-python EXE] [--jev-work DIR]
        [--jev-timeout S] [--jev-retry S] [--label-timeout S]
gateway --l2 <spec> ...              (single device over layer 2; same options)
gateway --router --l2 <spec> --servers F --manifest-dir DIR --manifest-issuer-pk F   (or --device-mode pq|classical)
server  [port] [--open-stream TYPE]...                               (Server role: server-opened streams)
server  --l2 <spec> [--open-stream TYPE]... [--open-undefined NAME:DEVICE:FIELD,FIELD:DEPARTMENT]... [--no-streams]
```

Up to two positional `stream_type`s are declared at connect, so the session starts at their mode. `JEV_URL` (environment)
points `enroll_type.py` at the JEV service. Enrolled types are written as new registry files under `--jev-work`.
To keep them after a restart, start the gateway with `--registry` set to the newest file.

Data-phase duties of the gateway loop (`rv2_gw_step`): escalations asked for by the stream layer; JEV jobs
(`rv2_gw_labels`); held-stream timeouts; a calendar re-evaluation every 60 s (`rv2_tick`); and wear rekeys (same
modes, fresh exchange) when the key reaches the policy's byte or record limit.

## 5. Tests

| What | Command | Covers |
|---|---|---|
| engine, wire, labeller, codec | `tools/risk/run_all_tests.sh` (WSL: `tools/risk/wsl_run_all.sh`) | unit + crypto-backed + Phase 7 e2e with the real `enroll_type.py` and the mock Jev |
| whole system, real binaries | `make test-risk-e2e` | A: known stream (rho) and `undefined` stream (JEV → registry → rho → live PQ escalation); B: JEV down → held and retried → labelled; C: device without the stream layer → manifest maximum; D: manifest for another device refused; E: no manifest → refused; F: TCP server-opened stream |
| handshake regression | `make test-e2e`, `make test-gateway-negotiate` | handshake, data on a v2 stream, rogue peers |
| devices / router | `make test-l2-e2e test-l2-e2e-pq test-router-e2e test-router-load` | updated for manifests; need wolfSSL (`make deps-wolfssl`); **not run on the dev machine on 2026-11-02** |

## 6. Known limits

- Device firmware (ESP32, `device_session.c`) does not speak the stream layer yet (WIRE-6), so those devices use the
  manifest rule and cannot open `undefined`. Once they set `WIRE_CAP_STREAMS` and send OPENs, nothing on the gateway changes.
- The `--router` path relays route-labelled records and does not run the stream layer. Per-stream decisions inside the router
  (the two-hop `rv2_relay`, RELAY-1) are not joined.
- Wear accounting runs in single-peer sessions only. Router device hops are not counted.
- The manifest is bound by certificate name, not by serial (see section 3).
- Every number in `policy.json` and every registry label is still a PLACEHOLDER awaiting the data owner.
