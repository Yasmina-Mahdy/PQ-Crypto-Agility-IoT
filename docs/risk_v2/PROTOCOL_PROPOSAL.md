# Protocol proposal for Risk v2 (Phase 5, step 1) - DRAFT, NOT APPROVED

**Status:** read-only study. Nothing in `gateway.c`, `server.c`, `client.c`, `session-management/`, `Crypto/` or any Makefile has been changed. No wire code is written until this document is approved by the owner **and** the session-management / gateway owners (decision D-1).
**Audience:** session-management and gateway owners who must say yes or no to each change below.
**Goal:** carry a *stream identity* on the wire so the risk engine can decide per stream, and run a live Classical -> PQ escalation inside an existing session.

## 1. What exists today (read from the code)

| Fact | Where |
|---|---|
| Frame = `[type 1][len 4 LE][payload]`; data record payload = `[seq 8][ct_len 4][ct+tag]`; AEAD associated data = `[0x10][seq 8 LE]` (9 B) | `protocol.h`, `data_channel.h` (`dc_build_ad`) |
| Receiver checks `seq == its own counter` (replay/reorder protection); counter advances only on success | `dc_open` |
| `GatewayHello{version, supported_kem, supported_sig, nonce}` is a fixed-size struct, checked by exact size; **version is printed but never checked**; caps are bit masks (`0x01` classical, `0x02` PQ), bits `0x04..0x80` unused and ignored by `gw_negotiate_modes` | `protocol.h`, `gateway.c:369-390`, `gateway_negotiate.h` |
| A live rekey already exists: `MSG_REKEY_REQUEST` -> `MSG_REKEY_ACK` -> fresh KEM exchange -> `kdf_derive` -> re-authenticate (certs + CertVerify) -> `MSG_REKEY_DONE`. It can change KEM/SIG mode. Session id is untouched | `gateway.c:826-960`, `server.c:599-766` |
| In that flow the data path **pauses**: `session_rekey()` wipes the old keys and zeroes both seq counters as soon as the ACK is exchanged; the receiver drains in-flight old-key records *before* the ACK (`recv_rekey_ack`) | `gateway.c:884-905`, `Crypto/src/crypto_api.c:46` |
| New keys come from the **new** KEM secret + **new** nonces only. `kdf_derive` takes an arbitrary-length `shared_secret` (it is the HKDF-Extract input), HKDF info = label ‖ nonce_gw ‖ nonce_peer ‖ pk_gateway ‖ pk_peer | `kdf.c:161-183`, `crypto_api.h` |
| One `gw_ctx_t` = one peer. The gateway process talks either to the Server (TCP) or to a device (`--l2`, `g_peer_cn = TRUST_CN_CLIENT`). **There is no relay between a device session and a server session in the code** | `gateway.c:121, 1356-1378` |
| No session-resumption code exists | grep over `gateway.c`, `server.c`, `session-management/` |
| The old risk engine decides modes at connect and via a callback (`on_risk_rekey`) | `gateway.c:228-240, 961-980` |

## 2. Gaps against the v2 requirements

| Requirement | Gap |
|---|---|
| IF-9 authenticated stream-open (`stream_id`, `stream_type`, initiator) | no such message; the gateway only knows two locally supplied strings (CLI args) |
| IF-10 `stream_id` in the authenticated data of every record | AD carries only type + seq |
| FR-8 "other streams continue" during escalation | existing rekey pauses all data for the duration of the exchange |
| FR-9 new keys from the new PQ secret **and** the old context | new keys use the new secret only (already not derivable from the classical secret, but not bound to the old context) |
| FR-9 "switch at an agreed record number; confirm; old keys erased" | the ACK is an implicit marker (stream is ordered), DONE confirms; wipe is `memset` |
| FR-10 both hops | no component joins the device session and the server session |
| FR-9 resumption rule | nothing to change today; rule must be recorded for the future |

## 3. Proposal

All new behaviour is compiled only with `-DRISK_V2`. The default build and the v1 wire format stay byte-for-byte identical.

### 3.1 Feature negotiation (no struct change)
- Reserve **bit `0x80` of `supported_sig`** in `GatewayHello` as `WIRE_CAP_STREAMS_V2`. Old gateways ignore it (`gw_negotiate_modes` masks only `0x01/0x02`); old peers never set it.
- If the peer set the bit and the gateway is built with `RISK_V2`, the gateway sends a one-byte **`MSG_STREAM_CAPS` (0x30)** right after `Finished`; a v2 peer answers with the same frame. Only after both frames are seen are v2 frames used. Otherwise everything stays v1.
- `PROTO_VERSION` stays 1.

### 3.2 Stream-tagged records (IF-10)
New frame type **`MSG_ENCRYPTED_PAYLOAD_V2` (0x11)**: payload `[seq 8][stream_id 4 LE][ct_len 4][ct+tag]`, AEAD AD = `[0x11][seq 8 LE][stream_id 4 LE]` (13 B). The receiver builds the AD from the header it received, so a tampered `stream_id` fails authentication (`CRYPTO_ERR_AUTH`). `stream_id 0` is the control stream. One new `dc_send_v2/dc_open_v2` pair next to the v1 ones; v1 functions untouched.

### 3.3 Stream-open / close (IF-9)
Sent **as v2 records on stream 0**, so they are authenticated and encrypted under the current keys (NFR-4):
- `STREAM_OPEN`: `[op 1 = 1][stream_id 4][initiator 1: 0 device, 1 server][type_len 1][type ≤ 63 ASCII]`
- `STREAM_CLOSE`: `[op 1 = 2][stream_id 4]`
- Gateway reply (so the opener knows): `STREAM_ACCEPT [op 3][stream_id]` or `STREAM_REFUSE [op 4][stream_id][reason 1]` (reason = the engine's code, e.g. `type_undefined`, `peer_cannot_pq`).
- `stream_id` is unique per session; ids opened by the server side use the top bit so the two sides cannot collide.
- Records on a stream that is not open (or was refused) are dropped and counted; nothing is forwarded.

### 3.4 Gateway flow per stream-open
1. Decode `STREAM_OPEN`, call `rv2_open_stream(sid, stream_id, type, initiator)`.
2. `REFUSE` -> send `STREAM_REFUSE`, raise the alert, do not forward.
3. `NONE` + `data_allowed` -> send `STREAM_ACCEPT`.
4. `ESCALATE` -> run section 3.5 (via the `rv2_engine_cfg.escalate` callback), then `STREAM_ACCEPT`, or `STREAM_REFUSE(escalation_failed)` if it failed.
5. A stream with `data_allowed == 0` (another escalation in flight) is held until the engine releases it.

### 3.5 Escalation sequence (FR-9, NFR-3) - reuses the existing rekey messages
Inside the live session, same session id, TCP/L2 connection kept:
1. Gateway sends `MSG_REKEY_REQUEST{new_kem=PQ, new_sig=<unchanged unless policy says otherwise>, reason=0x03 "stream escalation"}`; peer answers `MSG_REKEY_ACK`. Old-key records sent before the ACK are delivered as today. **The ACK is the agreed switch point** (the link is ordered); to make that explicit the ACK payload gains one byte pair only in v2 mode: the sender's last old-key `seq` for each direction, which the receiver verifies equals its own counter before switching.
2. Fresh ML-KEM-768 exchange with **fresh nonces** (existing `step6/7`).
3. **Bind the old context** without touching `Crypto/`: compute `exporter = HMAC-SHA256(key = old gateway->peer AES key, data = "rv2-escalate-v1" ‖ session_id ‖ old_seq_enc ‖ old_seq_dec ‖ nonce_gw ‖ nonce_peer)` (existing `hmac_sha256`), then call the existing `kdf_derive` with `shared_secret = new_ML-KEM_secret(32) ‖ exporter(32)`, `secret_len = 64`. Both sides can compute the exporter (the gateway's enc key is the peer's dec key). Result: the new keys depend on the fresh PQ secret **and** the old context; an attacker who later breaks X25519 learns the exporter but not the ML-KEM secret.
4. Re-authenticate as in the existing rekey (certs + CertVerify over the transcript), then `MSG_REKEY_DONE` (confirm).
5. Derive into the *existing* `session_ctx_t` as `step9_derive_keys` does today (seq counters restart at 0 under brand-new keys, so no `(key, nonce)` pair repeats; with keys that differ from the old ones even a repeated seq number is a different pair). Wipe old keys with `sodium_memzero` instead of `memset`.
6. Call `rv2_escalation_done(ok)`. **While steps 1-5 run, all streams pause** (same behaviour as today's rekey; typically milliseconds for ML-KEM). *Option B (not proposed now):* derive into a second `session_ctx_t` and swap at a record number so other streams never pause; it needs a second key set in the record layer.
7. **Failure (T-24):** peer dies, ACK refused or a step fails before DONE -> no key is switched (new keys are only committed after DONE is sent/received), the triggering stream gets `STREAM_REFUSE(escalation_failed)`, `rv2_escalation_done(0)`; if the transport is dead the session closes. A failure after one side has switched but before the other confirmed is treated as session-fatal (close), never as a half-switched session.
8. **Resumption:** none exists today. Rule for any future resumption: a ticket from a Classical session may not seed keys of a PQ session; PQ sessions only resume from PQ secrets. Recorded here, nothing to build.

### 3.6 Both hops (FR-10) - needs an owner decision
`gateway.c` terminates one peer per process. For "PQ on one hop requires PQ on the other before the stream's data is forwarded" a component must hold the device session and the server session together. Options:
- **A (recommended):** a small relay layer (new file, `RISK_V2` only) that owns two `gw_ctx_t`s, maps stream ids between them and asks the engine with `device_pq`/`upstream_pq` set from each hop's hello. Needs the gateway owner.
- **B:** keep one-peer-per-process and run FR-10 only as an engine-level rule plus capability reports; the wire part of FR-10 stays Deferred until a relay exists.

### 3.7 Compatibility matrix
| Peer | Gateway default build | Gateway `-DRISK_V2` |
|---|---|---|
| v1 peer | as today | v1 wire; streams = those declared in the device manifest at connect (conservative: highest sensitivity wins); escalation only via the existing rekey path |
| v2 peer (bit `0x80`) | ignores the bit | v2 frames, stream-open, live escalation |

## 4. Concrete edit list (nothing done yet)
| File | Owner | Change | Size |
|---|---|---|---|
| `session-management/protocol.h` | session-mgmt | add `0x11`, `0x30`, `WIRE_CAP_STREAMS_V2`, stream-op constants (all under `#ifdef RISK_V2` or additive) | ~25 lines |
| `session-management/data_channel.h` | session-mgmt | add `dc_send_v2` / `dc_open_v2` (new functions, v1 untouched) | ~70 lines |
| `gateway.c` | gateway owner | `RISK_V2` blocks: caps frame, stream-op dispatch in the poll loop, escalation callback built on `request_rekey` + exporter binding, engine calls | ~250 lines |
| `server.c` | server owner | v2 caps reply, v2 records, answer `REKEY` with exporter binding | ~120 lines |
| `client.c` (device) | device owner | send `STREAM_OPEN` for its types (see Q1) | ~60 lines |
| root `Makefile` | build owner | one new target `gateway_v2` (`-DRISK_V2`, links `risk_v2/build/librisk_v2.a`); existing targets untouched | ~10 lines |
| `Crypto/` | crypto owner | **no change** (combiner done by caller with existing `hmac_sha256` + `kdf_derive`); optional later: a `kdf_derive_bound` helper | 0 |
| `risk_v2/` (ours) | Kareem | HNDL harness, nonce-uniqueness checker, tests T-21..T-24 | ours |

## 5. Tests planned after approval
T-21 (wear rekey leaves a classical session decryptable by the HNDL harness; escalation does not), T-22 (leaked classical key decrypts classical records, not PQ / post-escalation ones), T-23 (no `(key, nonce)` repeat across the switch, checked by recording every pair), T-24 (peer killed at each step of 3.5 -> no half-switched state), plus tampered `stream_id` rejected, record on closed stream dropped, v1 peer unaffected.

## 6. Open questions for the owner
- **Q1 (scope conflict):** the project brief lists *device-side changes* as out of scope, but IF-9 needs the device to announce its stream types. Options: (a) accept a small `client.c` change; (b) legacy devices use manifest-declared streams only (3.7), and only the Server side and a v2 test client send `STREAM_OPEN`. Which?
- **Q2:** gateway topology for FR-10 (3.6 option A or B)?
- **Q3:** pause all streams during escalation (3.5, matches today's rekey) or build Option B?
- **Q4:** keep `sig_mode` unchanged on escalation (Ed25519 certs authenticate a PQ KEM exchange; fine against a passive recorder, a known limitation until L-6) or also move to ML-DSA-65?
- **Q5:** is bit `0x80` of `supported_sig` acceptable as the feature flag?
- **Q6 (D-5):** wear rekey on a PQ session: derive only (default) or fresh exchange?

## 7. What I will do next
Nothing on the wire. Waiting for approval of this document. After approval: implement behind `RISK_V2`, only the files each owner agrees to, then the HNDL harness and T-21..T-24.
