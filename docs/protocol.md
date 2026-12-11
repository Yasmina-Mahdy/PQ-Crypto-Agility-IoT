# Protocol: handshake, sessions and streams

## The handshake and mode negotiation

The **protocol roles** are fixed even when the TCP roles are swapped (`--listen`): the Server (or device) speaks
first, and the Gateway decides the modes.

| Step | Direction | Message | What happens |
|---|---|---|---|
| 1 | Server → GW | `GATEWAY_HELLO` (0x01) | version, nonce, **supported KEM/SIG capability bits** (`WIRE_KEM_CAP_*`, `WIRE_SIG_CAP_*`, and `WIRE_CAP_STREAMS` = "I speak the stream layer") |
| 2 | GW internal | — | **risk decision** for this connection ([risk.md](risk.md)) and `negotiate_modes()` |
| 3 | GW → Server | `SERVER_HELLO` (0x02) | session id, GW nonce, **proposed KEM and SIG** |
| 4 | Server → GW | `CONFIRM_MODE` (0x03) | must repeat the proposal exactly, else abort (`GW_ERR_CONFIRM_*_MISMATCH`) |
| 5 | GW | — | modes locked |
| 6–7 | both | `KEY_EXCHANGE` (0x05) | Server sends its KEM public key; GW encapsulates (X25519 pk or ML-KEM ciphertext) |
| 8–9 | both | — | HKDF-SHA256 derives per-direction AES-256-GCM keys and IVs, bound to both nonces and both KEM contributions |
| 10–13 | both | `SIGNED_CERTIFICATE` (0x06) | each side sends its baked-in cert; the other verifies it against the baked-in CA key and the role name |
| 13b–c | both | `CERT_VERIFY` (0x09) | signature over the transcript hash: proves possession of the cert's key |
| 14–15 | both | `FINISHED` (0x07) | HMAC over the transcript: both sides saw the same handshake (capability bits included, so they cannot be stripped unnoticed) |

**Negotiation policy** (`gateway_negotiate.h`, `docs/gateway_mode_negotiation.md`): the recommended mode is
**mandatory**. The gateway proposes exactly it if the peer offered it; it never falls back to a weaker mode. If the
peer did not offer it, the session is rejected with `GW_ERR_PEER_KEM_CAP` / `GW_ERR_PEER_SIG_CAP`, and a
`MSG_ERROR` is sent first. The same policy applies at connect, at renegotiation and on both rekey directions.

**"PQ" means the ML-KEM-768 key exchange.** The signature follows it (ML-DSA-65) when the peer offers PQ
signatures, otherwise it stays Ed25519. Escalations change only the KEM, so no certificate change is needed.

**Go deeper:** `gateway.c` steps 1–15, `docs/gateway_mode_negotiation.md`, `docs/kdf_pk_binding.md`,
`docs/risk/NEGOTIATION_PROTOCOL_OVERVIEW.md`, `tests/test_gateway_negotiate.c`, `tests/test_gateway_modes.c`.

## Session management: records, rekey, renegotiation

**Record layer** (`session-management/data_channel.h`): after Finished, data travels as `MSG_ENCRYPTED_PAYLOAD`
(0x10): `[seq 8 LE][ct_len 4 LE][AES-256-GCM ciphertext + 16 B tag]`. The AEAD associated data is `[type][seq]`.
The receiver accepts only its own expected sequence number: replays, reordering and forgeries close the session.
Full duplex: either side may send at any time. The maximum plaintext is 1500 B.

**Rekey (short flow, opt 7.*):** `REKEY_REQUEST` (new modes, reason) → `REKEY_ACK` → a new key exchange and
mutual authentication (steps 6–13c) → `REKEY_DONE`. **Only the gateway starts a rekey**: a server or device changes
what it sends (opens or adjusts streams) and the gateway's risk engine decides whether that needs a rekey. A peer's
`REKEY_REQUEST` is refused with `REKEY_ACK accepted=0` and the session carries on unchanged.
Reasons used: 0x02 gateway console `/rekey`, 0x03 **risk escalation to PQ**, 0x04 **key wear**.
Records sent under the old keys before the ACK are still delivered.

**Renegotiation:** the gateway sends `HELLO_REQUEST` (0x23), the peer answers with a fresh `GATEWAY_HELLO`, and the
whole handshake runs again. The gateway picks the modes from the risk engine's committed mode, which never goes
down.

**Lifecycle:** single-peer mode runs one session at a time (`--reconnect` re-dials with backoff). `--router` runs
one session per device and up to two per server ([gateway.md](gateway.md)). Session end closes the risk engine session.

**Console** (`--console`): a typed line is sent as a record. Gateway only: `/rekey [pq|classical]`, `/renegotiate`.

**Go deeper:** `session-management/data_channel.h`, `gateway.c` (`request_rekey`, `refuse_peer_rekey`,
`request_renegotiation`, `data_loop`), `tests/test_seq_exhaustion.c`, `tests/test_session_wipe.c`.

## Data streams inside a session

A session carries **streams**. Each stream has a type (for example `ecg-waveform-stream`), and each type has its own
sensitivity. This is how one connection can mix a heartbeat (Classical is enough) with an ECG waveform (needs PQ).

**When the stream layer is on:** both ends speak it, i.e. the peer's hello carries `WIRE_CAP_STREAMS`. `server.c`
always sends it. The device session code (`session-management/device_session.c`, used by the ESP32 firmware and by
`tools/l2_device_pc.c`) sends it only after `dev_enable_streams()`: in `l2_device_pc` that is `--open-stream TYPE` /
`--open-undefined NAME:DEVICE:FIELDS:DEPT`; in the ESP32 firmware (`firmware/esp32_l2`) it is menuconfig `L2_STREAMS`
(+ `L2_STREAM_TYPES`, `L2_UNDEFINED_SPEC`). Without it the device has no stream layer and is decided from its manifest.
The ESP32 build compiles only the engine-free codec `risk/src/wire/rv2_wire_codec.c`; the risk engine stays on the gateway.
**Router device hops speak it too** ([gateway.md](gateway.md)): the record is `[stream_id][route label][payload]`.

**Wire format** (`risk/include/rv2_wire.h`), inside the encrypted record plaintext:
```
record plaintext = [stream_id 4 LE][payload]          stream_id 0 = control
OPEN   [1][id 4][initiator 1: 0 device, 1 server][type_len 1][type] ( [desc_len 2 LE][CBOR declaration] )
CLOSE  [2][id 4]      ACCEPT [3][id 4]      REFUSE [4][id 4][reason 1]
device-opened ids: top bit clear; server-opened ids: top bit set
```
Type names are `[a-z0-9-]`, 1–63 characters. Anything malformed is refused, and repeated protocol violations
close the session.

**Lifecycle of one stream** (gateway side, `rv2_wire`):
1. OPEN arrives → the engine decides ([risk.md](risk.md)).
2. The stream may already run in the session's mode → **ACCEPT**; data flows.
3. The stream needs PQ and the session is Classical → the stream is **held** (no ACCEPT, its data dropped) and the
   gateway **escalates** with a rekey to PQ (reason 0x03) → after `REKEY_DONE`, held streams get **ACCEPT**. If the
   escalation fails, the session closes.
4. Refusals: `type_undefined`, `type_withdrawn`, `type_not_in_manifest`, `type_not_allowed_for_class`,
   `wrong_initiator`, `peer_cannot_pq`, `stream_id_in_use`, `malformed`, `table_full`, `held_timeout` (5 s),
   `label_failed`, `label_unavailable`.
5. CLOSE ends a stream; the session mode stays where it is.

Limits: 32 streams per session, 4 parked "undefined" streams per session, 256 dropped records before the session is
closed.

**The "undefined" declaration** (encoder `rv2_wire_build_open_undefined`, decoder `rv2_wire_ctl_parse`): a CBOR map
(RFC 8949, a strict subset: definite lengths, shortest integers, keys in order):
`1` proposed stream name, `2` device type (text or ISO/IEEE 11073 code → `mdc:<n>`), `3` 1–8 field names,
`4` department, then three optional keys, always in this order: `5` direction (0 telemetry, 1 command), `6` kind
(0 telemetry, 1 event, 2 bulk upload, 3 configuration; absent = telemetry; it sets the data class, so a one-off type can
be enrolled as one-off), `7` retention (0 seconds, 1 days, 2 years, 3 permanent). A retention hint can only **raise**
the horizon JEV gives (horizon = max(JEV, hint), both are logged), so a device cannot lower its mode by its wording.
Text is 1–40 characters of `[A-Za-z0-9 _-/&]`; a value out of range, a repeated or out-of-order key, a non-shortest
integer, or a map size that does not match the content is malformed and the OPEN is refused.
The declaration travels only inside the authenticated, encrypted records, after Finished.

**Go deeper:** `rv2_wire.h`, `tests/risk/unit/test_wire.c`, `test_unknown_type.c`.

## Transports: TCP and layer 2

- **TCP:** `conn_dial` / `conn_listen`. The gateway normally dials out (it sits behind NAT); `--listen` reverses
  this.
- **Layer 2** (`--l2 <iface>` or `unix:OWN,PEER` for tests): raw Ethernet frames, EtherType 0x88B5, with a reliable
  ordered stream on top (`l2_stream.c`: fragmentation, retransmission, a window) and many sessions per link
  (`l2_link.c`). Raw frames need root; `unix:` sockets do not.
- Framing above both: `[type 1][length 4 LE][payload]` (`net_utils.h`).

**Go deeper:** `session-management/l2_link.h`, `l2_stream.h`, `test_l2_link.c`, `tests/test_l2_pq_messages.c`.

## Gateway mode negotiation policy

Applies to `gateway.c` (helper: `session-management/gateway_negotiate.h`).

### Policy
- The risk engine's recommendation decides the KEM and SIG mode, and **a recommended mode is
  mandatory**. The risk engine returns one 0/1 mode and has no "preferred" vs "required" notion,
  so a PQ recommendation is always treated as required.
- The Gateway proposes exactly the recommended mode if the peer offered it in its GatewayHello
  (`supported_kem` / `supported_sig`). It never proposes more than the recommendation, and never
  falls back to a weaker mode.
- If the peer did not offer the required mode, the session is **rejected**: no ServerHello is
  sent, the session is closed, and the reason is logged (peer identity, recommended modes, the
  peer's capabilities). A `MSG_ERROR {code, message}` is sent best-effort first. (A peer never
  starts a rekey: any peer `MSG_REKEY_REQUEST` is refused with `MSG_REKEY_ACK accepted=0`.)
- The peer's offered capabilities are kept for the whole session (`peer_kem_caps`,
  `peer_sig_caps`) and refreshed by each renegotiation's hello.
- It applies at every place a recommendation is applied: the initial handshake, renegotiation,
  and the Gateway's rekey (all through `negotiate_modes()` in `gateway.c`).
- The peer's `ConfirmMode` must equal the modes the Gateway proposed in its ServerHello;
  otherwise the handshake aborts before any key is derived.

### Error codes (`gw_err_t`, `gateway_negotiate.h`)
| Code | Value | Meaning |
|---|---|---|
| `GW_ERR_PEER_KEM_CAP` | -100 | peer did not offer the KEM mode the policy requires |
| `GW_ERR_PEER_SIG_CAP` | -101 | peer did not offer the SIG mode the policy requires |
| `GW_ERR_CONFIRM_KEM_MISMATCH` | -102 | ConfirmMode KEM differs from the proposal |
| `GW_ERR_CONFIRM_SIG_MISMATCH` | -103 | ConfirmMode SIG differs from the proposal |

`MSG_ERROR.code` carries the absolute value (100..103). `GW_ERR_PEER_*` also fires when classical
is recommended but the peer offers only PQ (the requested mode must always have been offered).

### Notes
- The device side is unchanged: it advertises classical only and has no handler for `MSG_ERROR`,
  so it sees the rejection as an unexpected message / closed link.
- Tests: `make test-gateway-negotiate`.
