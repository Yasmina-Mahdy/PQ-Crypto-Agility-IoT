# Negotiation protocol: what it is, what each message is for, and what risk must (not) do

> **Update 2026-11-02:** step 2 now uses the v2 engine (manifest + registry + rho), not v1 `risk_evaluate_ex2`; the stream layer is always on with peers that advertise `WIRE_CAP_STREAMS`. See `GATEWAY_INTEGRATION.md`.

**Audience:** a Claude chat/project (or teammate) that must understand the existing handshake/negotiation before touching risk.
**Written:** 2026-10-31 from the code at branch `merge/hal-into-device-pq-interop`. Sources read: `gateway.c`, `server.c`, `session-management/protocol.h`, `session-management/gateway_negotiate.h`, `docs/gateway_mode_negotiation.md`.

> ## Ground rule (read this first)
> **We are NOT changing the negotiation protocol.** No new messages, no new fields, no changed message order, no changed policy in `gw_negotiate_modes()`. The handshake, the rekey flow and the renegotiation flow stay exactly as they are (and `session-management/` belongs to another team anyway).
> **Risk is made to work with what already exists.** Risk only has to produce the *input* the protocol already consumes (a recommended KEM/SIG mode, at connect and later as an upgrade request). The protocol already knows how to apply it, reject it, or carry it out.

---

## 1. One-paragraph summary

A **Server** (or, over layer 2, a **Device** playing the server role) and a **Gateway** run a TLS-1.3-like handshake. The Server speaks first and says which algorithm families it *can* do (Classical and/or PQ). The **Gateway decides** which family to use, based on the risk engine's recommendation, and tells the Server. The Server confirms. They then do one key exchange in the chosen family, derive keys, prove who they are (CA-issued certificates + signature over the transcript), and prove they saw the same conversation (Finished HMACs). After that, data flows as AES-GCM records. Later, the Gateway can **change the mode of a live session** (Classical -> PQ) with a short *rekey* flow, or redo the whole handshake with a *renegotiation*. The recommended mode is **mandatory**: if the peer cannot do it, the session is rejected, never silently downgraded.

## 2. Roles and who decides what

| Question | Who decides | Where |
|---|---|---|
| Which algorithm families **can** this peer do? | The peer (Server/Device) | `supported_kem` / `supported_sig` bitmasks in `GatewayHello` |
| Which mode **should** this session use? | **The Gateway**, from the risk engine's recommendation | `step2_evaluate_risk` in `gateway.c` |
| Can the peer do that mode? | The Gateway, by checking the bitmasks | `gw_negotiate_modes()` |
| Does the peer accept the chosen mode? | The peer, by echoing it back (it does not choose) | `ConfirmMode` |
| Who sends first? | Server -> `GatewayHello` (even though the Gateway is the TCP *client* that dials out) | TCP roles and protocol roles are independent |

Key point: **only the Gateway runs a risk engine**, so only the Gateway ever *starts* a risk-driven mode change. The peer's job is to advertise capability and follow.

Mode values: KEM `Classical` = X25519, `PQ` = ML-KEM-768; SIG `Classical` = Ed25519, `PQ` = ML-DSA-65. Capability bits: `0x01` classical, `0x02` PQ (separate masks for KEM and SIG).

## 3. The initial handshake, message by message

Framing for every message: `[type:1][length:4 LE][payload]`. Step numbers match the comments in `gateway.c` / `server.c`.

| Step | Direction | Message (type) | Purpose |
|---|---|---|---|
| 1 | Server -> GW | `GatewayHello` (0x01): `version`, `supported_kem`, `supported_sig`, `nonce` | **Advertise capability.** Tells the Gateway which families the peer can do (the Server currently sends both bits set for KEM and SIG). Also contributes the peer's fresh nonce (freshness / replay protection of this handshake). |
| 2 | GW internal | (no message) | **The decision point.** Gateway generates the `session_id`, calls the risk engine for a recommended mode, then calls `gw_negotiate_modes()` (see section 4). If the peer didn't offer the recommended mode: send `MSG_ERROR` best-effort, close, log. This is the only place the initial mode is chosen. |
| 3 | GW -> Server | `ServerHello` (0x02): `version`, `session_id`, `proposed_kem`, `proposed_sig`, `nonce` | **Announce the decision.** Carries the chosen modes, the session id (assigned by the Gateway), and the Gateway's nonce. Both nonces now exist, so both sides can derive keys bound to this handshake. |
| 4 | Server -> GW | `ConfirmMode` (0x03): `kem_mode`, `sig_mode` | **Peer echoes the proposal.** The Gateway checks it equals what it proposed (`GW_ERR_CONFIRM_*_MISMATCH` otherwise) *before* touching any key material. This locks the mode. The peer does not get to pick a different one. |
| 5 | (GW -> Server) | none on the wire | The old "acknowledge mode locked" step was removed; locking is implicit in step 4 (`protocol.h`: "ACK removed"). The step number is kept in comments. |
| 6 | Server -> GW | `KeyExchange` (0x05): Server's KEM **public key** | **Server generates a keypair** in the agreed KEM (X25519 or ML-KEM-768) and sends the public half. |
| 7 | GW -> Server | `KeyExchange` (0x05): KEM **ciphertext** | **Gateway encapsulates** to that public key, producing the shared secret locally, and sends the ciphertext. (For X25519 the "ciphertext" is the Gateway's ephemeral public key; same field.) |
| 8 / 9 | each side internal | none | **Derive keys.** Server decapsulates, Gateway already has the secret; both run HKDF over the shared secret + both nonces + the exchanged key material, giving separate send/receive AES-256 keys and IV seeds per direction. Sequence counters reset to 0. |
| 10 | Server -> GW | `SignedCertificate` (0x06) | **Server presents its CA-issued X.509 cert** (the one matching the negotiated SIG mode). The cert is baked into the binary at enrollment; the CA is not contacted at runtime. |
| 11 | GW internal | none | **Gateway verifies** the cert against the CA public key baked into *its* binary, checks the name/validity, and extracts the Server's public key. |
| 12 | GW -> Server | `SignedCertificate` (0x06) | **Gateway presents its own cert.** |
| 13 | Server internal | none | **Server verifies** the Gateway cert the same way. |
| 13b | Server -> GW | `CertVerify` (0x09): signature | **Proof of key possession.** A cert is public and replayable; this is a signature, made with the cert's secret key, over the running **transcript hash** of everything so far (hellos, mode confirmation, key exchange, certs). Because the transcript includes fresh nonces and fresh KEM keys, a replayed cert cannot produce it. |
| 13c | GW -> Server | `CertVerify` (0x09): signature | Same, from the Gateway. Mutual authentication is now complete. |
| 14 | Server -> GW | `Finished` (0x07): HMAC | **Key confirmation + transcript agreement.** HMAC-SHA256 over the transcript hash with the derived key. Proves both sides derived the same keys and saw the same messages (detects tampering with any earlier step, including the mode negotiation). |
| 15 | GW -> Server | `Finished` (0x07): HMAC | Same, from the Gateway. Handshake done. |
| loop | both | `EncryptedPayload` (0x10): `seq_num`, `ciphertext_len`, ciphertext + 16 B GCM tag | **Data phase.** AES-256-GCM records, full duplex, either side may send at any time. |

Anything else (`0xFF MSG_ERROR`: `code` + 64 B message) is the failure channel. The device side currently has no `MSG_ERROR` handler, so a rejection looks like a closed link.

Why this order matters for risk: **the mode is fixed at steps 2-4, before any key exists.** The KEM that protects the session keys (the thing a harvest-now-decrypt-later attacker targets) is therefore chosen from information the Gateway has *at connect time*.

## 4. The negotiation policy itself (step 2), precisely

`gateway_negotiate.h`, applied via `negotiate_modes()` in `gateway.c`:

1. Input: the risk engine's **recommended** KEM and SIG mode, plus the peer's capability masks from `GatewayHello`.
2. The recommended mode is **mandatory**. The engine returns a single 0/1 (Classical/PQ); there is no "preferred vs required". In current code the SIG recommendation is just the KEM recommendation (`rec_sig = recommended_kem`).
3. If the peer offered the recommended KEM bit and SIG bit, propose **exactly** that mode. Never more than recommended, never a weaker fallback.
4. Otherwise reject: `GW_ERR_PEER_KEM_CAP` (-100) or `GW_ERR_PEER_SIG_CAP` (-101), KEM checked first. The session closes; `MSG_ERROR {code=100|101}` is sent best-effort; one log line records peer identity, recommended modes and the peer's caps.
5. Also rejects the *opposite* case: if Classical is recommended but the peer offers only PQ, it is rejected too (the requested mode must always have been offered).
6. After step 3, the peer's `ConfirmMode` must match the proposal exactly, else `GW_ERR_CONFIRM_KEM_MISMATCH` (-102) / `..SIG..` (-103) and no keys are derived.
7. Peer capabilities are remembered for the session (`peer_kem_caps`, `peer_sig_caps`) and refreshed by any renegotiation hello.

The same function is used at **every** place a mode is applied: initial handshake, renegotiation, and both rekey directions.

## 5. Changing the mode of a live session

There are two existing mechanisms. Both reuse the same pieces as the initial handshake.

### 5a. Rekey (the short one; this is the "escalation" path)

Used when the session's mode must change without redoing the whole handshake. Same TCP/L2 connection, same `session_id`.

| Step | Direction | Message | Purpose |
|---|---|---|---|
| R1 | Gateway -> peer | `RekeyRequest` (0x20): `new_kem_mode`, `new_sig_mode`, `reason` | **Ask for a mode change.** `reason` is a byte for logging/intent: `0x01` = risk escalation in the base protocol code (the Risk v2 docs use `0x03` for stream escalation; neither value changes protocol behaviour). **Only the Gateway sends it**; a peer's `RekeyRequest` is refused with `RekeyAck accepted=0` and the session carries on. |
| R2 | peer -> Gateway | `RekeyAck` (0x21): `accepted` | **Accept/refuse.** The Gateway runs `negotiate_modes()` *before* sending R1, so it never asks for a mode the peer did not offer; a peer that still cannot do it answers `accepted=0` and the session carries on unchanged. |
| R3 | both | (internal) `session_rekey` | Switch the session's KEM/SIG mode. |
| R4 | Server -> GW | `KeyExchange` (public key) | Same as steps 6-7: a **fresh** key exchange in the *new* mode (a real new ML-KEM exchange when going to PQ). |
| R5 | GW -> Server | `KeyExchange` (ciphertext) | |
| R6 | both | (internal) derive keys | New AES keys/IVs; sequence counters reset to 0. |
| R7 | both | `SignedCertificate` + `CertVerify`, both ways | **Re-authenticate** in the new SIG mode (certs and keys of the new mode are used, so a Classical->PQ rekey switches to the PQ cert). |
| R8 | Server -> GW | `RekeyDone` (0x22): `active` | **New keys are live.** No `Finished` in this flow; confirmation is `RekeyDone` + certificates/CertVerify. |

While waiting for `RekeyAck`, data records sealed under the *old* keys may still arrive; they are delivered normally. After the ACK, no data flows until the new keys are up. A peer never starts a rekey, so a peer `RekeyRequest` that arrives while the Gateway's own rekey or renegotiation is in progress is a protocol error and closes the session.

After a successful rekey the Gateway calls `risk_notify_rekeyed(session_id)`.

### 5b. Renegotiation (the long one)

`HelloRequest` (0x23, no payload), Gateway -> Server: "please start a handshake". The Server answers with a fresh `GatewayHello` and the **entire** handshake (steps 1-15) runs again over the live connection: new nonces, new modes picked by the Gateway from the engine's *current* score for that session, new keys, mutual auth, Finished. If no risk score exists, the current modes are kept. Old keys stay active until step 3 of the new handshake.

### Direction of change

The protocol itself does not forbid a rekey to a lower mode. "Mode only ever goes up" is a **policy of the risk engine** (it never requests a downgrade), not something the wire protocol enforces.

## 6. What risk plugs into (the only two inputs the protocol needs)

Risk does not appear on the wire at all. The protocol consumes exactly two things from the risk side:

| Input | Consumed at | Form |
|---|---|---|
| **Initial recommended mode** | Step 2 (and step 2 of a renegotiation) | A single Classical/PQ value per session (KEM; SIG follows it). |
| **"Upgrade this session to mode X now"** | Rekey R1 (or a `HelloRequest`) | A target mode, initiated by the Gateway only. |

Everything else (capability bits, `ServerHello`, `ConfirmMode`, key exchange, certs, Finished, rejection) is the existing protocol doing its normal job once it has that mode.

For Risk v2 this means:

- **Do not add a message or a field for risk.** The Risk v2 stream layer (OPEN/CLOSE/ACCEPT/REFUSE on stream 0) lives *inside* the already-encrypted `EncryptedPayload` records as the first 4 bytes of plaintext; the frame, nonces, AD, keys and handshake are untouched.
- **Decision timing is Risk's problem, not the protocol's.** The v2 engine decides at stream open (and on calendar tick / policy reload). When it says "this session must be PQ", the Gateway turns that into a normal `RekeyRequest` to PQ. Starting a session already PQ goes through the normal step-2 mode (`start_pq` / streams declared at session open), not a new message.
- **"Peer cannot do PQ" is already handled.** `negotiate_modes()` rejects it (initial) or refuses the rekey (live). Risk v2 maps this to "refuse the stream with an alert; never carry it in Classical", which is consistent with the existing "mandatory, no downgrade" policy.
- **One mode per session per hop.** The protocol has no per-stream cryptography: the session mode is one value, so the engine's session mode is the max over its streams, and a PQ stream forces the whole session (that hop) to PQ.
- **Two hops are two independent protocol runs.** Device<->Gateway and Gateway<->Server each run this whole protocol with their own keys and modes. Risk must make both hops PQ before a PQ stream's data is forwarded.

## 7. Things that are easy to get wrong

1. **Risk does not "negotiate".** Negotiation = capability check + mandatory mode + echo. There is no bargaining, scoring exchange or fallback between the two sides.
2. **The peer never chooses the mode.** It only advertises what it supports and confirms what the Gateway picked.
3. **The decision happens before any key exists** (step 2). It cannot depend on anything learned after the key exchange within the initial handshake.
4. **A rekey is a fresh key exchange**, not a re-derivation: R4-R6 generate a new KEM exchange in the new mode.
5. **`reason` in `RekeyRequest` carries no logic** in the base code; do not build behaviour on it.
6. **Server/peer does not run risk and never starts a rekey.** `server.c` / `device_session.c` only answer the Gateway's request; what a peer can influence is the streams it opens, which the Gateway's risk engine turns into a rekey when needed.
7. **Authentication and confidentiality are separate.** Signature mode (certs, CertVerify) follows the same Classical/PQ switch in the current code (`rec_sig = rec_kem`), but the HNDL argument that justifies PQ in risk concerns the **KEM** (confidentiality).

## 8. Open questions / discrepancies I noticed while reading (not verified by running anything)

- `docs/gateway_mode_negotiation.md` says "the device side advertises classical only", while `server.c` `step1_send_gateway_hello` advertises **both** Classical and PQ. The doc may be stale for the server role, or it may describe the ESP32 firmware; check the firmware before relying on either statement.
- In the code I read, step 2 still calls the v1 `risk_evaluate_ex2` for the initial recommendation. How the v2 engine feeds the initial mode in the `RISK_V2` build (via `start_pq` / declared streams at `rv2_open_session`) comes from the Risk v2 docs, and I did not trace it in `gateway.c`.
- `RekeyRequest.reason` values (`0x01` base code vs `0x03` in the Risk v2 documents) differ between sources; neither affects behaviour.
- Nothing here was compiled or run; this is a read-through of the code and headers.
