# PQ Crypto-Agility IoT Gateway — Project Handbook

Everything needed to understand, run and evaluate the system end to end, in one place. Each section ends with
**"Go deeper"** pointers to the detailed documents and the code. State as of 2026-11-02, branch
`hybrid-risk-archtitecture`.

## Contents
1. [The system in one page](#1-the-system-in-one-page)
2. [Repository map](#2-repository-map)
3. [Trust and identities (PKI, enrolment)](#3-trust-and-identities-pki-enrolment)
4. [The handshake and mode negotiation](#4-the-handshake-and-mode-negotiation)
5. [Session management: records, rekey, renegotiation](#5-session-management-records-rekey-renegotiation)
6. [Data streams inside a session](#6-data-streams-inside-a-session)
7. [The risk engine (hybrid model)](#7-the-risk-engine-hybrid-model)
8. [JEV: labelling streams the registry does not know](#8-jev-labelling-streams-the-registry-does-not-know)
9. [How risk drives negotiation, end to end](#9-how-risk-drives-negotiation-end-to-end)
10. [Router mode: many devices, many servers](#10-router-mode-many-devices-many-servers)
11. [Transports: TCP and layer 2](#11-transports-tcp-and-layer-2)
12. [Cryptography](#12-cryptography)
13. [Hardware: KR260 FPGA (AES-GCM, Keccak) and ESP32 devices](#13-hardware-kr260-fpga-aes-gcm-keccak-and-esp32-devices)
14. [Building](#14-building)
15. [Running the PoC (demo scripts)](#15-running-the-poc-demo-scripts)
16. [Testing: what exists, what was run](#16-testing-what-exists-what-was-run)
17. [Evaluation: what is measured, where results live](#17-evaluation-what-is-measured-where-results-live)
18. [Known limits and open decisions](#18-known-limits-and-open-decisions)
19. [Glossary](#19-glossary)
20. [End-to-end setup guide: what runs where, in what order](#20-end-to-end-setup-guide-what-runs-where-in-what-order)

---

## 1. The system in one page

A **gateway** (AMD Kria KR260) sits between IoT medical **devices** (ESP32, over Wi-Fi layer 2) and **servers**
(over TCP). Every hop is a mutually authenticated, encrypted session. For each session the gateway chooses the key
exchange: **Classical** (X25519) or **post-quantum** (ML-KEM-768). The choice depends on how sensitive the data is
and how long it must stay secret against an attacker who records traffic now and decrypts it later with a quantum
computer ("harvest now, decrypt later").

```
 devices (ESP32)  ══ layer 2 / Wi-Fi ══  GATEWAY (KR260: ARM + FPGA)  ══ TCP ══  servers
                                          │
                                          ├─ handshake + negotiation   (gateway.c, session-management/)
                                          ├─ risk engine v2            (risk_v2/: registry + rho, per stream)
                                          ├─ JEV labeller (GPU PC)     (tools/risk_v2/jev/, only for "undefined" streams)
                                          └─ crypto via HAL            (Crypto/, hal/, hal_keccak/: FPGA or software)
```

**The rule of the risk model:** *JEV classifies the data; the registry and rho decide the mode.* A known stream
type is looked up in the **registry** (its horizon, reversibility and aggregation), and **rho** (the probability
that a quantum computer arrives within the data's secrecy horizon, divided by a tolerance) decides: rho ≥ 1 → PQ.
The session runs at the highest mode of its streams and never goes down. A stream the registry does not know is
opened as the reserved type **`undefined`** with a short description; JEV labels it, the entry is added to the
registry, and rho decides as for any other stream.

```
Device opens a stream ──registered──> look up registry labels ──> compute rho ──rho≥1──> escalate session to PQ (live rekey)
        │                                                       ▲              └rho<1──> stay Classical
        └─"undefined"─> JEV reasons and labels ──validated──> add entry to registry
                                    └─JEV down──> --jev-down queue: refuse the stream, queue the labelling job (default)
                                                  --jev-down pq:    PQ for now (PQ-required until JEV is back), job queued
                                                  --jev-down hold:  hold the stream (no data), retry until JEV answers
```

---

## 2. Repository map

| Path | What |
|---|---|
| `gateway.c` | The gateway: single-peer mode (one server over TCP, or one device over L2) and **router mode** (many devices + many servers). Handshake steps, negotiation, data loop, rekey/renegotiation, risk v2 integration. |
| `server.c` | The server role (TCP), or the **device role** with `--l2`. Speaks the stream layer. Router mode with `--router`. |
| `client.c`, `client_console.*` | wolfCrypt-only client (trust and enrolment console). |
| `session-management/` | `protocol.h` (wire messages), `data_channel.h` (record layer), `gateway_negotiate.h` (mode policy), `l2_link`/`l2_stream` (layer 2), `device_session.c` (the ESP32 handshake), `route.h` (router labels), `idle_timeout.h`, `outbox.h`. |
| `Crypto/` | `crypto_api.h`: KEM, KDF, AEAD, signatures for both modes (libsodium + liboqs; `crypto_api_wolf.c` for the device). |
| `hal/` | AES-GCM HAL: software, FPGA AXI-Lite and FPGA DMA backends; `fpga_personality` switches bitstreams. |
| `hal_keccak/` | Keccak (SHA-3/SHAKE) on the FPGA, plugged into liboqs. |
| `trust/`, `ca/` | Build-time trust anchors, certificate verification, CSR, CA tool (`ca_tool`), enrolment server. |
| `risk_v2/` | The risk engine: portable C11 core, registry/manifest, session engine, stream layer (`rv2_wire`), relay logic, JEV adapter (`rv2_label`). |
| `tools/risk_v2/jev/` | JEV tooling: `enroll_type.py`, mapping, mock server, evaluation experiments E1–E8, test sets, results. |
| `tests/`, `tests/risk_v2/` | Unit, integration and e2e tests. |
| `scripts/` | End-to-end test scripts, ESP32 helpers, FPGA swap script. |
| `esp32/`, `firmware/esp32_l2/`, `wolfcrypt_min/` | Device firmware (ESP-IDF) and its minimal wolfCrypt. |
| `docs/` | All documentation (index: `docs/README.md`). The retired v1 risk engine is in git history (tag `risk-v1-archive`). |

---

## 3. Trust and identities (PKI, enrolment)

- Each node (gateway, server, device) has **two key pairs and two CA-issued certificates**: Classical (Ed25519)
  and PQ (ML-DSA-65). The certificate in use follows the negotiated signature mode.
- The **CA public key and the node's own certificate are compiled in** (`trust/generated/`, written by
  `ca_tool embed`). The secret key is a 0600 file under `$PQ_PKI_DIR` (default `./pki`). The running gateway holds
  no CA key and issues nothing.
- **Names are roles and addresses:** `Gateway-Node-01` / `gateway-*`, `Server-Node-01` / `server-*`,
  `Client-Node-01` / `device-*` (`trust/include/trust_anchor.h`). A peer whose certificate does not carry an
  allowed name for its role is rejected.
- **Enrolment:** `ca_tool keygen` → CSR → a human approves with `ca_tool sign` → `ca_tool embed`. For demos,
  `make pki-demo` auto-approves. Self-enrolling builds (`server_store`, `client_store`, ESP32) fetch their
  certificate over the network (`ca/tools/enroll_server.py`).
- PQ certificates need OpenSSL ≥ 3.5 or the oqs-provider (`make deps-oqsprovider`).

**Go deeper:** `README.md` ("Trust"), `trust/include/*.h`, `ca/tools/ca_tool.c`, `scripts/test_trust.sh`, `scripts/test_enroll.sh`.

---

## 4. The handshake and mode negotiation

The **protocol roles** are fixed even when the TCP roles are swapped (`--listen`): the Server (or device) speaks
first, and the Gateway decides the modes.

| Step | Direction | Message | What happens |
|---|---|---|---|
| 1 | Server → GW | `GATEWAY_HELLO` (0x01) | version, nonce, **supported KEM/SIG capability bits** (`WIRE_KEM_CAP_*`, `WIRE_SIG_CAP_*`, and `WIRE_CAP_STREAMS` = "I speak the stream layer") |
| 2 | GW internal | — | **risk decision** for this connection (section 9) and `negotiate_modes()` |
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
`docs/risk_v2/NEGOTIATION_PROTOCOL_OVERVIEW.md`, `tests/test_gateway_negotiate.c`, `tests/test_gateway_modes.c`.

---

## 5. Session management: records, rekey, renegotiation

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

**Lifecycle:** single-peer mode runs one session at a time (`--reconnect` re-dials with backoff). Router mode runs
one session per device and up to two per server (section 10). Session end closes the risk engine session.

**Console** (`--console`): a typed line is sent as a record. Gateway only: `/rekey [pq|classical]`, `/renegotiate`.

**Go deeper:** `session-management/data_channel.h`, `gateway.c` (`request_rekey`, `refuse_peer_rekey`,
`request_renegotiation`, `data_loop`), `tests/test_seq_exhaustion.c`, `tests/test_session_wipe.c`.

---

## 6. Data streams inside a session

A session carries **streams**. Each stream has a type (for example `ecg-waveform-stream`), and each type has its own
sensitivity. This is how one connection can mix a heartbeat (Classical is enough) with an ECG waveform (needs PQ).

**When the stream layer is on:** both ends speak it, i.e. the peer's hello carries `WIRE_CAP_STREAMS`. `server.c`
always sends it. The device session code (`session-management/device_session.c`, used by the ESP32 firmware and by
`tools/l2_device_pc.c`) sends it only after `dev_enable_streams()`: in `l2_device_pc` that is `--open-stream TYPE` /
`--open-undefined NAME:DEVICE:FIELDS:DEPT`; in the ESP32 firmware (`firmware/esp32_l2`) it is menuconfig `L2_STREAMS`
(+ `L2_STREAM_TYPES`, `L2_UNDEFINED_SPEC`). Without it the device has no stream layer and is decided from its manifest.
The ESP32 build compiles only the engine-free codec `risk_v2/src/wire/rv2_wire_codec.c`; the risk engine stays on the gateway.
**Router device hops speak it too** (section 10): the record is `[stream_id][route label][payload]`.

**Wire format** (`risk_v2/include/rv2_wire.h`), inside the encrypted record plaintext:
```
record plaintext = [stream_id 4 LE][payload]          stream_id 0 = control
OPEN   [1][id 4][initiator 1: 0 device, 1 server][type_len 1][type] ( [desc_len 2 LE][CBOR declaration] )
CLOSE  [2][id 4]      ACCEPT [3][id 4]      REFUSE [4][id 4][reason 1]
device-opened ids: top bit clear; server-opened ids: top bit set
```
Type names are `[a-z0-9-]`, 1–63 characters. Anything malformed is refused, and repeated protocol violations
close the session.

**Lifecycle of one stream** (gateway side, `rv2_wire`):
1. OPEN arrives → the engine decides (section 7).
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

**Go deeper:** `rv2_wire.h`, `docs/risk_v2/PROTOCOL_5A.md`, `docs/risk_v2/DECISIONS.md` ("Stream declaration
encoder/decoder"), `tests/risk_v2/unit/test_wire.c`, `test_unknown_type.c`.

---

## 7. The risk engine (hybrid model)

**Inputs per stream type** (registry `risk_v2/config/registry/medical_catalogue.json`, 32 types):
`horizon` (ephemeral / short-term / long-term / permanent), `reversibility` (recoverable / partial /
irreversible), `aggregation` (one-off / recurring), plus `allowed_classes`, `initiator`, `status` and the
approval fields.

**The decision** (`risk_v2/src/core`):
```
tier = f(reversibility, aggregation)          low / moderate / high
L    = horizon_years[horizon] + y             secrecy horizon + migration time
P_Q  = (F(now+L) − F(now)) / (1 − F(now))     probability a quantum computer arrives within L (F = arrival curve)
rho  = P_Q / q[tier]                          q = tolerated probability for the tier
PQ  iff  rho ≥ 1                              (saturation: when F(now) ≥ 0.99, P_Q = F(now+L))
```
All numbers live in `risk_v2/config/policy.json`: curve, horizons, `y`, `q`, wear limits and tick. **Every value is
a PLACEHOLDER until the data owner signs it off.** Optional policy fields (defaults keep every existing result):
- `tier_rule` — `{recoverable|partial|irreversible: {one-off|recurring: low|moderate|high}}`, all 6 cells. Absent = the
  built-in rule (the higher of the two single-axis tiers). Incomplete or invalid tables are refused at load.
- `wear_rekey_fresh_exchange` — **reserved, not implemented**: every wear rekey runs a full fresh key exchange (the
  `true` behaviour). A derive-only key update (HKDF, no new KEM) needs a protocol change on the gateway, `server.c`,
  `device_session.c` and the ESP32 firmware at once, so it is left for a decision; the field is parsed and carried only.

**Policy checks at load** (`rv2_policy_load`, and the engine when it starts or reloads): the loader *warns* when the last
curve point is below `saturation_threshold` (saturation could never trigger; the shipped policy does, F(50) = 0.9855 < 0.99);
the engine *refuses* a policy whose curve ends more than 1 year before `now + longest horizon + y` (the far end would
silently use a flat tail; on reload the old policy stays). A decision made past the curve's last point logs `clamped=1`.
Named constants (not policy): `RV2_DAYS_PER_YEAR` 365.25, `RV2_SECONDS_PER_DAY` 86400, the default wear limits 2^32 bytes /
2^20 records / 0.9, and the wire limits in `rv2_wire.h`. Gateway literals are now options: `--max-pending N`,
`--bg-slots N`, `--jev-timeout`, `--jev-retry` (see section 20).

**Engine rules** (`risk_v2/include/rv2_engine.h`):
- Session mode = the highest mode of its streams; it **never goes down** (not on CLOSE, not on reload).
- Exactly one escalation runs per session; other PQ streams wait for it.
- If the engine cannot decide (no policy or registry loaded), every stream is PQ-required.
- If a hop cannot do PQ, a PQ stream is refused, never downgraded.
- **Manifests:** a signed list of the stream types a device may open, plus its device class. Signature (Ed25519
  issuer key) and expiry are checked; the gateway binds it to the authenticated certificate **by name**
  (`device_id` = the certificate's name). Device-opened streams must be in the manifest (except `undefined`
  streams, section 8).
- **Re-evaluation:** a calendar tick and registry/policy reloads can raise modes. The tick period is
  `min(60 s, policy calendar_tick_hours)` (the field is used: a short value makes re-evaluation faster). Reloads: `SIGHUP`
  (reloads the policy file) and the console `/reload [REGISTRY [POLICY]]` (single-peer; router: `/reload REGISTRY [POLICY]`).
  Validation comes first: a bad file is rejected and the old policy and registry stay. Tick, reload and enrolment all send
  their escalation events through **one** gateway path (`rv2_gw_events`), so no event is dropped and a session escalates once.
  `--now YYYY-MM-DD` fixes the engine clock (tests and demos; logged loudly at start).
- **Key wear:** bytes and records per key are counted in **both directions** by the gateway only (single-peer sessions
  and router device hops; router server hops are not counted). At the policy limit the gateway rekeys in the same mode
  (fresh exchange, reason 0x04). This never changes the mode. There is no key age limit: a policy naming
  `wear.key_age_seconds` is refused as an unknown field.
- **Decision log:** every decision is logged with all intermediate values (`[RV2] ev=... rho=... mode=...`). The
  engine never logs key material.

**Go deeper:** `docs/risk_v2/ONBOARDING_RISK_MODEL.md` (from zero), `REQUIREMENTS.md`, `STATUS.md`,
`DECISIONS.md`, `risk_v2/README.md`, tools `rv2_explain`, `rv2_registry_report`, `rv2_replay`.

---

## 8. JEV: labelling streams the registry does not know

**JEV** is the Open-Jev-9B model (Qwen3.5-9B with a LoRA adapter and a decision head) served on the GPU PC
(`JEV_URL`, default `http://127.0.0.1:8791/v1/systemone`). It never decides a mode; it only answers questions about
the data. Those answers are mapped to registry labels.

**Flow** (gateway `rv2_gw_labels` → adapter `rv2_label` → `tools/risk_v2/jev/enroll_type.py`):
1. A device opens `undefined` with a declaration proposing a name. If the registry already has that name, rho
   decides at once and JEV is not called.
2. Otherwise the stream is **parked** (no ACCEPT, no data) and a job runs `enroll_type.py` as a child process
   (argv only, no shell; one job at a time, each built on the latest applied registry).
3. `enroll_type.py`: sanitised description → JEV (question set v2.1: data kind plus six yes/no questions) →
   `mapping.py` (version `map-1`) → a complete registry entry (`approved_by: JEV ...`, a rationale) → validated by
   the Python mirror **and** the real C loader → a **new** registry file. Existing entries are never edited.
   Answers are cached.
4. The gateway reloads the registry (`rv2_reload`), and **rho decides** the stream like any other (accept, or
   escalate then accept). Escalation events the reload raises go through the same path as a tick.

**What JEV is told (P1-4):** the declaration is forwarded as sent: `--direction telemetry|command` (key 5; part of the
**label cache key** with device, type, sorted fields, department, question-set and model, and it adds a sentence to the
description), `--retention-hint seconds|days|years|permanent` (key 7; raise-only), and the data class from key 6. A command
type is enrolled with initiator `either` (both ends may open it); telemetry or no direction is device-initiated.

**Restarts and numbering (P0-2):** new registries are `registry-N.json` in `--jev-work`, created with `O_EXCL` (never
overwritten; a collision refuses the stream `label_failed`). At start the gateway runs the **newest valid** `registry-N.json`
that still holds every base-catalogue entry unchanged (a file that edits one is treated as a hand edit and the gateway
refuses to start); `--registry FILE` still wins. Numbering continues after the highest file present.

**Enrolled types by name (P1-3, `enrolled_for`):** when JEV enrolls a type for a device, `(device, type)` is recorded and
saved next to the registry it came with (`registry-N.enrolled_for.json`; for the base catalogue `registry-0.enrolled_for.json`
in the work directory). A later **named** OPEN of that type by that device is admitted as if it were in the manifest; one
`ev=admitted ... admitted=enrolled_for` line per session and type, no alert per use. The gateway holds no signing key: the
manifest stays the device's signed permission list, and a person re-signs it **offline** to make the permission permanent
(`enroll_type.py --sign-manifest ... --sk ISSUER.sk`, which writes a new signed manifest next to the registry; `--audit`
re-labels every catalogue entry against JEV and writes a report without touching any registry).

**Background job slots:** when JEV is down (`queue` / `pq`), the labelling job outlives its stream in one of `--bg-slots`
(default 8) slots and is retried every `--jev-retry` s until JEV answers; the registry then learns the type.

**Exit codes → gateway action:** 0 written / 5 already exists → ready; **3 JEV unavailable, a timeout or a failure
to start → JEV down (see below)**; 2 bad input, 4 H-strict stop, 6 invalid JEV output → the stream is refused
(`label_failed`).

**JEV down** (`--jev-down`):
| Policy | Stream | Labelling job |
|---|---|---|
| `queue` (default) | refused now (`label_unavailable`) | stays queued, retried every `--jev-retry` s; once JEV answers the type enters the registry, and the device's next OPEN is decided by rho |
| `pq` | **PQ for now**: PQ-required (escalates the session), accepted | stays queued; registry updated when JEV is back (the mode never goes down) |
| `hold` | parked, no data | retried until JEV answers, then rho decides this same stream |

**Go deeper:** `docs/risk_v2/PHASE_7_PROPOSAL.md`, `docs/risk_v2/design/JEV_ONBOARDING.md`,
`tools/risk_v2/jev/RUN_TOMORROW.md` (how to run against the real model), `S4_ATTACK_TREE.md` (attacks on this path).

---

## 9. How risk drives negotiation, end to end

| Peer | Step 2 (before the handshake) | After authentication | Data phase |
|---|---|---|---|
| speaks the stream layer, `--manifest` given | engine session opened from the manifest; mode = highest of the **declared** streams (CLI positional types), else Classical | manifest bound to the certificate name | every OPEN decided; PQ streams escalate live |
| no stream layer (device firmware), `--manifest` given | mode = highest over **every type in its manifest** (it may send any of them) | bound | records flow at that mode; tick/reload may escalate |
| identity unknown before auth (`--manifest-dir`, router), peer **without** the stream layer | the last decision for that L2 address, else PQ if offered | manifest `<name>.json` loaded, bound, decided; **escalated before any of its data is read** if needed | as above |
| identity unknown before auth (`--manifest-dir`, router), peer **with** the stream layer | Classical (each stream decides) | manifest bound; session opened with no declared streams | every OPEN decided for **this device's session only**; escalation rekeys only that hop |
| fixed (`--device-mode`, router server connections) | the fixed modes | no engine session | — |
| no / bad / foreign manifest | — | **refused (fail closed)** | — |
| PQ needed, peer did not offer PQ | refused with `GW_ERR_PEER_KEM_CAP` (`MSG_ERROR` to the peer) | | |

**Go deeper:** `docs/risk_v2/GATEWAY_INTEGRATION.md`, `gateway.c` (`step2_evaluate_risk`, `rv2_gw_open`,
`rv2_gw_attach`, `rv2_gw_step`).

---

## 10. Router mode: many devices, many servers

`gateway --router --l2 <iface> --servers FILE`: devices connect over layer 2 (one session each); servers are
reached over TCP with **at most one Classical and one PQ connection per server**, opened when first needed.
Messages carry a routing label inside the encryption (`route.h`): the sender writes "to: server-a", and the gateway
rewrites it to "from: device-01" (the name the certificate proved, plus how the sender's hop was protected) and
re-encrypts on the destination's session.

- **PQ data never travels over a Classical connection**; Classical data uses the PQ connection when it is up.
- Idle timeouts adapt: they start at 120 s × the PQ/Classical handshake cost ratio for PQ, double when closed too
  early, halve when idle repeatedly, and stay within 10 s – 30 min. Keep-alives do not count as use.
- Offline devices: messages are queued (TTL), and the gateway finds the device through the AP's station list.
- **Risk (P1-1):** a device hop is decided from `--manifest-dir` (section 9) or fixed by `--device-mode`. A device that
  offers the stream layer gets **per-stream decisions on its own hop**: records are `[stream_id][route label][payload]`
  (stream outermost); each OPEN is decided by rho for that device's session; escalation rekeys only that hop; wear counts
  both directions on every hop. Replies from a server ride on the device's first open stream (messages wait queued until
  one is open). JEV labelling works per device: one shared, locked JEV queue, tickets carry the session, each device
  thread collects its own result. A device without the stream layer keeps the manifest rule. Server connections never
  use the stream layer.
- **Why `rv2_relay` (RELAY-1) is not joined:** the server hop keeps its rule "PQ data never travels over a Classical
  connection". A device hop is PQ as soon as any of its streams needs PQ, and everything it sends then goes over the PQ
  server connection, so no PQ stream's record is ever on a Classical connection (a Classical stream on a PQ hop is
  over-protected, never under-protected). A per-stream split of the server connections would only save bytes.
- **Hardware:** `--aes-hw` / `--aes-sw` (records on the AES-GCM accelerator / in software) and `--fpga-swap` (switch
  AES ↔ Keccak bitstreams); router and single-peer mode take the same flags. With the combined design (state file
  `combined`, `PQ_BOARD=kr260_combined` or `pynqz2`) AES-GCM is on the hardware **by default**; `--aes-sw` turns it off.

**Go deeper:** `README.md` ("Router Mode"), `session-management/route.h`, `idle_timeout.h`, `scripts/test_router_e2e.sh`, `test_router_load.sh`, **`scripts/test_router_streams.sh`** (`make test-router-streams`: 4 devices, per-stream decisions, JEV behind the router), **`scripts/sim_fleet.sh`** (`make sim-fleet`, `make test-fleet`).

---

## 11. Transports: TCP and layer 2

- **TCP:** `conn_dial` / `conn_listen`. The gateway normally dials out (it sits behind NAT); `--listen` reverses
  this.
- **Layer 2** (`--l2 <iface>` or `unix:OWN,PEER` for tests): raw Ethernet frames, EtherType 0x88B5, with a reliable
  ordered stream on top (`l2_stream.c`: fragmentation, retransmission, a window) and many sessions per link
  (`l2_link.c`). Raw frames need root; `unix:` sockets do not.
- Framing above both: `[type 1][length 4 LE][payload]` (`net_utils.h`).

**Go deeper:** `session-management/l2_link.h`, `l2_stream.h`, `test_l2_link.c`, `tests/test_l2_pq_messages.c`.

---

## 12. Cryptography

| Purpose | Classical | PQ | Library |
|---|---|---|---|
| Key exchange | X25519 | ML-KEM-768 (Kyber) | libsodium / liboqs (device: wolfCrypt) |
| Signatures (certs, CertVerify) | Ed25519 | ML-DSA-65 (Dilithium) | libsodium / liboqs |
| Key derivation | HKDF-SHA256, per direction; info = label ‖ nonce_gw ‖ nonce_peer ‖ pk_gateway ‖ pk_peer | same | libsodium |
| Records | AES-256-GCM | same | HAL: software (libsodium) or FPGA |
| Transcript | SHA-256 hash; HMAC in Finished | same | libsodium |

**Go deeper:** `Crypto/include/crypto_api.h`, `docs/kdf_pk_binding.md`, `tests/test_kdf_kat*.c`, `tests/pq_interop/`.

---

## 13. Hardware: KR260 FPGA (AES-GCM, Keccak) and ESP32 devices

**AES-GCM accelerator** (`hal/`): three backends behind one HAL: software (OpenSSL EVP in the baseline builds, libsodium
only without OpenSSL), FPGA **AXI-Lite**, and FPGA
**DMA** (for larger records; the measured threshold is in `hal.c`). Every call falls back to software if the
hardware is missing, fails, or is detached. The hardware is attached only after a known-answer self-test against
the software result (`hal_aes_gcm_hw_probe`).

**Keccak accelerator** (`hal_keccak/`): SHA-3/SHAKE for ML-KEM and ML-DSA, installed into liboqs at gateway start
(`USE_KECCAK_HW`, on by default; `make KECCAK_HW=0` builds software only). Software fallback with automatic retry.
The handshake timing line reports the backend used (`keccak backend=FPGA|software`).

**One FPGA, two designs** (`hal/fpga_personality.h`): the AES-GCM and Keccak bitstreams cannot be loaded at the
same time. Policy: AES-GCM is the default; while PQ handshakes or rekeys are pending (`fpga_pq_begin`), switch to
Keccak; switch back after a `grace` period; keep at least a `dwell` time between switches. Loader:
`scripts/fpga_swap.sh aes|keccak`; state file `hal/fpga_state.h`.

**Combined bitstream** (`PQ_BOARD=pynqz2` or `kr260_combined`, state `combined`): both engines are in the PL at once, so the gateway attaches both and does not switch;
`--fpga-swap` is refused on a combined board. See `docs/fpga_swap_board_hang.md` ("Combined bitstream").
AES-GCM records go to the hardware **by default** here (Keccak always did); `--aes-sw` keeps them in software for "FPGA off" runs, `--aes-hw`
still forces the hardware on (any design). No state file, a single design or a non-combined preset: software unless `--aes-hw`, as before.
The gateway prints one start-up line with the choice and why, e.g.
`AES-GCM backend: hardware (default with the combined design: state file "combined", preset kr260_combined; --aes-sw turns it off)`.
At exit (also on SIGTERM / Ctrl-C) it prints the crypto-path statistics, the same box as the console's `/stats`: AES FPGA vs software
calls and why software (below cut-off, busy, lock held elsewhere, failed), the same for Keccak, both queues, `mp_fallbacks` and the
lifetime-lock owner line.

**Board bring-up:** `docs/BOARD_BRINGUP.md` (AES-GCM, two stages: AXI-Lite then DMA), `hal_keccak/QUICKSTART.md`
and `KECCAK_BRINGUP.md`, `docs/board_reload.md`. Evidence: `docs/hw_runs/` (raw logs, see its `README.md` and
`MANIFEST.txt`), `docs/aes_gcm_*results*.txt`.

**ESP32 devices:** `esp32/` (ESP-IDF; `device_session.c` + `crypto_api_wolf.c` + minimal wolfCrypt; secure boot
profiles); PQ KEM/SIG builds with `DEVICE_PQ_KEM` / `DEVICE_PQ_SIG`. Bring-up and gateway commands:
`docs/esp32_pq_bringup.md`. PC stand-in for a device: `tools/l2_device_pc.c`. The firmware's stream layer (WIRE-6) is
off by default (menuconfig `L2_STREAMS`): without it a device is decided from its manifest (section 9), with it each stream is
decided when it opens (section 6). Verified on a PC, not yet on an ESP32 (section 18).

---

## 14. Building

Prerequisites: `build-essential cmake ninja-build autoconf automake libtool`; liboqs and libsodium from `extern/`
(`make deps-liboqs deps-libsodium`); PQ certificates need `make deps-oqsprovider` on OpenSSL < 3.5; device and
router tests need `make deps-wolfssl`.

```bash
make pki-demo                                 # demo PKI (auto-approved) -> pki/, trust/generated/
make server gateway rv2_manifest_tool ca_tool # nodes + manifest signer
make KECCAK_HW=0 gateway                      # software-only Keccak (PC without the FPGA)
make -C risk_v2                               # the risk library and its tools
```
On a Windows checkout use WSL with an LF copy (`tools/risk_v2/wsl_run_all.sh` explains why).

---

## 15. Running the PoC (demo scripts)

**A. Manifests (once):**
```bash
./rv2_manifest_tool keygen rv2/issuer
sh scripts/rv2_test_manifest.sh rv2 Server-Node-01 cloud-server '"device-heartbeat"'
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"device-heartbeat", "patient-vitals-numerics"'
```

**B. Gateway ↔ server over TCP (server-opened stream, decided by registry + rho):**
```bash
./server 9000 --open-stream firmware-image-download
./gateway 127.0.0.1 9000 --manifest rv2/Server-Node-01.json --manifest-issuer-pk rv2/issuer.pk
```

**C. A device with both decision paths (registered stream + "undefined" stream through JEV)**, device role = `server.c`
built with the device's trust (see `scripts/test_risk_e2e.sh`, "building"):
```bash
export JEV_URL=http://<gpu-pc>:8791/v1/systemone        # or the mock: python3 tools/risk_v2/jev/mock_jev_server.py --port 8792
sudo ./gateway --l2 <iface> --manifest rv2/Client-Node-01.json --manifest-issuer-pk rv2/issuer.pk [--jev-down queue|pq|hold]
sudo ./device  --l2 <iface> --open-stream device-heartbeat \
                            --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
What the gateway log shows: `Risk engine recommends KEM=Classical` → `STREAM_ACCEPT id=1` (heartbeat: rho < 1) →
`stream 2 ("undefined", proposed ...) -> JEV` → `labelled, registry updated — rho decides` → `a stream needs PQ —
escalating` → `New session keys active` → `STREAM_ACCEPT id=2`.
To show JEV down: stop the JEV server before opening the stream.

**D. Real ESP32 device** (manifest decision, no stream layer): `docs/esp32_pq_bringup.md`, section 3.

**E. Router with hardware:**
```bash
sudo ./gateway --router --l2 wlan0 --servers servers.txt --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk \
     --aes-hw --fpga-swap --console
```

**F. The whole thing automated (no root, no GPU):** `make test-risk-e2e` (all of A–C plus the JEV-down policies,
device firmware without the stream layer, a foreign manifest, and no manifest).

---

## 16. Testing: what exists, what was run

| Suite | Command | Last result (2026-11-02, WSL) |
|---|---|---|
| Risk library: unit + crypto-backed | `tools/risk_v2/run_all_tests.sh` / `wsl_run_all.sh` | the only failures are the known `equipment-asset-scan` case (decision D-2, section 18); everything else passes |
| Phase 7 module e2e (real `enroll_type.py`, mock JEV) | part of the above | 10/10 |
| JEV tooling (Python) | `python3 -m unittest discover -s tools/risk_v2/jev/tests` | 43 OK (1 skipped) |
| Tracker consistency | `tools/risk_v2/status_check.sh` | PASS (111 IDs) |
| **Whole system, real binaries** | `make test-risk-e2e` (sections A–J: streams, JEV down/up, restart keeps enrolled types, named open of an enrolled type, wear both directions, `--now` + SIGHUP reload) | all passed (2026-11-19, WSL) |
| **Router, per-stream decisions** | `make test-router-streams` (4 devices on one router: Classical-only, known PQ, JEV-labelled PQ, and the firmware session code with the stream layer) | all passed (2026-11-19, WSL) |
| **Fleet simulation** | `make test-fleet` (8 devices, 2 servers, 60 s: no drop, every decision equals the Python oracle, PQ only on PQ hops); `make sim-fleet FLEET_ARGS="12 3 --duration 90 --seed 7 --jev mock"` writes `build/sim-fleet/decisions.csv` + `summary.txt` | passed (2026-11-19, WSL) |
| Synthetic demo data | `make test-synth` | passed |
| Label space grid (24 types x 3 curves x y x dates, vs oracle) | part of the risk library unit suite (`test_grid`); writes `risk_v2/build/grid_sensitivity.csv` | 648/648 agree |
| Handshake + rogue peers | `make test-e2e` | all passed |
| Negotiation policy | `make test-gateway-negotiate` | all passed |
| Device over L2, PQ cases, router, load | `make test-l2-e2e test-l2-e2e-pq test-router-e2e test-router-load` | updated, **not run** (need wolfSSL) |
| Trust, enrolment, ESP32 port, HAL, Keccak | `make test-trust test-enroll test-esp32-port`, `hal/`, `hal_keccak/` | not re-run in this pass |
| On the board | `tools/run_hw_checks.sh`, `hal_keccak` board tests | see `docs/hw_runs/` |

---

## 17. Evaluation: what is measured, where results live

| Question | Experiment / tool | Result location |
|---|---|---|
| Does JEV + rho give the right mode for known types? | E1 (S1, 32 types), McNemar against registry v0 | `docs/risk_v2/RESULTS.md`, `tools/risk_v2/jev/results/E1_*` |
| Are JEV's labels close to the registry's? | E2 | `E2_*` |
| Can a device downgrade by lying in its declaration? | E3 (attack analysis) | `E3_attacks.csv`, `S4_ATTACK_TREE.md` |
| Stability under new types (churn) | E4 (S2; S3 still to be written by an independent person) | `E4_*` |
| Wording robustness | E5 (S5, 203 perturbations) | `E5_*` |
| Determinism | E6 | `E6_*` |
| Sensitivity to policy values | E7 | `E7_*` |
| Cost: CPU, bytes, latency | E8; `rv2_replay` (hospital trace); handshake `[TIMING]` lines | `E8_cost.csv`, `make -C risk_v2 tool-replay` |
| Hardware speed-up | `bench/`, `tools/bench_fpga_swap.c`, `hal_keccak/keccak_oqs_bench.c` | `docs/hw_runs/`, `docs/aes_gcm_*results*.txt` |
| End-to-end behaviour | `make test-risk-e2e` logs | `build/test-risk-e2e/*.log` |

Hygiene: tune only on S0; `freeze_hashes.py` before S1–S5; every CSV has a `.meta.json` with versions; mock output
is never a result.

---

## 18. Known limits and open decisions

- **ESP32 firmware stream layer (WIRE-6):** implemented in `device_session.c` and `firmware/esp32_l2` (menuconfig
  `L2_STREAMS`, off by default). It has been run **on a PC** (`make test-router-streams`, device-04 = the real firmware
  session code with a libsodium shim for SHA-256), **not on an ESP32**: building and flashing it needs ESP-IDF and the
  wolfSSL sources, which this repository's checks do not include.
- **`wear_rekey_fresh_exchange` is reserved:** every wear/age rekey is a full fresh exchange; a derive-only update is a
  protocol change that needs a decision (section 7).
- **Hardware flags** (`--aes-hw`, `--aes-sw`, `--fpga-swap`) work in router and single-peer mode. Keccak is used on the
  FPGA automatically; AES-GCM is on the FPGA by default only with the combined design (`--aes-sw` turns it off), and
  otherwise only with `--aes-hw`.
- **Manifest binding** is by certificate name, not serial (each node has two certificates).
- **Waiting for the data owner:** all policy numbers and registry labels (PLACEHOLDER); D-1 (is the arrival curve
  consistent with its GRI source: F(10) is 0.54 in the shipped curve against the report's 28–49%); D-2
  (`equipment-asset-scan`: rho = 1.086 under the shipped curve, so PQ, while `expected_modes.json` says Classical; the
  4 unit + 1 crypto tests that fail are this one case and stay failing until the data owner decides, then update the
  expectation **or** the label, never both); D-3 (7 empty label combinations; `tests/risk_v2/fixtures/registry_full_grid.json`
  covers all 24 for testing without touching the catalogue); D-5 (`y` = 0); D-6 (horizon sources); D-7 (key age: dropped, no age limit);
  D-8 (pure vs hybrid "PQ"); 7 label disagreements; 3 Unsure types; S3 authorship. See `docs/risk_v2/STATE.md`, `DECISIONS.md`.
  `policy.json` itself is hash-frozen for the JEV evaluation (`frozen.json`), so its `_notes` were not edited; the new
  fields are documented here.

---

## 19. Glossary

| Term | Meaning |
|---|---|
| HNDL | Harvest now, decrypt later: record today, break with a quantum computer later |
| rho (ρ) | P_Q / q: ≥ 1 means PQ |
| Horizon | how long the data must stay secret |
| Tier | low / moderate / high, from reversibility and aggregation; sets q |
| Registry | the signed-off list of stream types and their labels |
| Manifest | a device's signed list of the stream types it may open, plus its class |
| Stream layer | stream ids and OPEN/ACCEPT/REFUSE inside the encrypted records |
| `undefined` | the reserved stream type that asks the gateway to have JEV label a new type |
| JEV | Open-Jev-9B labeller on the GPU PC; classifies the data, never decides the mode |
| Escalation | a live rekey of a session from Classical to PQ |
| Wear | bytes / records sent under one key; at the limit, a same-mode rekey |
| Router mode | one gateway serving many devices and servers with name-based routing |
| HAL | hardware abstraction layer: FPGA or software, chosen per call |

---

## 20. End-to-end setup guide: what runs where, in what order

Follow this top to bottom for the full PoC. Parts marked **(PC-only)** need no hardware and are the fallback if
the board, the Wi-Fi or the GPU is unavailable.

### 20.1 What must be running

| # | Component | Machine | Needed for | Start command (section) |
|---|---|---|---|---|
| 1 | **CA / PKI material** (not a running process) | any, once | everything: certificates and keys | 20.3 |
| 2 | **Manifest issuer key** (not a process) | any, once | the gateway refuses sessions without a signed manifest | 20.4 |
| 3 | **JEV server** (Open-Jev-9B, port 8791) or the **mock** (port 8792) | GPU PC (real) / any (mock) | only the `undefined` path | 20.5 |
| 4 | **Server** | cloud VM or the PC | gateway ↔ server hop | 20.6 |
| 5 | **Gateway** | KR260 (or the PC) | always | 20.7 |
| 6 | **Device**: ESP32, or `device_pc` | board over Wi-Fi / PC | the device hop | 20.8 |
| 7 | **FPGA bitstreams + loader** | KR260 | hardware demo only | 20.9 |
| 8 | **Wi-Fi AP** (the KR260 is the AP) | KR260 | real ESP32 only | 20.8 |

The gateway only needs JEV when a device opens an `undefined` stream. A registered-stream demo works with no JEV
at all.

```
 GPU PC: JEV server :8791 ◄── HTTP (JEV_URL) ──┐
                                               │
 ESP32 / device_pc ══ L2 (Wi-Fi) ══ KR260: gateway ══ TCP :9000 ══ server (cloud VM or PC)
                                     ├─ manifests + issuer.pk   (files on the gateway)
                                     └─ FPGA: AES-GCM / Keccak  (loaded by scripts/fpga_swap.sh)
```

### 20.2 Prerequisites and checklist

On every machine that builds: `build-essential cmake ninja-build autoconf automake libtool python3`; submodules
(`git submodule update --init`); `make deps-liboqs deps-libsodium`; for PQ certificates `make deps-oqsprovider`
(on OpenSSL < 3.5); for the ESP32 / router tests `make deps-wolfssl`. On Windows use WSL (section 14).

- [ ] the repo on the gateway, server and (PC-only) device machines
- [ ] `python3` on the gateway machine (it runs `enroll_type.py`)
- [ ] the gateway can reach `JEV_URL` (firewall: port 8791) and the server's port 9000
- [ ] the KR260 has the bitstreams and `u-dma-buf` (`docs/BOARD_BRINGUP.md`, `hal_keccak/QUICKSTART.md`)
- [ ] the clocks of the machines agree to within a day (manifests and certificates have validity dates)

### 20.3 Step 1. One PKI for all nodes

Run **once**, on one machine, then copy the artefacts as listed. Every node must be built against the **same** CA.
```bash
make pki-demo          # demo PKI: CA + server, gateway, client; auto-approves (use ca_tool sign by hand for a real one)
```
This writes `pki/` (CA and node secret keys: **never commit or copy the CA key**) and `trust/generated/<node>/`
(public trust compiled into each binary). Each node needs from this step: its own `pki/<node>_identity_*.key`
(copy to the node, mode 0600, set `PQ_PKI_DIR`) and the `trust/generated/` folder at **build** time.
For a real enrolment (human approval, devices fetching their own certificate) see section 3.

### 20.4 Step 2. Build, then make the manifests

On each machine, after the PKI is in place:
```bash
make gateway rv2_manifest_tool            # the gateway machine (add KECCAK_HW=0 on a PC without the FPGA)
make server                               # the server machine
make device_pc                            # PC-only device: server.c in its --l2 device role, with the device's certificate
```
Manifests are signed once with an issuer key; the gateway holds only the **public** issuer key.
```bash
./rv2_manifest_tool keygen rv2/issuer                       # rv2/issuer.pk -> gateway; rv2/issuer.sk stays secret
sh scripts/rv2_test_manifest.sh rv2 Server-Node-01 cloud-server  '"device-heartbeat"'
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"device-heartbeat", "patient-vitals-numerics"'
```
`device_id` **must equal the certificate name** (`Client-Node-01`, `Server-Node-01`, or `device-01` for router
devices). The second argument of the script is the device class; it must be one the registry allows for the types
listed (`bedside-monitor` for the vitals types). Copy `rv2/*.json` and `rv2/issuer.pk` to the gateway.

Which types to list decides the demo:

| Manifest lists | Session starts | Why |
|---|---|---|
| only Classical types (`device-heartbeat`, `time-sync`) | Classical | rho < 1 for all |
| a PQ type (`patient-vitals-numerics`, `ecg-waveform-stream`) | PQ for a device **without** the stream layer (ESP32 with `L2_STREAMS` off); Classical until the stream opens for a device with it (`device_pc`, `l2_device_pc --open-stream`, ESP32 with `L2_STREAMS` on) | highest mode over the manifest vs per-stream decision |

### 20.5 Step 3. JEV (only for the `undefined` path)

**Real model (GPU PC, leave it running).** Check the GPU is free first (`nvidia-smi`).
```powershell
cd C:\thesis_JEV\Open-Jev ; .\.venv\Scripts\Activate.ps1
python -m jev.server --checkpoint models\Open-Jev-9B\package\checkpoint --device cuda:0 --max-length 4096 --batch-size 1 --no-prefix-cache
curl.exe --fail http://127.0.0.1:8791/health           # from a second terminal; must succeed
```
The server listens on `127.0.0.1` by default. To reach it from the gateway on the same network, start it with
`--host 0.0.0.0 --port 8791`, open the port **only to the board's address** (`New-NetFirewallRule -DisplayName JEV
-Direction Inbound -Protocol TCP -LocalPort 8791 -RemoteAddress <BOARD_IP> -Action Allow`), check from the board
(`curl --fail http://<PC_IP>:8791/health`) and start the gateway with `JEV_URL=http://<PC_IP>:8791/v1/systemone`.
Alternatively use an SSH tunnel (`ssh -L 8791:127.0.0.1:8791 <gpu-pc>` on the gateway). The gateway does not call JEV
itself: it runs `enroll_type.py` (so the board needs `python3` and the `tools/risk_v2/jev` and `risk_v2/config`
directories). The JEV server has **no authentication**, so never expose it on an open network. Details: `tools/risk_v2/jev/RUN_TOMORROW.md`.
Warm up before the demo: the first request loads caches and is slower. Enrolment answers are cached in
`<jev-work>/cache`, so a type you already enrolled answers instantly.

**Mock (PC-only, no GPU; a keyword fake, not the model, never report its output as a result):**
```bash
python3 tools/risk_v2/jev/mock_jev_server.py --port 8792 &
```
On the **gateway machine**, point at whichever you use:
```bash
export JEV_URL=http://127.0.0.1:8791/v1/systemone      # real (through the tunnel) ; mock: http://127.0.0.1:8792/v1/systemone
```

### 20.6 Step 4. The server

```bash
PQ_PKI_DIR=pki ./server 9000 --open-stream firmware-image-download     # server-opened stream, decided by registry + rho
```
Start it **before** the gateway (the gateway dials out). Behind NAT, run the gateway with `--listen 9000` instead
and let the server dial (`server --connect <gw>:9000`).

### 20.7 Step 5. The gateway

**Single device (the main PoC), device over layer 2, server over TCP in a second process** is not one process: a
single-peer gateway has *one* peer. For the demo run the two hops in turn, or use the router (below).
```bash
# A. gateway <-> device (L2)
sudo PQ_PKI_DIR=pki JEV_URL=$JEV_URL ./gateway --l2 wlan0 \
     --manifest rv2/Client-Node-01.json --manifest-issuer-pk rv2/issuer.pk [--jev-down queue|pq|hold] --console
# B. gateway <-> server (TCP)
PQ_PKI_DIR=pki ./gateway <server_ip> 9000 --manifest rv2/Server-Node-01.json --manifest-issuer-pk rv2/issuer.pk
# C. router: many devices and servers at once, device hops decided from rv2/<device-name>.json
sudo PQ_PKI_DIR=pki JEV_URL=$JEV_URL ./gateway --router --l2 wlan0 --servers servers.txt \
     --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk --aes-hw --fpga-swap --console
```
`servers.txt`: one line per server, `server-a 10.0.0.5:9000` (the name must match the server's certificate).
Raw layer-2 frames need root (`sudo`); `unix:` specs (tests) do not. The router relays route-labelled records; a
device that offers the stream layer gets per-stream decisions and `undefined` streams on its own hop (section 10),
a device without it is decided from its manifest.

Useful options: `--jev-down queue|pq|hold` (what to do when JEV is down), `--jev-retry S`, `--label-timeout S`,
`--jev-work DIR` (where enrolled registries are written and the newest valid one is picked up again at start),
`--registry FILE` / `--policy FILE`, `--reconnect`.

New in the audit fixes (all optional, defaults = old behaviour):
| Option | Meaning |
|---|---|
| `--now YYYY-MM-DD` | fix the risk engine's clock (tests, demos, reproducible oracles); logged as `*** --now ... FIXED ***` |
| `SIGHUP` | reload the policy file (validated first; a bad file is rejected and the old policy stays) |
| console `/reload [REGISTRY [POLICY]]` | reload a registry and/or policy into the running engine (router: `/reload REGISTRY [POLICY]`) |
| `--max-pending N` | parked `undefined` streams per session (1..4, default 4) |
| `--bg-slots N` | queued labelling jobs kept while JEV is down (1..8, default 8) |
| `--jev-timeout S` / `--jev-retry S` | one labelling job's time limit (default 120) / retry interval |
Policy field `tier_rule`: section 7. `server` takes `--synth`, `--route-to NAME` (a route label on every data record, so a router can relay it). Calendar re-evaluation runs every
`min(60 s, policy calendar_tick_hours)`.

### 20.8 Step 6. The device

**Firmware session code on a PC:** `tools/l2_device_pc.c` is the ESP32's session code (`device_session.c`) behind a PC front end;
it has the stream layer when started with `--open-stream TYPE` / `--open-undefined NAME:DEVICE:FIELDS:DEPT` (without them it has none,
as before). `make test-router-streams` builds it with a libsodium shim (`tests/shims`) so no wolfSSL sources are needed; the normal
wolfSSL build of `l2_device_pc` is what `make test-router-e2e` uses.

**PC-only device (shows both decision paths, including `undefined`):**
```bash
PQ_PKI_DIR=pki ./device_pc --l2 wlan0 --open-stream device-heartbeat \
     --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
(For a one-machine rehearsal replace the interface with `unix:` sockets: gateway `--l2 unix:/tmp/g.sock,/tmp/d.sock`,
device `--l2 unix:/tmp/d.sock,/tmp/g.sock`.) `--open-undefined` is `NAME:DEVICE:FIELD,FIELD:DEPARTMENT`; the name
is lowercase-hyphenated, the text parts are `[A-Za-z0-9 _-/&]`, up to 40 characters, up to 8 fields.

**Synthetic data (`--synth`):** without it the device sends nothing but what you type. With it, each stream the gateway
accepts starts carrying generated records of its type, at that type's own cadence, so the demo has traffic that looks
like what the stream names say (JSON text records, one shared simulated patient so the ECG rate, pulse-oximeter pulse,
vitals and alarms agree):
```bash
PQ_PKI_DIR=pki ./device_pc --l2 wlan0 --synth --synth-episode 30 \
     --open-stream device-heartbeat --open-stream ecg-waveform-stream --open-stream physiological-alarm \
     --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
| Type | What it sends |
|---|---|
| `ecg-waveform-stream`, `ppg-pleth-waveform`, `arterial-pressure-waveform`, `ventilator-waveforms` | waveform batches (250/100/125/25 Hz, one record per 200 ms): PQRST complexes with variability and baseline wander, pleth with a dicrotic notch and breathing modulation, arterial pressure between diastolic and systolic, airway pressure / flow / volume |
| `patient-vitals-numerics`, `cgm-glucose-stream`, `spot-check-reading`, `infusion-pump-status`, `medication-administration-event`, `implantable-cardiac-telemetry` | numerics and events (1 s to 20 s; slow clinical cadences are compressed for a demo) |
| `physiological-alarm` | **only when a limit is crossed** (SpO2 < 90, HR > 120 or < 45, SBP < 90, fever), at most one per 10 s |
| `device-heartbeat`, `time-sync`, `battery-sensor-diagnostics`, `ambient-environment-reading`, `cold-chain-temperature-log`, `patient-location`, `equipment-asset-scan`, `audit-log-upload`, `diagnostic-result`, `qc-calibration-result`, `infection-contact-proximity` | small periodic or event records |
| `firmware-image-download`, `imaging-upload`, `genomic-sequence-upload`, `telehealth-session-audio` | bulk chunks (hex, FASTQ-like reads): the type to use to wear keys quickly |
| an `undefined` stream | one value per **declared field name** (`spo2`, `heart_rate`, `temp`, `glucose`, `bed`, ... from the shared patient; other names a random walk) |
| any other registry type | a generic `{"value": ...}` random walk |

Options: `--synth-episode S` (the patient deteriorates S seconds into the session, for about 80 s: SpO2 and blood
pressure fall, heart and breathing rate rise, alarms fire), `--synth-speed X` (send X times as often, e.g. to reach the
key-wear rekey limit), `--synth-seed N` (same seed, same data). The device prints the first records of each stream and
a running total every 5 s; the gateway logs every record it receives. `./synth_demo <type> <seconds>` (`make
synth_demo`) prints a type's records without any session; `make test-synth` checks the generator. **The data is
invented for demonstration: nothing is a clinical model and it is not a result.** The ESP32 firmware does not use it
yet (it sends a fixed text line); `session-management/synth_data.c` is portable and can be linked into it.

**Real ESP32 (manifest decision, no stream layer yet):** make the board join the KR260's Wi-Fi (the AP name and
password are set in `firmware/esp32_console/main/main.c`), enrol it, flash the profile you want (`pq_kem_sig` for a full PQ session),
then start the gateway in mode A. Full steps and the error table: `docs/esp32_pq_bringup.md`.

### 20.9 Step 7. The FPGA (hardware demo)

1. Load the designs once: `docs/BOARD_BRINGUP.md` (AES-GCM, stage 2 with DMA) and `hal_keccak/QUICKSTART.md`
   (`sudo sh hal_keccak/board/setup_on_board.sh /tmp/keccak`). Then install AES-GCM as the xmutil app `aes`, so its
   overlay sets the 100 MHz PL clock it needs: `sudo sh hal/board/setup_aes_on_board.sh`
   (see `docs/fpga_swap_board_hang.md`). Check: `sudo scripts/fpga_swap.sh status`.
2. Self-checks: `sudo tools/run_hw_checks.sh`, and the Keccak stages `sudo ./keccak_board_test`.
3. Run the gateway with `--aes-hw` (records on the accelerator) and, with the single-design bitstreams, `--fpga-swap`
   (switch AES ↔ Keccak around PQ handshakes; `/fpga` in the console shows the state). Without `--aes-hw` records are
   encrypted in software, except with the combined design (state `combined`, combined `PQ_BOARD`), where the hardware
   is the default and `--aes-sw` turns it off. Keccak is used automatically on the FPGA while it is loaded and falls
   back to software otherwise. The start-up line `AES-GCM backend: ...` says which and why.
4. The handshake log shows the backend: `[TIMING] ... keccak backend=FPGA` and `AES-GCM accelerator`.

### 20.10 Startup order, and what to check at each step

1. JEV server (if used) → `curl /health` succeeds.
2. Server → prints `Listening on port 9000`.
3. FPGA loaded (if used) → `fpga_swap.sh status` prints the design.
4. Gateway → prints `Risk engine v2 ... policy ..., registry ...` and `JEV labelling on: ...`; if it prints
   `JEV labelling is off`, `--jev-script` is not readable from the current directory (run from the repo root).
5. Device → the gateway prints `HANDSHAKE COMPLETE`, `Risk decision for <name>: ...`, then `Stream layer active`
   (or `Peer has no stream layer` for an ESP32).

### 20.11 The 20-minute demo script

| Min | Show | Command / log line to point at |
|---|---|---|
| 0–2 | the architecture and the rule | handbook section 1, the diagram |
| 2–5 | **Registered stream**: heartbeat accepted, Classical | `Risk engine recommends KEM=Classical` → `STREAM_ACCEPT id=1`; the `[RV2] ev=stream_open ... rho=... mode=classical` line |
| 5–9 | **Live escalation**: a PQ-type stream opens on the same session | `a stream needs PQ — escalating` → `Rekey request sent → KEM=PQ` → `New session keys active` → `STREAM_ACCEPT` |
| 9–14 | **New device, new type**: `undefined` → JEV → registry → rho | `stream 2 ("undefined", proposed '...') -> JEV` → `labelled, registry updated — rho decides` → escalation; show the new `registry-N.json` in `--jev-work` |
| 14–16 | **JEV down**: stop JEV, open another `undefined` stream | `JEV down — stream refused, labelling job queued` (or `PQ for now`); restart JEV → `queued job ...: JEV is back — labelled` |
| 16–18 | **Fail closed**: wrong manifest / no manifest | `manifest is for '...' but the certificate proved '...'` |
| 18–20 | Hardware and results | `[TIMING]` lines with `keccak backend=FPGA`; `docs/risk_v2/RESULTS.md` |

**Rehearse the JEV-down step with the mock** (`kill` it, then start it again) so you do not depend on stopping the
real GPU server. Dry-run the whole script once beforehand: `make test-risk-e2e` is the same flow without hardware
and finishes in about two minutes.

### 20.12 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| gateway: `needs the peer's signed manifest` | no `--manifest` / `--manifest-dir` | pass one (20.4) |
| `manifest is for 'X' but the certificate proved 'Y'` | `device_id` ≠ certificate name | re-sign the manifest with the right name |
| `manifest of ... rejected (manifest_invalid)` | wrong `--manifest-issuer-pk`, or the file was edited after signing | re-sign; use the matching `issuer.pk` |
| `rejected (manifest_expired)` | `expires_on` passed, or the clock is wrong | re-sign / fix the clock |
| `GW_ERR_PEER_KEM_CAP` / `GW_ERR_PEER_SIG_CAP` | PQ is needed and the device build does not offer it | flash a PQ profile, or list only Classical types |
| `STREAM_REFUSE ... type_not_in_manifest` | the stream type is not in the manifest | add it and re-sign |
| `STREAM_REFUSE ... type_undefined` | a named OPEN for a type the registry lacks | open it as `undefined` with a description |
| `STREAM_REFUSE ... label_unavailable` | JEV unreachable with `--jev-down queue` | start JEV; the queued job fills the registry; open the stream again |
| `label_failed` | JEV answered but the entry is invalid (or `enroll_type.py` exit 6/2/4) | read `<jev-work>/label-N.log` |
| `JEV labelling is off` | `enroll_type.py` not found | run from the repo root or pass `--jev-script` |
| every enrolment fails | wrong `JEV_URL` / port / tunnel down | `curl $JEV_URL/../health`; on the gateway machine |
| handshake hangs | clocks, wrong CA on one node, firewall, server not started first | check 20.2 and 20.10 |
| `ca_tool sign` fails for PQ | OpenSSL < 3.5 without oqs-provider | `make deps-oqsprovider` |
| unknown type enrolled but gone after restart | enrolled registries live in `--jev-work` | start with `--registry <jev-work>/registry-N.json` |
