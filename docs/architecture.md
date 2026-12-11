# Architecture

## The system in one page

A **gateway** (AMD Kria KR260) sits between IoT medical **devices** (ESP32, over Wi-Fi layer 2) and **servers**
(over TCP). Every hop is a mutually authenticated, encrypted session. For each session the gateway chooses the key
exchange: **Classical** (X25519) or **post-quantum** (ML-KEM-768). The choice depends on how sensitive the data is
and how long it must stay secret against an attacker who records traffic now and decrypts it later with a quantum
computer ("harvest now, decrypt later").

```
 devices (ESP32)  ══ layer 2 / Wi-Fi ══  GATEWAY (KR260: ARM + FPGA)  ══ TCP ══  servers
                                          │
                                          ├─ handshake + negotiation   (gateway.c, session-management/)
                                          ├─ risk engine v2            (risk/: registry + rho, per stream)
                                          ├─ JEV labeller (GPU PC)     (tools/risk/jev/, only for "undefined" streams)
                                          └─ crypto via HAL            (Crypto/, hal/, hal/keccak/: FPGA or software)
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

## Known limits and open decisions

- **ESP32 firmware stream layer (WIRE-6):** implemented in `device_session.c` and `firmware/esp32_l2` (menuconfig
  `L2_STREAMS`, off by default). It has been run **on a PC** (`make test-router-streams`, device-04 = the real firmware
  session code with a libsodium shim for SHA-256), **not on an ESP32**: building and flashing it needs ESP-IDF and the
  wolfSSL sources, which this repository's checks do not include.
- **`wear_rekey_fresh_exchange` is reserved:** every wear/age rekey is a full fresh exchange; a derive-only update is a
  protocol change that needs a decision ([risk.md](risk.md)).
- **Hardware flags** (`--aes-hw`, `--aes-sw`, `--fpga-swap`) work in router and single-peer mode. Keccak is used on the
  FPGA automatically; AES-GCM is on the FPGA by default only with the combined design (`--aes-sw` turns it off), and
  otherwise only with `--aes-hw`.
- **Manifest binding** is by certificate name, not serial (each node has two certificates).
- **Waiting for the data owner:** all policy numbers and registry labels (PLACEHOLDER); D-1 (is the arrival curve
  consistent with its GRI source: F(10) is 0.54 in the shipped curve against the report's 28–49%); D-2
  (`equipment-asset-scan`: rho = 1.086 under the shipped curve, so PQ, while `expected_modes.json` says Classical; the
  4 unit + 1 crypto tests that fail are this one case and stay failing until the data owner decides, then update the
  expectation **or** the label, never both); D-3 (7 empty label combinations; `tests/risk/fixtures/registry_full_grid.json`
  covers all 24 for testing without touching the catalogue); D-5 (`y` = 0); D-6 (horizon sources); D-7 (key age: dropped, no age limit);
  D-8 (pure vs hybrid "PQ"); 7 label disagreements; 3 Unsure types; S3 authorship.
  `policy.json` itself is hash-frozen for the JEV evaluation (`frozen.json`), so its `_notes` were not edited; the new
  fields are documented here.

## Glossary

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
| `--router` | one gateway serving many devices and servers with name-based routing |
| HAL | hardware abstraction layer: FPGA or software, chosen per call |
