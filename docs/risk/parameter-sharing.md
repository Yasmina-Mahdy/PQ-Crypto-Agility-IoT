# Application-Specific Parameter Sharing — Implementation Summary

> **Last updated:** 2026-08-07 (snapshot from `feat/application-specific-parameter-sharing` branch)
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.
> **Role:** DSS prototype reference — now historical.
>
> **🔀 MERGED (2026-09-20, Phase 4):** the DSS design described in this document has
> been ported into `risk_engine/` — see `RISK_SYSTEM.md §5` for the current formula,
> registry, and status (gated by `dss_enabled`), `risk_engine/src/risk_dss.c` for the
> code, and `docs/risk/phase-reports/PHASE_4_REPORT.md` for what changed and why. This
> document is kept as-is below as the historical prototype reference — it describes the
> standalone mock gateway/device CLI on `feat/application-specific-parameter-sharing`,
> not the real risk engine. Two corrections made while porting, not reflected below:
> `physiological-alarm`'s classification (and several derived DSS values) in
> `RISK_SYSTEM.md`'s own registry table had drifted from this prototype's actual source
> — fixed by re-checking against the prototype branch directly; see `RISK_SYSTEM.md §5.3`.

This document describes what was built on the `feat/application-specific-parameter-sharing` branch: a local device simulator and mock gateway that exercise the DSS session-open handshake before it is pointed at the real thesis-station gateway.

---

## What "Application-Specific Parameter Sharing" Means Here

In this system, a medical IoT device does **not** carry its own risk model. It only knows two things at firmware build time:

1. Its `device_id` (e.g., `"monitor-001"`)
2. Its `session_type` (e.g., `"patient-vitals-stream"`)

These two strings are the only things the device sends to the gateway when opening a session. All sensitivity knowledge — the horizon, reversibility, aggregation characteristics, and the DSS formula that converts them to a score — lives exclusively in the **gateway's session registry**. The gateway is the single authority that classifies a session type and decides which cryptographic suite the session must use.

This is the "parameter sharing" model: application-level sensitivity parameters are centrally registered and shared with gateway logic rather than distributed to device firmware.

---

## System Overview

```
Device CLI              Mock Gateway
(miot-device)   ──────► (miot-mock-gateway)
     │                        │
     │  MSG_DEVICE_HELLO       │  lookup session_type in registry
     │  { device_id,           │  compute DSS → CRS → crypto_suite
     │    session_type }       │
     │                        │
     │◄──────────────────────  │  MSG_GATEWAY_HELLO
     │  { dss_flags,           │  { dss_flags, ers_score,
     │    ers_score,           │    crs_score, crypto_suite,
     │    crs_score,           │    session_type_known }
     │    crypto_suite,        │
     │    session_type_known } │
```

---

## Files Added on This Branch

```
src/
├── common/
│   ├── protocol.h          — wire format (magic, message types, packed structs)
│   ├── session_registry.c  — 17 medical session types + DSS scoring formula
│   ├── session_registry.h
│   ├── net.c               — TCP connect/listen, recv_all/send_all helpers
│   └── net.h
├── device_cli/
│   └── main.c              — miot-device: list / connect / test-all commands
└── mock_gateway/
    └── main.c              — miot-mock-gateway: accepts connections, scores, responds
Makefile
```

---

## Session Registry: The 17 Medical Session Types

Each entry encodes three orthogonal sensitivity axes:

| Axis | Values (ordered by sensitivity) |
|---|---|
| **Horizon** | ephemeral → short-term → long-term → permanent |
| **Reversibility** | recoverable → partially-recoverable → irreversible |
| **Aggregation** | one-off → recurring |

### DSS Scoring Formula

```
DSS = clamp(horizon_base[h] × reversibility_modifier[r] + aggregation_addend[a], 0, 100)
```

| Parameter | Values |
|---|---|
| `horizon_base` | `[5.0, 30.0, 70.0, 95.0]` |
| `reversibility_modifier` | `[0.70, 1.00, 1.25, 1.00]` (recoverable … irreversible) |
| `aggregation_addend` | `[0.0, 10.0]` (one-off, recurring) |

### Full Registry

| Session Type | Category | Horizon | Reversibility | Aggregation | DSS |
|---|---|---|---|---|---|
| `patient-vitals-stream` | Physiological | permanent | irreversible | recurring | 100 (clamped) |
| `ecg-waveform-stream` | Physiological | permanent | irreversible | recurring | 100 (clamped) |
| `physiological-alarm` | Physiological | long-term | irreversible | recurring | 97.5 |
| `waveform-snapshot` | Physiological | short-term | irreversible | one-off | 37.5 |
| `therapy-status` | Therapeutic | long-term | irreversible | recurring | 97.5 |
| `medication-dispensing` | Therapeutic | permanent | irreversible | recurring | 100 (clamped) |
| `delivery-event-log` | Therapeutic | permanent | irreversible | recurring | 100 (clamped) |
| `diagnostic-result` | Diagnostic | permanent | irreversible | one-off | 95.0 |
| `qc-calibration-result` | Diagnostic | short-term | recoverable | one-off | 21.0 |
| `imaging-upload` | Imaging | permanent | irreversible | one-off | 95.0 |
| `imaging-annotation` | Imaging | long-term | partially-recoverable | one-off | 70.0 |
| `device-registration` | Device Mgmt | permanent | irreversible | one-off | 95.0 |
| `device-heartbeat` | Device Mgmt | ephemeral | recoverable | recurring | 13.5 |
| `device-config` | Device Mgmt | long-term | partially-recoverable | recurring | 80.0 |
| `firmware-update` | Device Mgmt | permanent | irreversible | one-off | 95.0 |
| `audit-log-upload` | Device Mgmt | permanent | irreversible | recurring | 100 (clamped) |
| `patient-location` | Device Mgmt | short-term | recoverable | recurring | 31.0 |

---

## Wire Protocol

**Magic**: `0x4D494F31` ("MIO1")

### `MSG_DEVICE_HELLO` (0x01) — Device → Gateway

```c
typedef struct {
    char device_id[32];     // e.g. "monitor-001"
    char session_type[32];  // e.g. "patient-vitals-stream"
} msg_device_hello_t;
```

### `MSG_GATEWAY_HELLO` (0x02) — Gateway → Device

```c
typedef struct {
    uint8_t dss_flags;           // bits: [H1 H0 | R1 R0 | A]
    uint8_t ers_score;           // Environmental Risk Score (0–100)
    uint8_t crs_score;           // Combined Risk Score (0–100)
    uint8_t crypto_suite;        // CRYPTO_CLASSICAL=0, CRYPTO_PQ=1
    uint8_t session_type_known;  // 0 = unknown type, conservative fallback applied
} msg_gateway_hello_t;
```

All structs are `#pragma pack(push, 1)` — no padding.

---

## Gateway Decision Logic

```
CRS = alpha × DSS + beta × ERS
if CRS > threshold_classical → CRYPTO_PQ
else                         → CRYPTO_CLASSICAL
```

Default parameters: `alpha=0.5`, `beta=0.5`, `threshold=25`, `ers=10`.

At defaults, approximately 13–15 of the 17 session types resolve to `CRYPTO_PQ` regardless of ERS, because their DSS values are high enough that `0.5 × DSS` alone exceeds 25. This is deliberate — the DSS formula is domain-tuned for medical data, where most session types carry permanent or irreversible data.

---

## Device CLI (`miot-device`)

### `list`

Prints all 17 registered session types with their horizon, reversibility, aggregation, and computed DSS score.

### `connect`

```
./build/miot-device connect --host 127.0.0.1 --port 9443 \
    --device-id monitor-001 --session-type patient-vitals-stream
```

Opens one TCP session, sends `MSG_DEVICE_HELLO`, receives and pretty-prints the gateway's `MSG_GATEWAY_HELLO` (decodes `dss_flags`, shows ERS, CRS, and the crypto decision).

### `test-all`

```
./build/miot-device test-all --host 127.0.0.1 --port 9443 \
    --alpha 0.5 --beta 0.5 --ers 10 --threshold 25
```

Iterates all 17 registered session types. For each type it opens a fresh connection with a unique `device_id`, receives the gateway's decision, and compares it against a locally-computed reference. Prints a pass/fail diff. The `--alpha/--beta/--ers/--threshold` flags must match what the mock gateway was started with.

---

## Mock Gateway (`miot-mock-gateway`)

```
./build/miot-mock-gateway --port 9443 --threshold 25 --alpha 0.5 --beta 0.5 --ers 10
```

Listens for TCP connections. For each connection:

1. Read `MSG_DEVICE_HELLO`
2. Look up `session_type` in the registry
3. If **found**: use actual (horizon, reversibility, aggregation); set `session_type_known=1`
4. If **not found**: use worst-case (permanent / irreversible / recurring, DSS=100); set `session_type_known=0`
5. Compute `crs = alpha × dss + beta × ers_fixed`
6. Set `crypto_suite = CRYPTO_PQ if crs > threshold else CRYPTO_CLASSICAL`
7. Send `MSG_GATEWAY_HELLO`; log the decision to stdout

---

## Design Decisions Made on This Branch

### Conservative-by-Failure

An unregistered `session_type` used to produce all-zero `dss_flags`, which decodes to ephemeral/recoverable/one-off (DSS≈3.5, classical). That is the wrong safe default: all-zeros is also the value of an uninitialized field or a failed registry lookup, so a silent bug would silently under-protect data. The mock gateway now maps unknown types to the worst-case triple and signals `session_type_known=0` on the wire so the device can observe the fallback. **This fix needs to be ported into the real gateway.**

### Escalation Scope: Per-Session, Not Per-Device

An earlier iteration ratcheted the crypto decision per `device_id` across independent connections — once a device scored PQ it stayed PQ for all future connections. That was removed. The handoff document frames one-way escalation as a property of *a session's lifetime* (e.g., an ERS spike mid-session), not of a device identity. The mock now scores every session-open independently from its `session_type` and the current ERS. When porting escalation logic to the real gateway, scope the ratchet to a single session's lifetime, not to the device.

---

## What Is Not Implemented Here

- **No actual cryptography.** The protocol only carries DSS flags and a crypto decision. No KEM, no key exchange, no encryption or decryption happens on this branch. The full crypto layer (ML-KEM / Kyber-768 for PQ, X25519 for classical, AES-256-GCM for AEAD) lives on the main branch.
- **No persistent session state.** The mock gateway treats every connection as a fresh score. Long-lived session rekeying is a main-branch concern.
- **No real ERS.** The mock gateway takes a fixed `--ers` value from the CLI. The real risk engine (background-scored from TX rate, packet size anomalies, session age) is on the main branch.
- **Protocol is a reconstruction.** `protocol.h` and `session_registry.c` were written from the handoff document, not extracted from the real thesis-station codebase. Field order, sizes, `msg_type_t` values, and the 17 session-type strings must be reconciled against the real files before `miot-device` is pointed at the real gateway.

---

## Open Questions

1. **Threshold calibration.** At `threshold=25` most medical session types land on PQ regardless of ERS. Is that the intended behavior for this domain, or should `threshold_classical` be tuned? Run `miot-device test-all --threshold N` to see how the flip count changes.
2. **Does the real gateway return `dss_flags` to the device?** Returning it (as the mock does) is useful for debugging and for the device to validate the handshake in tests, but the real gateway may keep it server-side and return only `crypto_suite`.
3. **Session-type string reconciliation.** The handoff document executive summary says "15 session types" but section 4 lists 17 rows. The registry here uses the 17-row version; confirm this against the real `session_types.json` before integration.
