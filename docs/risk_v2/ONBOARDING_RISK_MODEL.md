# Onboarding: the PQ-Crypto-Agility-IoT project and its Risk Engine v2

> **Update 2026-11-02:** v1 has been removed and v2 is the system's only risk engine: `gateway.c` / `server.c` always link `risk_v2/` (no `-DRISK_V2`), JEV labels streams opened as `undefined`, and JEV down holds the stream and retries. Where this document says v1 is "still the default build" or v2 is "behind `-DRISK_V2`", read `GATEWAY_INTEGRATION.md` instead.

**Audience:** a fresh Claude project (or a new teammate) that knows nothing about this repo.
**Written:** 2026-10-31, from the repo at branch `merge/hal-into-device-pq-interop` (risk work committed in `4cf9256 "New Risk Engine"`).
**How to read it:** sections 1-4 explain the whole project and where risk fits. Sections 5-8 are the deep dive into the risk model. Section 9-11 say what is verified, what is not, and what is fragile. Section 12 lists the files to attach next to this one.

**Honesty convention used below.** Everything stated as fact was read from the code/config in the repo. Things I computed myself from the config are marked **[computed]**. Things I could not verify (no C compiler on the machine this was written on, literature claims) are marked **[unverified]**. Numbers in `policy.json` and labels in the catalogue are *policy choices awaiting sign-off*, not measured facts.

---

## 0. TL;DR

- The project is a **post-quantum (PQ) crypto-agile security gateway for IoT/medical devices**, built as HW/SW co-design on an AMD Kria KR260 (FPGA accelerators for AES-GCM and Keccak) plus ESP32 devices.
- The gateway can protect a session with **classical crypto (X25519 + Ed25519 + AES-256-GCM)** or **PQ crypto (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)**. PQ costs more bandwidth/compute, so it should be used *only where needed*. Deciding **where it is needed** is the job of the **risk engine**.
- The threat is **harvest-now-decrypt-later (HNDL)**: a passive attacker records ciphertext today and decrypts it when a cryptographically relevant quantum computer (CRQC) exists. The protection decision must therefore be made **before the bytes go on the wire**, based on **how long the data must stay secret**, not on how the session behaves.
- **Risk v1** (`risk_engine/`, frozen) scored *session behaviour* (age, packet anomalies, rate) and, in a prototype, a data-sensitivity score (DSS). A critique found it indefensible for HNDL (`RISK_CRITIQUE_AND_CALIBRATION.md`).
- **Risk v2** (`risk_v2/`, new) replaces it. It is a **probabilistic form of Mosca's inequality** applied **per data stream**:
  - the **data registry** says, for each stream type, how long the data must stay confidential (horizon), how bad disclosure is (reversibility), and whether it accumulates (aggregation);
  - the **quantum arrival curve** `F(t)` (policy file) says how likely a CRQC exists by year `t`;
  - a **tolerance `q`** per tier says how much probability of exposure is acceptable;
  - the rule: **`rho = P_Q / q`; use PQ iff `rho >= 1`**, where `P_Q = P(CRQC arrives within the data's lifetime | none yet)`.
- The engine **decides**; the gateway **executes** (runs the key exchange). The session mode **only ever goes up** (Classical -> PQ), including mid-session when a more sensitive stream opens ("escalation").
- State: engine, registry, wire layer, relay logic and 441 tests were reported green on 2026-10-30. **Not done:** integration with a real two-hop gateway, device firmware, live manifest-to-certificate binding. **Important caveat found while writing this:** the policy was later changed to a literature-fitted curve and some tests/expected values still assume the old placeholder curve (section 9.2).

---

## 1. The project in one page

**Goal.** Post-quantum cryptographic agility for IoT: a gateway that negotiates, per session, whether to use classical or PQ primitives, and can *upgrade a live session to PQ* without tearing it down.

**Platform.** HW/SW co-design on an **AMD Kria KR260** (Linux on ARM + FPGA fabric). The FPGA hosts accelerators (AES-GCM with AXI-Lite/DMA paths, Keccak/SHA-3) behind a **HAL** with software fallback. Constrained devices are **ESP32** boards. Layer-2 (Wi-Fi AP) links are used between device and gateway; TCP between gateway and server.

**Primitives.**

| Purpose | Classical | Post-quantum | Library |
|---|---|---|---|
| Key exchange (KEM) | X25519 | ML-KEM-768 (also 512/1024 built) | libsodium / liboqs |
| Signatures | Ed25519 | ML-DSA-65 (44/87 built) | libsodium / liboqs |
| Data protection | AES-256-GCM | AES-256-GCM | libsodium / HAL (FPGA) |
| KDF | HKDF-SHA256 | HKDF-SHA256 | `Crypto/` |

**Threat model (risk-relevant part).** Passive recorder with a future quantum computer (HNDL). Devices, servers, the gateway and its CA are trusted. Out of scope for the risk work: DoS, hybrid mode, FPGA acceleration of the engine itself, device-side changes, fitting the parameters to data. Known limitations the authors state: traffic analysis, quantum forgery of certificates (needs a PQ-signature calendar, later goal L-6), weak randomness, gateway bugs, mislabelled stream types, and that `q` and the curve are *policy choices*.

**Topology.**

```
 ┌────────┐  hop 1 (device<->gateway)   ┌─────────┐  hop 2 (gateway<->server)   ┌────────┐
 │ Device │ ═══ layer-2 / Wi-Fi AP ═══► │ Gateway │ ════════ TCP ═════════════► │ Server │
 │ (ESP32,│  own session keys, own mode │ (KR260) │  own session keys, own mode │        │
 │ sensor)│                             │  + HAL  │                             │        │
 └────────┘                             └─────────┘                             └────────┘
```

Each hop is a separate encrypted session with its own keys and mode. A stream that needs PQ must be PQ on **both** hops before any of its data is forwarded (requirement FR-10).

---

## 2. Components and what each is responsible for

| Component (path) | Responsibility |
|---|---|
| `Crypto/` | `crypto_api.h`: single API for KEM (keypair/encaps/decaps), `kdf_derive` (HKDF, per direction), AEAD, `sign`/`verify`. Routes by `session_ctx_t` modes to X25519/ML-KEM-768 and Ed25519/ML-DSA-65. |
| `extern/liboqs`, `extern/libsodium` | Git submodules: PQ and classical primitive libraries. |
| `hal/`, `hal_keccak/`, `fpga_*` | Hardware abstraction over the KR260 FPGA accelerators (AES-GCM via AXI-Lite/DMA, Keccak), with software fallback, cross-process locking (flock) for concurrent sessions, per-process path statistics. |
| `gateway.c` / `gateway/` | The gateway process: runs the handshake, holds the session keys, runs the live **rekey** flow (can change KEM mode mid-session), and (v1) calls the old risk engine. In router mode it relays many devices to many servers. At git HEAD it handles **one peer per process** in the v2 path (see RELAY-1). |
| `server.c` / `server/`, `client.c` | Peer endpoints. `server.c` is the server role, and over `--l2` also plays the *device* role in tests. `client.c` is only a certificate verifier (no record layer). |
| `esp32/`, `firmware/esp32_l2/` | Device firmware (ESP32) with PQ handshake support and on-device measurement harness. No record layer for the v2 stream protocol exists yet (WIRE-6). |
| `session-management/` | Wire protocol (`protocol.h`, `PROTO_VERSION 1`), data channel (`data_channel.h`, AEAD records with sequence numbers), L2 link/stream/discovery, router addressing (`route.h`), adaptive idle timeouts (`idle_timeout.h`). **Owned by another team: risk work may not edit it.** |
| `ca/`, `trust/`, `pki/` | Certificate Authority and trust code: X.509 DER certificates, CA-signed, CertVerify (proof of possession over the transcript), certificate validity checks. Devices/servers have names like `device-01`, `server-a`; the name is the address in router mode. |
| `risk_engine/` | **Risk v1** (frozen, archived). ERS (age/anomaly/tx/key-wear) + DSS -> CRS. Still what the default `gateway` build links. |
| `risk_v2/` | **Risk v2** (this document's subject). Portable ISO C11 core + engine + wire layer + relay logic. Built only behind `-DRISK_V2`. |
| `docs/risk/`, `docs/risk_v1_archive/` | v1 documentation, and a hash-verified archive of v1 (`MANIFEST.sha256`). |
| `docs/risk_v2/` | v2 requirements, status tracker, decisions, protocol docs, phase reports. |
| `tests/risk_v2/`, `tools/risk_v2/` | v2 tests, fixtures, verification scripts. |
| `bench/`, `docs/hw_runs/` | Benchmarks and hardware run logs (AES-GCM DMA, handshake timing). |

**Ownership rule that shapes the risk work.** Risk v2 may only *add* code inside `#ifdef RISK_V2` in other teams' files (`gateway.c` +179 lines, `server.c` +82, `Makefile` +18). The default build must stay byte-identical to HEAD (`tools/risk_v2/prove_default_identical.sh`). v1 must never be edited (`verify_v1_untouched.sh`).

---

## 3. A session end to end (what the risk engine plugs into)

1. **Connect + handshake.** Gateway and peer exchange hellos with capability bit masks (`0x01` classical, `0x02` PQ), run a KEM exchange, derive keys with HKDF, exchange X.509 certificates and CertVerify, confirm with Finished. The negotiated KEM/SIG mode is classical or PQ.
2. **(v2) Session open.** The gateway presents a **device manifest** (signed list of stream types the device may open, bound to its certificate serial) to the engine -> `rv2_open_session`. A bad/expired/foreign manifest means no session.
3. **Streams.** Inside the one encrypted session, data is divided into **streams**. Each record's plaintext starts with a 4-byte `stream_id`. Stream 0 is control (OPEN/CLOSE/ACCEPT/REFUSE). An OPEN carries the **stream type** string (e.g. `ecg-waveform-stream`).
4. **Per-stream decision.** For every OPEN the engine looks up the type in the **registry**, computes `rho`, and returns `none` / `escalate` / `refuse(reason)`.
5. **Escalation.** If the stream needs PQ and the session is Classical, the engine returns `escalate` to exactly one caller. The gateway runs a **fresh ML-KEM-768 exchange inside the live session** using the *existing rekey flow* (`MSG_REKEY_REQUEST`, reason byte `0x03`), keeps the same session id and TCP/L2 connection, and then reports `rv2_escalation_done(ok)`. No data of the PQ stream flows before the switch; other (classical) streams continue.
6. **Both hops.** If a hop's peer cannot do PQ, the stream is **refused with an alert**; it is never silently carried in Classical.
7. **Ongoing.** A daily **calendar tick** and any **policy/registry reload** re-evaluate every open stream; they can only raise modes. A **wear manager** requests rekeys before byte/record limits (this never changes the mode).

---

## 4. Where risk plays a role

Risk answers exactly one question: **"which crypto mode (Classical or PQ) must protect this data?"** It does not do authentication, key derivation, or the cryptographic exchange itself.

| Decision | Who decides | Who executes |
|---|---|---|
| Classical vs PQ for a stream/session, on both hops | **Risk engine** (`rv2_open_stream` etc.) | Gateway (rekey flow) |
| Refuse a stream (undefined type, not in manifest, wrong class/initiator, peer cannot PQ) | **Risk engine** (registry + manifest + capabilities) | Gateway sends REFUSE + alert |
| When to rekey for key wear | Wear manager in `risk_v2` | Gateway |
| Key exchange, key derivation, record encryption | Not risk | `Crypto/`, gateway, HAL |

### 4.1 Risk v1 vs v2 (why there is a v2)

| | **v1 (`risk_engine/`)** | **v2 (`risk_v2/`)** |
|---|---|---|
| Drives the decision with | Session *behaviour*: Environmental Risk Score (age, anomaly, tx rate, key-wear) against a threshold (25 in test config, 40 code default); prototype DSS (data sensitivity 0-100) added later | Declared **data lifetime and impact** of each stream type + a **quantum arrival probability** |
| Timing | Reactive: classical until the score trips (e.g. ~61 min on age alone) | **At stream open**, before any data; plus re-evaluation on calendar/policy change |
| Granularity | One decision per session, one irreversible bit | Per *stream*; session mode = max over streams |
| Parameters | Hand-tuned weights, non-commensurable sub-scores | Three interpretable inputs: curve `F`, horizon `L`, tolerance `q` |
| Status | Frozen, archived, still the default build | New; behind `-DRISK_V2`; not run on a real gateway yet |

The critique (`RISK_CRITIQUE_AND_CALIBRATION.md`) said, in short: for HNDL the "whether PQ at all" decision must be static and based on declared sensitivity; reactive scoring on session behaviour is the wrong tense; weights were non-identifiable; the DSS was near-degenerate (13-15 of 17 types crossed the threshold from DSS alone); and it suggested a "Mosca's-inequality reframing" (its section 7.3). **Risk v2 is the implementation of that reframing.** v1's behavioural signals (anomaly, rate) are deliberately *not* in v2; v2's requirements list dynamic signals (IDS flag, rogue AP, etc.) as a later goal (L-1).

---

## 5. The Risk v2 model, in detail

### 5.1 The idea: Mosca's inequality, made probabilistic

**Mosca's inequality** (Mosca 2018 [unverified citation]): you are in trouble if

```
x + y > z
```

- `x` = **shelf life**: how long the data must remain confidential.
- `y` = **migration time**: how long it takes you to deploy PQ protection.
- `z` = **time until a CRQC exists**.

The classical (deterministic) use picks one number for `z` (e.g. "15 years") and compares. That is what the human labelling exercise uses (section 10: "quantum computer in ~15 years, margin 5 years, so data secret for more than ~10 years is PQ").

**The engine's version is probabilistic**, because `z` is uncertain. Instead of one guess for `z`, it uses a distribution `F(t)` = P(CRQC exists by year `t`). Instead of "is `x+y > z`?", it asks:

> *If I send this data now under classical crypto, what is the probability that a CRQC arrives within its lifetime `L = x + y`, given that none has arrived yet? Is that probability above what I am willing to tolerate for data of this impact?*

Mapping:

| Mosca term | In the engine | Where it lives |
|---|---|---|
| `x` (shelf life) | `horizon` of the stream type -> years via `horizon_years` | registry (label) + policy (years) |
| `y` (migration time) | `y_years` (currently **0**) | policy |
| `z` (CRQC arrival) | the whole curve `F(t)` | policy (`arrival_curve`) |
| "How bad is exposure?" | `tier` -> tolerance `q` | registry (reversibility, aggregation) + policy (`q`) |

### 5.2 The three inputs

**(a) The label (data registry, per stream type)** — *what the data is*:

| Field | Values | Meaning |
|---|---|---|
| `horizon` | `ephemeral`, `short-term`, `long-term`, `permanent` | How long it must stay secret |
| `reversibility` | `recoverable`, `partial`, `irreversible` | How hard disclosure is to undo/mitigate (a password can be rotated; a genome cannot) |
| `aggregation` | `one-off`, `recurring` | Whether repeated samples accumulate into something more revealing (a single reading vs a continuous waveform) |

**(b) The quantum arrival curve (policy, global)** — *how the world is expected to evolve*: `F(t)`, a piecewise-linear cumulative probability, `t` in years since `curve_epoch`.

**(c) The tolerance `q` per tier (policy)** — *how much risk we accept*: the maximum acceptable probability that a quantum adversary can read data of this tier.

| Tier | `q` (current) | Reads as |
|---|---|---|
| low | 0.50 | We accept up to a 50% chance for low-impact data |
| moderate | 0.20 | 20% |
| high | 0.05 | Only 5% for high-impact data |

### 5.3 The computation, step by step

All of this is `rv2_evaluate()` in `risk_v2/src/core/rv2_core.c`. It is pure (no I/O, no globals) and deterministic.

1. **Tier** = `max(tier_from_reversibility, tier_from_aggregation)`.
   - reversibility: recoverable -> low, partial -> moderate, irreversible -> high
   - aggregation: one-off -> low, recurring -> moderate
   - So the worst of the two wins. *Aggregation can raise a tier to moderate but never to high; only irreversibility gives high.*
2. **Lifetime** `L = horizon_years[horizon] + y_years`. Current `horizon_years`: ephemeral 0.02 (~1 week), short-term 1, long-term 10, permanent 50.
3. **Now** `now = (today - curve_epoch) / 365.25` years. The clock is injectable (NFR-10). `curve_epoch` is `2026-10-30`, so `now ≈ 0` today.
4. **Look up** `F(now)` and `F(now + L)` by linear interpolation between knots (exact at knots; `t<=0 -> 0`; `t > last knot -> last value` and a `clamped` flag is set).
5. **Conditional probability** that the CRQC arrives within the window, given it has not arrived yet:
   ```
   P_Q = (F(now + L) - F(now)) / (1 - F(now))
   ```
   Clamped into [0,1]. **Saturation:** if `F(now) >= saturation_threshold (0.99)`, don't divide by ~0; use `P_Q = F(now + L)` and set `saturated`.
6. **Risk ratio** `rho = P_Q / q[tier]`.
7. **Mode** = PQ **iff `rho >= 1.0`** exactly (i.e. `P_Q >= q`), else Classical.

Everything is recorded in the `rv2_eval` struct (tier, `L`, `F(now)`, `F(now+L)`, `P_Q`, `q`, `rho`, saturated, clamped, mode, policy version) so every decision can be explained (FR-5, NFR-5; CLI `rv2_explain`).

> **Rule in one line (from `risk_v2/README.md`):** `tier = max(tier_r, tier_a)`, `L = horizon + y`, `P_Q = (F(now+L) - F(now)) / (1 - F(now))`, `rho = P_Q / q[tier]`, PQ iff `rho >= 1`.

### 5.4 Where the arrival curve comes from (current policy: `2026-10-30-literature-fit`)

The shipped curve is not hand-drawn; it is a fitted distribution sampled at knots. From `policy.json` `_arrival_model`:

- **Source anchors:** Mosca & Piani, *Quantum Threat Timeline Report 2025* (GRI/evolutionQ, dated 9 Mar 2026, 26 experts). CRQC defined as "factor RSA-2048 in < 24 h". Reported: P(within 10 y) = 28-49%, P(within 15 y) = 51-70%. (The policy file says anchors were verified against the GRI report; the literature itself is [unverified] by me — decision D-11 lists it as unverified.)
- **Reading chosen: "optimistic"** = the *upper* ends: `F(10) = 0.49`, `F(15) = 0.70` (i.e. quantum arrives sooner). Rationale recorded in the file: wrongly staying classical costs more than wrongly going PQ.
- **Family:** lognormal in time-since-survey: `ln T ~ Normal(mu, sigma)`, with `mu = 2.3211`, `sigma = 0.7379`, which exactly reproduces the two anchors **[computed: F(10)=0.4900, F(15)=0.7000]**. Median arrival ≈ 10.19 years after the survey.
- **Survey offset (ASSUMED = 1.0 year):** the survey closed about a year before `curve_epoch`. The curve is *conditioned* on "no CRQC yet at the epoch":
  ```
  arrival_curve[s] = (F_ln(s + d) - F_ln(d)) / (1 - F_ln(d)),   d = 1.0
  ```
  i.e. the knot value at `s` is P(CRQC within `s` years of the epoch | none yet). **[computed]** this reproduces the shipped knots (e.g. s=10 -> 0.5411, s=50 -> 0.9855).
- **Shipped knots:** `(0,0) (1,.0129) (2,.048) (3,.1019) (5,.236) (7,.3711) (10,.5411) (12,.6292) (15,.7295) (20,.8364) (25,.8978) (30,.9342) (40,.9704) (50,.9855)`. Interpolation is linear between knots (checked by the authors to give the same decisions as the exact CDF).
- **Alternative readings stored for reference (lognormal params):** pessimistic (late arrival) `mu=2.6913, sigma=0.667`; midpoint `mu=2.5148, sigma=0.7257`; optimistic (shipped) `mu=2.3211, sigma=0.7379`. **[computed]** The midpoint reading gives raw F(10)=0.385, F(15)=0.605, which are exactly the numbers of the *older placeholder* curve (`tests/risk_v2/fixtures/policy_acceptance.json`: knots at 5/10/15 = 0.08/0.385/0.605).

**Two properties of the shipped curve worth knowing [computed]:**
- Its maximum is `F(50) = 0.9855 < 0.99`, so the **saturation branch can never trigger with the shipped curve** (it is exercised only by a test fixture, `policy_saturated.json`).
- Beyond `t = 50` the curve is clamped flat. `permanent` data (L = 50) evaluated at `now > 0` reads `F(now+50)` from the clamped tail. This still gives PQ for all permanent entries (e.g. at `now = 20`, `P_Q = (0.9855-0.8364)/(1-0.8364) = 0.911`).

### 5.5 Worked examples (live policy, now = 0) **[computed from `policy.json`]**

`P_Q` depends only on the horizon at `now = 0`: `F(0.02)=0.0003`, `F(1)=0.0129`, `F(10)=0.5411`, `F(50)=0.9855`.

Full 12-cell table (every horizon × tier):

| Horizon (L) | `P_Q` | low `q=.5` | moderate `q=.2` | high `q=.05` |
|---|---|---|---|---|
| ephemeral (0.02 y) | 0.0003 | 0.001 C | 0.001 C | 0.005 C |
| short-term (1 y) | 0.0129 | 0.026 C | 0.065 C | 0.258 C |
| long-term (10 y) | 0.5411 | **1.082 PQ** | 2.705 PQ | 10.82 PQ |
| permanent (50 y) | 0.9855 | 1.971 PQ | 4.928 PQ | 19.71 PQ |

(`rho` shown; C = Classical, PQ = post-quantum.)

Three examples traced by hand:

1. **`ecg-waveform-stream`** — permanent / irreversible / recurring.
   tier = max(high, moderate) = **high**, `q = 0.05`; `L = 50`; `P_Q = 0.9855`; `rho = 19.7` -> **PQ** at session/stream open. (A device with this type declared in its manifest starts PQ with no escalation; if opened mid-session in a Classical session, it triggers one escalation.)
2. **`device-heartbeat`** — ephemeral / recoverable / recurring.
   tier = **moderate**, `q = 0.20`; `L = 0.02`; `P_Q = 0.0003`; `rho = 0.0015` -> **Classical**.
3. **`equipment-asset-scan`** — long-term / recoverable / one-off.
   tier = **low**, `q = 0.50`; `L = 10`; `P_Q = 0.5411`; `rho = 1.082` -> **PQ** — but only just (see 5.9).

### 5.6 Results over the whole catalogue (32 entries) **[computed]**

Under the **live** policy, **21 of 32** stream types are PQ, 11 Classical.

- **PQ, `rho` 19.71** (permanent/irreversible): ecg-waveform-stream, ppg-pleth-waveform, arterial-pressure-waveform, ventilator-waveforms, patient-vitals-numerics, cgm-glucose-stream, imaging-upload, diagnostic-result, implantable-cardiac-telemetry, genomic-sequence-upload.
- **PQ, `rho` 10.82** (long-term/irreversible): spot-check-reading, infusion-pump-status, medication-administration-event, telehealth-session-audio.
- **PQ, `rho` 4.93:** consent-preference-update (permanent/partial). **`rho` 2.71 (long-term/moderate):** patient-location, audit-log-upload, firmware-image-download, cold-chain-temperature-log. **`rho` 1.97:** implantable-device-identity (permanent/recoverable/one-off).
- **PQ, `rho` 1.082 (marginal):** equipment-asset-scan.
- **Classical:** physiological-alarm, drug-library-update, device-config, battery-sensor-diagnostics, qc-calibration-result (short-term/moderate, `rho` 0.065); device-registration (0.026); device-heartbeat, time-sync, capability-query, ambient-environment-reading (0.001); infection-contact-proximity (short-term/irreversible/recurring -> high, `rho` 0.258).

`tools` to see this: `rv2_registry_report` (prints the table), `rv2_explain` (one decision with all intermediates).

### 5.7 Time dependence: the decision can change as the calendar advances

Because `P_Q` is conditioned on "no CRQC yet", it grows as `now` advances. The engine re-evaluates every open stream on a **daily calendar tick** (`calendar_tick_hours: 24`, host calls `rv2_tick`), on **policy/registry reload**, and at stream open. A stream whose `rho` crosses 1 triggers an escalation with reason `calendar_tick` or `policy_reload`.

**[computed]** Under the live curve the only catalogue entry that ever flips (within 40 years) is **infection-contact-proximity at about year 1.7** (high tier, 1-year horizon: hazard over the next year reaches 5%). The moderate/low short-term and ephemeral types never reach their `q` within 40 years. (Under the older placeholder curve, `equipment-asset-scan` flipped at year 5; the tests T-11/T-12 are written around that behaviour. See 9.2.)

### 5.8 Invariants the design guarantees (each has tests)

- **Monotone:** a stream's mode only rises; a session's mode is the **max over its streams**; closing a stream or reloading a "later/safer" curve **never lowers** it (T-12 late curve, T-16).
- **Empty session = Classical.** A session can also start PQ (`start_pq`, negotiated at connect, or via streams declared at open) with no escalation event.
- **Single escalation:** exactly one `escalate` per session even under concurrent opens (T-18, `IF-4_concurrent_opens_callback_exactly_once_per_session`).
- **Never silently Classical:** if PQ is required and either hop cannot do PQ -> REFUSE + alert (FR-12, T-20).
- **Fail toward PQ (NFR-6):** if policy or registry is missing/invalid at start, the engine is "undecided": every stream is PQ-required (tier logged `unknown`) and refused if PQ is unavailable. A bad *reload* on a running engine keeps the old files (T-29).
- **Deterministic and explainable:** same event sequence + fixed clock = identical decision log (T-30). The log has every input/output and no key material (FR-15).
- **Config is validated:** unknown top-level policy fields rejected (except `_`-prefixed comment keys), duplicate JSON keys rejected, curve must start at (0,0), be strictly increasing in `t` and monotone in `F`, `q ∈ (0,1]`, etc.

### 5.9 Sensitivity and fragility **[computed analysis — not a finding from the repo docs]**

This matters for anyone about to tune or defend the model.

1. **Effectively a 4-way switch on horizon.** At `now = 0` the only things that matter are the horizon (ephemeral/short-term -> Classical, long-term/permanent -> PQ) and, at the boundaries, `q`. Tier changes `rho` by a constant factor but flips the decision only when `rho` is within a factor of 10 of 1. In the 12-cell table, the *only* cells where tier or `q` changes the mode are **short-term × high** (0.258, Classical but 4x from flipping) and **long-term × low** (1.082, PQ by 8%).
2. **The `long-term × low` cell is fragile.** It passes only because `P_Q = 0.5411 > q_low = 0.50`.
   - If `q.low` were ≥ 0.5411 (e.g. 0.55), `equipment-asset-scan` (the only low-tier long-term entry) would flip to Classical. (T-10 in the spec does the mirror image: lowering `q.low` to 0.35 flips a type to PQ.)
   - Under the **midpoint** curve reading the same cell would be `rho = 0.436/0.5 = 0.87` -> Classical, and under the **pessimistic** reading `0.33/0.5 = 0.66` -> Classical. Moderate-tier long-term stays PQ under all three readings (`rho` 2.18 / 1.65 at midpoint / pessimistic).
   - So the choice "optimistic reading" is what decides `equipment-asset-scan`. It is a documented, deliberate, *unsigned-off* choice.
3. **`horizon_years` are coarse.** `long-term = 10` was changed to match a literature window; `permanent = 50` is where the curve ends. Neither has been signed off (D-2).
4. **`q` is not measured.** Nothing derives 0.5/0.2/0.05. They are risk-appetite parameters that must be set by the data owner/compliance; the model makes them *explicit and testable* rather than hiding them in weights.
5. **`y_years = 0`.** Migration time is set to zero, which assumes PQ can be deployed instantly. A real value (device firmware upgrade cycles, FPGA reconfiguration) would shift every `L` up (later goal L-7).
6. **Authentication is out of scope.** PQ vs classical *signatures* have a different threat (forgery at verification time, not HNDL). The engine's mode concerns the key exchange (confidentiality). A PQ-signature calendar is later goal L-6.

---

## 6. The registry and device manifest (the "data registry")

**Files.** `risk_v2/config/registry/medical_catalogue.json` (registry version `2026-10-29-proposed`, 32 medical-IoT stream types) and a per-device signed **manifest**.

**Registry entry fields** (`rv2_entry`): `stream_type` (1-63 chars `[a-z0-9-]`, no leading/trailing/double hyphen), `version`, `title`, `description`, `data_class` (waveform, numeric, event, spot-reading, imaging, config, firmware, telemetry, log), the three labels (`horizon`, `reversibility`, `aggregation`), `contains_patient_identifiers`, `label_rationale`, `approved_by`, `approved_on`, `review_by`, `allowed_classes` (device classes allowed to open it; `["*"]` = all), `initiator` (`device` / `server` / `either`), `standard_ref`, `indicative_rate`/`indicative_bytes` (never read by decisions), `status` (`active` / `deprecated` / `withdrawn`), `fixture` (test-only).

**Validation (all enforced at load, T-29/REJ-1).** Missing or unknown fields are errors; duplicate stream types rejected; `fixture:true` entries rejected outside test mode; `permanent`/`irreversible` entries with `contains_patient_identifiers=false` must have a rationale containing "because" or "reason"; `review_by` in the past is a *warning*, not an error. Every label in the shipped catalogue currently says **`approved_by: "PROPOSED - not reviewed by a data owner"`** (D-10: who plays data owner is open).

**Lookup precedence at stream open** (`rv2_lookup_stream`): `undefined > withdrawn > not_in_manifest > class_not_allowed > wrong_initiator`. Every rejection raises an **alert**; a deprecated type is accepted *with* an alert. The manifest is checked only for **device-opened** streams (server-opened ones, e.g. firmware push, are checked against registry, class and initiator).

**Manifest** (`rv2_manifest`): `device_id`, `device_class`, `certificate_serial`, `stream_types[]`, `registry_version`, `issued_by`, `issued_on`, `expires_on`, `signature`. It never carries sensitivity labels (the gateway registry is the only source of labels; devices stay thin). It is verified at session open: Ed25519 signature over canonical text `rv2-manifest-v1` of all fields except the signature (real verifier via `Crypto/include/crypto_api.h`, tool `rv2_manifest_tool keygen|sign|check`), bound to the presented certificate serial, not expired. **Gap:** the serial currently comes from `--risk-v2-cert-serial`, not the live peer certificate (needs a 4-line read-only hook in handshake step 10, owned by the gateway owner).

---

## 7. The engine, relay and wear manager (how decisions are executed)

**Public API (`risk_v2/include/risk_v2.h`).**

| ID | Function | Purpose |
|---|---|---|
| IF-1 | `rv2_open_session` | Check manifest; create session; optionally declare streams (set starting mode, no escalation) |
| IF-2 | `rv2_open_stream` | Look up, evaluate, return `none` / `escalate` / `refuse(reason)` + `data_allowed` |
| IF-3 | `rv2_close_stream`, `rv2_close_session` | Never lower the mode |
| IF-4 | `rv2_engine_cfg.escalate` callback (or call `rv2_escalation_done` yourself) | Gateway runs the key exchange; failure refuses the triggering stream |
| IF-5 | `rv2_set_capability` | Per hop (device / upstream) can-PQ report |
| IF-6 | `rv2_reload`, `rv2_tick` | Atomic policy/registry swap, calendar re-evaluation; return events the gateway must act on |
| IF-7 | `rv2_query_stream` | Full explanation record |
| IF-8 | `rv2_notify_rekeyed`, `rv2_account_traffic` | Wear counters |

**Engine facts.** One internal mutex held only for short pure computation, never across an escalation (measured ~100k-325k ops/s with 8 threads; NFR-7). The escalate callback runs *outside* the lock and may re-enter. Concurrent PQ opens while an escalation is in flight get `none` with `data_allowed=0` and must hold data until `rv2_stream_data_allowed()` returns 1. If a re-evaluation needs PQ but a hop cannot, the stream is closed with alert `peer_cannot_pq` rather than continuing in Classical. If a re-evaluation event array is too small, the session is skipped and logged `reeval_truncated`, then retried at the next tick.

**Wire layer (`rv2_wire`, one hop).** Record plaintext = `[stream_id u32 LE][payload]`, inside the existing AES-GCM record (frame type, record header, AD `[0x10][seq]`, keys and handshake unchanged). Control stream 0: `OPEN [1][id 4][initiator 1][type_len 1][type]`, `CLOSE [2][id 4]`, `ACCEPT [3][id 4]`, `REFUSE [4][id 4][reason 1]`. Device-opened ids have the top bit clear; server-opened set. Limits (all PLACEHOLDER): 32 streams/session, 5 s held-stream timeout, 256 unopened-stream drops then close. Any failure during escalation closes the session and sends nothing more. **A v1 build and a `RISK_V2` build do not interoperate** (no negotiation, by design).

**Relay (`rv2_relay`, both hops).** Pure logic, no sockets. One engine session covers both hops; each stream is decided once; a PQ stream escalates *both* hops before the OPEN is forwarded; ACCEPT reaches the opener only after the other hop's peer accepts; every data record is dropped unless the stream is open on both hops, the engine allows it, and (if PQ) both hops really run PQ (counted as `violations`).

**Wear manager (`rv2_wear`).** Per-session byte/record counters, request a rekey at `request_fraction` (0.9) of `bytes_limit` (2^32) or `records_limit` (2^20), counters saturate not wrap, **never changes the session mode** (T-21 shows a wear rekey leaves a Classical session Classical). `wear_rekey_fresh_exchange=false` = derive only (open decision D-5).

---

## 8. Requirement IDs you will see everywhere

`FR-n` functional requirement, `IF-n` interface, `NFR-n` non-functional, `T-n` acceptance test, `COV-n` registry coverage, `REJ-1` rejection fixtures, `PROF-1` ten device profiles, `API-1`, `WIRE-n` wire layer, `RELAY-n`, `L-n` later goals, `D-n` open decisions, `Q-n` open questions. The full text is in `docs/risk_v2/REQUIREMENTS.md`; the live tracker is `docs/risk_v2/STATUS.md` (98 IDs; `tools/risk_v2/status_check.sh` verifies that every "Done" row names tests that exist).

---

## 9. Validation status

### 9.1 What was reported verified (2026-10-30, per `STATE.md`/`PHASE_6.md`)

`tools/risk_v2/run_all_tests.sh` -> `RV2 SUMMARY: 441 passed, 0 failed, 0 skipped-suites`; `verify_v1_untouched.sh`, `status_check.sh`, `prove_default_identical.sh`, `check_portable_core.sh` all PASS. Coverage includes: T-1..T-24, T-29..T-32, HNDL harness with the real Crypto API (T-21/22/23: classical records decrypt with a leaked key, PQ/post-escalation records do not, no (key, nonce) reuse across the switch), 10 device profiles, every catalogue entry, every rejection reason.

**Measured cost (placeholder population of 268 devices, 100 records/stream, on a Mac, CPU only, no network):** all-Classical 268 sessions / 17,152 key-exchange bytes; risk-v2 88 sessions escalated (32.8%) / 261,248 bytes; all-PQ 608,896 bytes. Escalation latency ≈ 0.1 ms (CPU only). The 33% share comes from the placeholder mix and is **not a finding about any hospital**.

### 9.2 Caveat discovered while writing this document (please re-run the tests)

- The suite's green run was recorded on 2026-10-30; the committed policy afterwards is the literature-fit curve. Many tests deliberately use a **frozen** policy copy (`tests/risk_v2/fixtures/policy_acceptance.json`: knots `(5, .08) (10, .385) (15, .605)`) so math tests don't depend on `config/policy.json`.
- But some tests read the **live** policy (`CFG("policy.json")`), and some expected values were authored under the old numbers. **[computed]** under the live policy `equipment-asset-scan` has `rho = 1.082` (PQ), whereas `tests/risk_v2/expected_modes.json` still lists it as `"classical"`, the `Asset tag` profile in `tests/risk_v2/device_profiles.json` expects no escalation for it, and `COV-3` expects it to have `rho ∈ [0.5, 1)` (the COV-3/COV-4 checks use the frozen policy, but COV-5, `catalogue_expected_modes_match_policy` and the profile/replay tests use the live one).
- **So `catalogue_expected_modes_match_policy` (and likely COV-5 and the Asset-tag profile test) probably fail against the current committed policy.** I could not run the suite (no C compiler on this machine), so this is a prediction from reading the code, not a test result. Treat "441 passed" as *true for the previous policy*. Fix = regenerate `expected_modes.json` and the profile expectations after the owner signs off the policy, or pin those tests to a frozen policy.
- `STATE.md` has not been updated for the policy change.

### 9.3 Not verified / not built

- `gateway_v2` / `server_v2` have **never been built or run** (the dev machine had no Linux/PKI); the Linux build of `risk_v2` is untested.
- `server.c` at the merge HEAD `7da712c` was reported **not to compile** (stray lines `if (argc > 1) host = argv[1]; if (argc > 2) port = atoi(argv[2]);` in `run_session`; `oqs_sha3_hw_install` block probably belongs in `main`). Pre-existing, not fixed by the risk work. It may have been fixed in later merges; check.
- **Blocked on other owners:** device firmware with a record layer (WIRE-6), a two-session gateway so the relay can run (RELAY-1; `gateway.c` handles one peer per process), live manifest-to-certificate binding, and FR-9's "new keys from the new PQ secret **and** the old context" (needs a key-derivation change; today the new keys come from the fresh ML-KEM secret only, which is still not derivable from the classical secret).
- **Deferred by design:** downgrade resistance (NFR-1, T-25), replay resistance (NFR-2, T-26, T-27, T-28), mode bound into the confirmation MAC (IF-11).
- **Later goals:** operator override (FR-14), dynamic escalation signals (L-1), per-patient label overrides (L-2), fitted `q`/curve scenarios (L-3), measured cost model (L-4), FPGA acceleration (L-5), PQ-signature calendar (L-6), device migration time `y > 0` (L-7), reject sessions when hardware lacks PQ capacity (L-8), baseline comparison with the Singamaneni & Kadry style score (L-9), cross-session device history (L-10).

---

## 10. The human-labelling experiment (current evaluation work)

`label_session_types.md` (repo root, untracked) is the **answer key** for comparing methods. A person (not Claude, not the old formula) labels each of 32 session types `PQ` / `Classical` / `Unsure` *without looking at the registry's horizon/reversibility/rationale*, using the deterministic Mosca assumptions "CRQC in ~15 years, safety margin 5 years -> data secret for more than ~10 years is PQ". The plan: run the old method (threshold 25 or 40) and the new method ("Jev" in that file; D-9 says the meaning of "JEV" is unknown to the engine docs) on each row and report disagreements split into "patient data left exposed" (dangerous) and "PQ when not needed".

The file as it currently exists is filled in. I do not know who filled it. **[computed]** comparing those labels to the engine under the live policy:

| Type | Human label | Engine (live policy) |
|---|---|---|
| firmware-image-download | Classical | **PQ** (`rho` 2.71; labelled long-term/partial) |
| equipment-asset-scan | Classical | **PQ** (`rho` 1.082; marginal) |
| cold-chain-temperature-log | Classical | **PQ** (`rho` 2.71; labelled long-term/recurring) |
| physiological-alarm | PQ | **Classical** (`rho` 0.065; labelled short-term/partial) |
| patient-location, consent-preference-update | Unsure | PQ |
| infection-contact-proximity | Unsure | Classical (`rho` 0.258) |

Excluding the 3 Unsure rows, 29 rows carry a hard label and 25 of them agree with the engine. The one dangerous direction (data exposed) is `physiological-alarm`. These disagreements are exactly the registry-label questions the data owner must settle; they are a *labelling* difference, not an arithmetic one.

---

## 11. Open decisions and traps for a new contributor

**Open decisions (conservative default in brackets)** — full list in `docs/risk_v2/DECISIONS.md`:
D-2 sign-off of `q` and the horizon years [PLACEHOLDER]; D-3 arrival-curve source [now literature-fit, optimistic reading, survey offset 1.0 assumed]; D-4 peer cannot do PQ [refuse]; D-5 wear rekey on PQ sessions: derive only vs fresh exchange [derive only]; D-6 device allow-list source [registry + manifest]; D-7 tick frequency [24 h]; D-8 same type opened twice [one stream per instance]; D-9 meaning of "JEV" [unknown]; D-10 who is the data owner signing labels [open; all labels PROPOSED]; D-11 literature facts (NIST IR 8547, CSWP 39, Babbush et al. 2026, Mosca 2018, FIPS 203, RFC 8446 s5.5, SP 800-38D) [UNVERIFIED]; Q-3 manifest `registry_version` mismatch [ignored]; the `sequencer` class was added to `qc-calibration-result`'s `allowed_classes` to make a profile run (needs data-owner confirmation).

**Traps**
- Never present `q`, `horizon_years`, the curve or any label as measured or approved. They are placeholders/policy choices; the model's job is to make them explicit and testable.
- "Reactive on behaviour" was the v1 idea and was the thing rejected. Don't reintroduce session-behaviour scores as the PQ-or-not driver.
- The engine decides; it must not do the key exchange. The gateway must not decide.
- Don't edit v1 or other teams' files except additions inside `#ifdef RISK_V2`. Previous working rules for the risk effort: no git writes by tooling, stop at each phase gate, update `STATUS.md` in the same change as code.
- Strict ISO C11 in `risk_v2/src/{core,registry,engine,rekey,wire}` (NFR-9, checked by `check_portable_core.sh`); OS-specific things (clock, files, mutex) live in `src/adapters/`.
- `RISK_SYSTEM.md` (v1 source of truth) must stay unchanged; it lives at `docs/risk/RISK_SYSTEM.md`, archived at `docs/risk_v1_archive/`.
- Repo scripts assume Linux/macOS (`make`, `gcc`, libsodium, liboqs). On the Windows dev machine used for this write-up there was no `gcc`/`make`.

---

## 12. Files to attach (in priority order)

**Attach alongside this document (core, risk v2):**
1. `docs/risk_v2/STATE.md` — one-screen current state (stale w.r.t. the policy change; see 9.2).
2. `risk_v2/config/policy.json` — **the** policy: arrival curve, `horizon_years`, `q`, `y_years`, saturation, tick, wear, and the `_arrival_model` provenance block.
3. `risk_v2/config/registry/medical_catalogue.json` — the 32-entry data registry (labels, rationale, allowed classes, initiator).
4. `docs/risk_v2/REQUIREMENTS.md` — every FR/IF/NFR/T/COV requirement and the assumptions A1-A5.
5. `docs/risk_v2/DECISIONS.md` — open decisions and why things are the way they are.
6. `docs/risk_v2/STATUS.md` — requirement-by-requirement status with test names as evidence.
7. `risk_v2/src/core/rv2_core.c` and `risk_v2/include/rv2_core.h` — the whole rho rule in ~60 lines.
8. `risk_v2/src/engine/rv2_engine.c` and `risk_v2/include/rv2_engine.h` — sessions, streams, escalation, re-evaluation, NFR-6.
9. `risk_v2/include/risk_v2.h` and `risk_v2/README.md` — public API and layout.

**Attach if the new project will work on integration / wire:**
10. `docs/risk_v2/PROTOCOL_5A.md` — what was actually implemented on the wire. (`PROTOCOL_PROPOSAL.md` is the earlier *draft*, not approved; `PROTOCOL_5A.md` wins.)
11. `risk_v2/include/rv2_wire.h`, `rv2_relay.h`, `rv2_registry.h`, `rv2_wear.h`.
12. `docs/risk_v2/phase-reports/PHASE_6.md` (evaluation results and full file list), `PHASE_5A.md`, `PHASE_5B.md`.

**Attach if the new project will work on evaluation / the thesis argument:**
13. `label_session_types.md` — the human answer key (section 10).
14. `RISK_CRITIQUE_AND_CALIBRATION.md` — adversarial critique of v1 that motivated v2 (~78 KB; the verdict page, sections 1-4 and the Mosca reframing in section 7.3 are the key parts; Parts II-III on calibration are still open work).
15. `tests/risk_v2/expected_modes.json`, `tests/risk_v2/device_profiles.json`, `tests/risk_v2/fixtures/policy_acceptance.json` (the old placeholder policy, useful as a comparison point for the curve change).

**Attach for project context only if needed:** root `README.md` (build + demo + router mode), `CHANGES_PLAN.md` (certificate/CertVerify design), `docs/risk/RISK_SYSTEM.md` (v1 single source of truth, 67 KB — only if comparing against v1), `docs/hal_audit.md` / `docs/stage2_bringup_plan.md` / `docs/esp32_pq_bringup.md` (hardware).

**Not needed:** `docs/risk_v1_archive/**` (hash-verified copy of v1), `risk_engine/**`, `extern/**`, `docs/hw_runs/**`.

---

## 13. Glossary

- **HNDL** — harvest-now, decrypt-later.
- **CRQC** — cryptographically relevant quantum computer (here: can factor RSA-2048 in under 24 h).
- **Mosca's inequality** — `x + y > z` (shelf life + migration time exceeds time to quantum computer).
- **Horizon / `L`** — how long the data must stay confidential, plus `y`.
- **Arrival curve `F(t)`** — cumulative probability a CRQC exists by `t` years after `curve_epoch`.
- **`P_Q`** — probability a CRQC arrives during the data's lifetime, given none exists now.
- **`q`** — acceptable exposure probability for the tier. **`rho = P_Q / q`**; PQ iff `rho >= 1`.
- **Tier** — low / moderate / high impact = max of reversibility and aggregation tiers.
- **Stream** — a typed, id-tagged data flow inside one encrypted session. **Escalation** — live Classical -> PQ upgrade of an existing session through the rekey flow.
- **Manifest** — signed list of stream types a device may open, bound to its certificate.
- **ERS / DSS / CRS** — v1 Environmental / Data-Sensitivity / Combined Risk Scores.
- **Wear** — bytes/records encrypted under one key; the wear manager asks for a rekey before limits.
