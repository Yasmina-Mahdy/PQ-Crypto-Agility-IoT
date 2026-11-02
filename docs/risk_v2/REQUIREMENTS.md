# Risk Engine v2 - requirements

Single source of requirement wording. Copied from `CLAUDE_CODE_RISK_V2_PROMPT.md` sections 6, 8, 9.2-9.4 (section numbers of that prompt). Goal: for every data stream decide classical X25519 vs post-quantum ML-KEM-768 per session on both hops, raise the mode live when a more sensitive stream opens, never lower it. Out of scope: DoS, hybrid mode, FPGA acceleration of the engine, device-side changes, fitting q or the curve to data. Deferred (tracked, not built): downgrade and replay resistance. Threat model: passive recorder with a future quantum computer; devices and servers trusted (A2).

Assumptions: A1 passive recorder with a future quantum computer. A2 devices and servers are not compromised; gateway and its CA are trusted. A3 registry and policy files are protected and changed only by the operator. A4 prototype on a Linux PC, FPGA later. A5 the data owner configures application-specific parameters; every device is provisioned with its stream types and the gateway registry already defines them.

Known limitations (stated, not hidden): traffic analysis; quantum forgery of certificates (needs a PQ-signature calendar); weak randomness; gateway bugs; misclassified stream types; q and the arrival curve are policy choices, not measured facts.

### FR-1
Registry with validated labels and initiator; one registry for device- and server-opened streams (section 5.3).

### FR-2
Reject undefined types: session request refused with reason code and alert; no default sensitivity. (Hardware-capacity refusal is later goal L-8.)

### FR-3
Device allow-list: a device opening a type outside its manifest/class, or the wrong initiator, is refused with an alert.

### FR-4
Many streams per session, each with a session-unique stream_id, type, initiator, open time and state; open/close at any time.

### FR-5
Per-stream evaluation stores tier, L, F values, P_Q, q, rho, mode for explanation.

### FR-6
Session mode = highest active stream mode; empty session = Classical; closing a stream never lowers it.

### FR-7
Policy as data: curve, horizons, q, y, thresholds from the policy file; reload re-evaluates active sessions; each decision records the policy version.

### FR-8
Escalation on stream open: a stream (opened by device or server side) whose mode is PQ in a Classical session returns escalate; no data of that stream before the session is PQ; other streams continue.

### FR-9
Escalation procedure (gateway executes, engine requires): fresh ML-KEM-768 exchange inside the live session; new keys from the new PQ secret AND the old context; switch at an agreed record number; confirm; same session id, connection not torn down. A key refresh derived only from the classical secret does not count. Resumption never carries classical key material into a PQ session.

### FR-10
Both hops: PQ on one hop requires PQ on the other before that stream's data is forwarded; else FR-12.

### FR-11
Re-evaluation triggers: stream open, policy/registry reload, calendar tick (daily default). Re-evaluation can only raise the mode.

### FR-12
Capability refusal: needs PQ and a peer cannot -> refuse with reason code and alert; never silently run on Classical.

### FR-13
Wear rekey manager: per-key bytes/records, request rekey before limits; never changes the session mode.

### FR-14
Operator override (force PQ for a device/type/gateway): LATER.

### FR-15
Decision log with all inputs and outputs; no key material.

### IF-1
Open session.

### IF-2
Open stream (session id, stream id, stream type, which side opened it) -> stream mode, session mode, action none/escalate/refuse(reason).

### IF-3
Close stream/session (never lowers mode).

### IF-4
Escalation callback, once per session, with session id, triggering stream id, reason; gateway reports success/failure; failure refuses the triggering stream.

### IF-5
Capability report per peer.

### IF-6
Policy/registry reload (validate, atomic swap, re-evaluate; invalid file keeps old).

### IF-7
Query explanation record.

### IF-8
Rekey notification (resets wear counters).

### IF-9
Wire: authenticated stream-open message with stream_id, stream_type. (Needs session-management agreement; blocked on D-1.)

### IF-10
Wire: stream_id inside the authenticated data of every record. (Needs session-management agreement; blocked on D-1.)

### IF-11
Mode bound into the confirmation MAC: DEFERRED.

### NFR-1
Downgrade resistance: DEFERRED.

### NFR-2
Replay resistance: DEFERRED.

### NFR-3
After escalation the PQ keys are not derivable from the classical secret alone; old keys erased.

### NFR-4
Stream declarations and mode changes accepted only when authenticated under the current keys.

### NFR-5
Determinism and explainability.

### NFR-6
Failure behaviour: if the engine cannot decide (policy/registry missing or invalid), high-tier or unknown streams are PQ-required and refused if PQ is unavailable; existing sessions keep their mode.

### NFR-7
Concurrency: safe for many sessions/streams; report a measured number.

### NFR-8
Cost visibility: an escalated session does two key exchanges; measure both, plus latency stream-open -> first PQ record.

### NFR-9
Portable core (plain C11, no OS-specific calls; time, files, threads behind adapters).

### NFR-10
Injectable time and policy.

### NFR-11
Documentation; RISK_SYSTEM.md stays unchanged.

### L-1
Dynamic escalation signals (IDS flag, rogue AP, compliance deadline, peer gains PQ).

### L-2
Per-patient/ward label overrides.

### L-3
Fitted q and curve scenarios.

### L-4
Measured cost model.

### L-5
FPGA acceleration.

### L-6
PQ signatures (ML-DSA) calendar.

### L-7
Device-side migration time (y > 0).

### L-8
Reject sessions when hardware lacks PQ capacity.

### L-9
Baseline comparison with the Singamaneni & Kadry style score.

### L-10
Cross-session device history (not defensible alone).

## Acceptance tests (placeholder policy, now = year 0 unless stated; tests must recompute from files)

### T-1
ephemeral/recoverable/recurring -> moderate q0.20, P_Q 0.0003, rho 0.002, Classical

### T-2
short-term/recoverable/one-off -> low q0.50, P_Q 0.016, rho 0.03, Classical

### T-3
short-term/partial/one-off -> moderate q0.20, P_Q 0.016, rho 0.08, Classical

### T-4
long-term/recoverable/one-off -> low q0.50, P_Q 0.385, rho 0.77, Classical

### T-5
long-term/recoverable/recurring -> moderate q0.20, P_Q 0.385, rho 1.93, PQ

### T-6
long-term/irreversible/one-off -> high q0.05, P_Q 0.385, rho 7.7, PQ

### T-7
permanent/recoverable/one-off -> low q0.50, P_Q 0.93, rho 1.86, PQ

### T-8
permanent/irreversible/recurring -> high q0.05, P_Q 0.93, rho 18.6, PQ

### T-9
Type not in registry: session request rejected, alert.

### T-10
Boundary: change only q.low to 0.35 -> T-4 rho 1.10 -> PQ after policy reload.

### T-11
Calendar drift: T-4 at year 0 Classical; at year 5 (F(5)=0.08, F(15)=0.605, P_Q=0.57, rho=1.14) daily tick escalates with reason calendar_tick.

### T-12
Curve shift: early-arrival curve flips streams whose rho crosses 1 (reason policy_reload); late-arrival curve changes nothing already PQ (no downgrade).

### T-13
Saturation: F(now) >= 0.99 uses F(now+L), no division by ~0.

### T-14
Mid-session stream open: heartbeat session (Classical); at 60 s device opens ECG: IF-2 returns escalate; no vitals record before the switch; heartbeat keeps flowing; session id and connection unchanged; exactly one escalation callback.

### T-15
Session mode is the maximum: heartbeat, config, ECG in any order -> PQ once ECG is open.

### T-16
No downgrade: close ECG; session stays PQ.

### T-17
Second high-tier stream in a PQ session: no second escalation.

### T-18
Two high-tier streams open at the same instant in a Classical session: exactly one escalation.

### T-19
Device allow-list: a heartbeat-only device declares ECG: refused with reason, alert, session mode unchanged.

### T-20
Both hops: device-gateway PQ, upstream peer cannot PQ: stream refused, alert, nothing forwarded in Classical.

### T-20b
Server-initiated: server side opens firmware-image-download in a Classical session: escalate before the first byte; undefined server-side type rejected.

### T-21
After a wear rekey a classical session is still Classical (HNDL harness decrypts it); after escalation it does not.

### T-22
HNDL harness: classical records decrypt with the leaked key (positive control); PQ and post-escalation records do not.

### T-23
Across the switch, no (key, nonce) pair repeats.

### T-24
Peer killed mid-escalation: triggering stream refused; session closed or on old keys; no half-switched state.

### T-25
Downgrade: DEFERRED.

### T-26
Replay: DEFERRED.

### T-27
Reorder: DEFERRED.

### T-28
Stale resumption: DEFERRED.

### T-29
Bad policy or registry (missing field, non-monotone curve): rejected, old stays active, error logged.

### T-30
Determinism: same event sequence + fixed clock twice -> identical logs.

### T-31
Hospital trace evaluation.

### T-32
Registry coverage suite: every catalogue entry, fixture, profile, rejection case.

## Registry coverage, rejection, profile and API items

### COV-1
All 12 horizon x tier cells have at least one entry (the fixture counts only for ephemeral/high).

### COV-2
All six tier paths appear (capability-query, device-heartbeat, device-config, physiological-alarm, medication-administration-event, ecg-waveform-stream).

### COV-3
At least one entry with rho in [0.5,1) (equipment-asset-scan) and one in [1,2.5] (cold-chain-temperature-log).

### COV-4
Extremes asserted exactly: lowest rho capability-query (0.0006), highest rho 18.6.

### COV-5
Single-label pairs differ in mode where predicted (equipment-asset-scan vs cold-chain-temperature-log; infection-contact-proximity vs infusion-pump-status; implantable-device-identity vs equipment-asset-scan).

### COV-6
Expected modes read from expected_modes.json; a policy change that flips a type fails the test and prints which types flipped.

### REJ-1
Rejection fixtures: undefined, withdrawn, deprecated (accepted+alert), not in manifest, class not allowed, wrong initiator, manifest expired/bad signature/other certificate, bad registry files (old stays), fixture:true in deployed registry fails.

### PROF-1
Ten device profiles (section 9.4) as scenario tests from tests/risk_v2/device_profiles.json.

### API-1
Stable public header include/risk_v2.h for IF-1..IF-8 with documented ownership and thread-safety, plus mock-gateway harness.

## Phase 5a items (stream layer inside the encrypted record plaintext)

### WIRE-1
Stream table cap: a session holds at most RV2_WIRE_MAX_STREAMS open or held streams (placeholder 32); a further STREAM_OPEN is refused `table_full` without reaching the engine.

### WIRE-2
Strict type validation: STREAM_OPEN has exact length, a valid initiator byte and a type of 1..63 chars [a-z0-9-] with no leading/trailing/double hyphen; anything else is refused `malformed` and never reaches the engine.

### WIRE-3
Held-stream timeout: a stream held while an escalation runs is refused `held_timeout` after RV2_WIRE_HELD_TIMEOUT_MS (placeholder 5000 ms) and removed from the engine.

### WIRE-4
The default build (no -DRISK_V2) of gateway.c, server.c and the Makefile is byte-identical to git HEAD, and no other team's file changed.

### WIRE-5
Negative tests: tampered encrypted stream id, replay, reorder, truncation, stale-epoch record, data on unopened stream, duplicate id, wrong-role initiator, endless unopened-stream data.

### WIRE-6
Device side: the device peer announces its stream types (STREAM_OPEN). In this repo the device role over --l2 is server.c; `client.c` has no data path.

### WIRE-7
Manifest signature verified with the real Ed25519 verify() from Crypto/include/crypto_api.h (issuer key from file), with a signing/check tool.

### RELAY-1
The relay logic (rv2_relay) is joined to two real gateway connections (device hop and upstream hop) in the gateway process. Today `gateway.c` handles ONE peer per process, so this needs a two-session gateway that does not exist.

### RELAY-2
Relay logic (module level): one engine decision per stream for both hops, PQ stream escalates both hops before anything is forwarded, ACCEPT only after the other hop accepts, nothing forwarded in Classical for a PQ stream, any hop failure closes the session.

## Phase 7: unknown stream type at open, JEV labelling at enrolment, evaluation (added 2026-11-02)
JEV classifies the data; the registry and rho decide the mode. These IDs were added with the Phase 7 work; the design is in `PHASE_7_PROPOSAL.md`.

### UNK-1
Unknown stream type with a description at OPEN (device-opened) is parked: no ACCEPT, no data (data_allowed 0), alert raised; the engine never calls JEV or the network.

### UNK-2
When the registry learns the type (rv2_reload), rho decides the parked stream: PQ escalates once then accepts; Classical is accepted; a session mode is never lowered.

### UNK-3
Label error, invalid output or timeout: the stream is PQ-required (tier unknown), escalated, refused only if a hop cannot do PQ. Never Classical.

### UNK-4
Manifest rule: the exemption applies only to types undefined in the registry; a known type outside the manifest is still refused; the new entry's allowed_classes is the enrolling class; server-opened unknown types are never parked.

### UNK-5
Wire protocol version 2: OPEN may carry a stream declaration after the type, `[desc_len 2 LE][CBOR map]` (RFC 8949: key 1 stream_type, 2 device_type, 3 fields, 4 department, 5 optional direction; 11073-10101 codes as uint, otherwise text). Decoding is strict (unknown or repeated keys, wrong types, indefinite lengths, non-shortest integers, trailing bytes, desc_len over 512, stream_type different from the OPEN type: all MALFORMED). A v1 OPEN is unchanged; device text is restricted to a safe charset and fixed limits. The handshake is not touched; the declaration travels inside the existing encrypted records.

### UNK-6
Limits: at most RV2_MAX_PENDING (4) parked streams per session; label timeout configurable and longer than the held timeout; CLOSE on a parked stream drops it.

### UNK-7
Determinism: same input and versions give the same decision log for the unknown-type path.

### LABEL-1
Gateway-side labelling adapter (POSIX, src/adapters): runs enroll_type.py as a child with an argv array (no shell), one job at a time on the latest applied registry, kills a job past its timeout, applies results with rv2_reload.

### LABEL-2
Enrolment tool enroll_type.py: 4 facts to a validated registry entry via JEV and a frozen mapping; never edits an existing entry; JEV failure writes nothing (exit 3); H-strict switch; auditor mode that never writes a registry; answer cache; raw answers kept; optional manifest signing after the registry is written.

### LABEL-3
End to end with the real enroll_type.py and the MOCK Jev server: unknown type enrolled and decided by rho; JEV down gives PQ-required and adds nothing to the registry. (Real-model runs: pending the GPU machine.)

### LABEL-4
Unknown-type handling in the two-hop relay (rv2_relay still refuses an unknown OPEN).

### EVAL-1
Evaluation harness E1-E8 with Wilson intervals, exact McNemar, provenance columns, mock outputs kept apart, and a freeze gate (real runs refuse to start unless the JEV thresholds, mapping, question set, test sets, registry v0 and policy match frozen.json). Tooling done; real-model results pending the GPU machine.

### EVAL-2
Test sets S1, S2 (60 seeded draws), S5 (203 perturbations) generated deterministically; S3 is an empty template for a person who has not seen the catalogue; S4 is a written attack tree.
