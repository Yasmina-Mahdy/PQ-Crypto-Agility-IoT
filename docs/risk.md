# Risk engine and JEV

## The risk engine (hybrid model)

**Inputs per stream type** (registry `risk/config/registry/medical_catalogue.json`, 32 types):
`horizon` (ephemeral / short-term / long-term / permanent), `reversibility` (recoverable / partial /
irreversible), `aggregation` (one-off / recurring), plus `allowed_classes`, `initiator`, `status` and the
approval fields.

**The decision** (`risk/src/core`):
```
tier = f(reversibility, aggregation)          low / moderate / high
L    = horizon_years[horizon] + y             secrecy horizon + migration time
P_Q  = (F(now+L) − F(now)) / (1 − F(now))     probability a quantum computer arrives within L (F = arrival curve)
rho  = P_Q / q[tier]                          q = tolerated probability for the tier
PQ  iff  rho ≥ 1                              (saturation: when F(now) ≥ 0.99, P_Q = F(now+L))
```
All numbers live in `risk/config/policy.json`: curve, horizons, `y`, `q`, wear limits and tick. **Every value is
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
`--bg-slots N`, `--jev-timeout`, `--jev-retry` (see [build-and-run.md](build-and-run.md)).

**Engine rules** (`risk/include/rv2_engine.h`):
- Session mode = the highest mode of its streams; it **never goes down** (not on CLOSE, not on reload).
- Exactly one escalation runs per session; other PQ streams wait for it.
- If the engine cannot decide (no policy or registry loaded), every stream is PQ-required.
- If a hop cannot do PQ, a PQ stream is refused, never downgraded.
- **Manifests:** a signed list of the stream types a device may open, plus its device class. Signature (Ed25519
  issuer key) and expiry are checked; the gateway binds it to the authenticated certificate **by name**
  (`device_id` = the certificate's name). Device-opened streams must be in the manifest (except `undefined`
  streams, [risk.md](risk.md)).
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

**Go deeper:** `docs/risk/REQUIREMENTS.md`, `STATUS.md`,
`risk/README.md`, tools `rv2_explain`, `rv2_registry_report`, `rv2_replay`.

## JEV: labelling streams the registry does not know

**JEV** is the Open-Jev-9B model (Qwen3.5-9B with a LoRA adapter and a decision head) served on the GPU PC
(`JEV_URL`, default `http://127.0.0.1:8791/v1/systemone`). It never decides a mode; it only answers questions about
the data. Those answers are mapped to registry labels.

**Flow** (gateway `rv2_gw_labels` → adapter `rv2_label` → `tools/risk/jev/enroll_type.py`):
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

**Go deeper:** `docs/risk/RESULTS.md` (the real-model evaluation), `docs/risk/S4_ATTACK_TREE.md` (attacks on this path).

## How risk drives negotiation, end to end

| Peer | Step 2 (before the handshake) | After authentication | Data phase |
|---|---|---|---|
| speaks the stream layer, `--manifest` given | engine session opened from the manifest; mode = highest of the **declared** streams (CLI positional types), else Classical | manifest bound to the certificate name | every OPEN decided; PQ streams escalate live |
| no stream layer (device firmware), `--manifest` given | mode = highest over **every type in its manifest** (it may send any of them) | bound | records flow at that mode; tick/reload may escalate |
| identity unknown before auth (`--manifest-dir`, router), peer **without** the stream layer | the last decision for that L2 address, else PQ if offered | manifest `<name>.json` loaded, bound, decided; **escalated before any of its data is read** if needed | as above |
| identity unknown before auth (`--manifest-dir`, router), peer **with** the stream layer | Classical (each stream decides) | manifest bound; session opened with no declared streams | every OPEN decided for **this device's session only**; escalation rekeys only that hop |
| fixed (`--device-mode`, router server connections) | the fixed modes | no engine session | — |
| no / bad / foreign manifest | — | **refused (fail closed)** | — |
| PQ needed, peer did not offer PQ | refused with `GW_ERR_PEER_KEM_CAP` (`MSG_ERROR` to the peer) | | |

**Go deeper:** `docs/risk/GATEWAY_INTEGRATION.md`, `gateway.c` (`step2_evaluate_risk`, `rv2_gw_open`,
`rv2_gw_attach`, `rv2_gw_step`).
