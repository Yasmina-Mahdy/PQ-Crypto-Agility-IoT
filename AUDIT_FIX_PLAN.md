# Fix plan from the architecture audit (2026-11-19)

**For Claude Code.** Source: `build/audit/ARCHITECTURE_AUDIT.md` (commit `ff7a8f5`, branch `hybrid-risk-archtitecture`,
dirty tree). Item numbers like (1.4) refer to that report. Work on a new branch `fix/audit-gaps` from the current one.
Write the test for each item first, then the fix. One commit per item. Each commit message names the audit item.

This plan **supersedes the overlapping parts** of `STREAM_FLOWS_IMPLEMENTATION_BRIEF.md`: registry persistence, the flow
log line, and the device side. The rest of that brief (decision table, Flow A/B/C tests) still applies.

Do not change: the rho formula, the q values, the curve points, horizon years, `y`, or any registry entry. Those wait on
the data owner (section D). Where a fix needs a new policy field, add it with the current behaviour as its default, so
that existing results do not move.

---

## P0. Correctness bugs and work at risk (do first, in this order)

### P0-1. Commit the synthetic data generator (3.4)
`session-management/synth_data.{c,h}`, `tests/test_synth.c`, `tools/synth_demo.c`, the `server.c --synth*` changes,
the Makefile, the e2e section G and the handbook edits are uncommitted. Review the diff, run `test_synth` and
`make test-risk-e2e`, then commit. Nothing else in this plan starts until this is in git.

### P0-2. Enrolled types survive a restart, and nothing is overwritten (1.4)
- At start, `rv2_label` seeds `seq` from the highest existing `registry-N.json` in `--jev-work`. Never write a file that
  exists: open with `O_CREAT|O_EXCL`. If that fails, stop the enrolment, log it, and refuse the stream `label_failed`.
- At start, the gateway loads the **newest** `registry-N.json` in `--jev-work` if one exists and validates. Otherwise it
  loads the base catalogue. `--registry FILE` still wins when given. Log which file was loaded and why.
- Each `registry-N.json` must be a superset of N−1 (it already is). On load, check that the base catalogue's entries are
  unchanged in it. If they differ, refuse to start (someone edited a file by hand).
- Tests: enrol → restart → named/undefined OPEN of the type is a registry hit with zero JEV requests. Enrol → restart →
  enrol a second type → `registry-1.json` is byte-identical to before, and `registry-2.json` has both types.

### P0-3. Reevaluation events after an enrolment are dropped (4.3)
`rv2_label_apply` (rv2_label.c:131-134) calls `rv2_reload` and ignores the returned events. If a reload raises a
session's mode, the engine marks it `escalating` and nobody rekeys, so its held streams stay held and later ticks are
blocked.
- Handle the events exactly as `rv2_gw_tick` does: for each escalation event on this gateway's session, call
  `request_rekey(KEM_PQ, 0x03)`.
- Better: give the engine the escalate callback once in the gateway, so tick, reload and enrolment all use one path.
  Remove the per-caller handling if you do this.
- Test: with a fixed clock just before a long-term type crosses rho = 1, enrol a new type, then advance the clock. The
  session escalates exactly once and held streams are accepted.

### P0-4. Wear counts received bytes (4.4)
`rv2_gw_wear(g, 0)` at gateway.c:1584 counts a received record as zero bytes. Pass the plaintext length. Add the same
counting to `server.c` for its own keys, so either side can ask for a wear rekey. Test: device→gateway traffic alone
reaches `bytes_limit` and triggers one 0x04 rekey.

---

## P1. What the architecture needs to meet its goals

### P1-1. Many sessions with per-stream decisions in one gateway (1.5, 3.7)
Today the router has many sessions but no stream layer, and single-peer mode has the stream layer but one session.
Join them in the **router**, because it already has many sessions, per-device manifests (`--manifest-dir`) and the tick.
1. **Device hops.** Change `rv2_peer_speaks_streams` (gateway.c:446) so that a router device session that advertises
   `WIRE_CAP_STREAMS` gets its own `rv2_wire`. Records then carry `[stream_id][route label][payload]`. Decide the
   order and document it in `rv2_wire.h`. Each OPEN is decided by rho for that device's session. Escalation rekeys only
   that device's hop.
2. **Server hops.** A stream's mode must also hold on the server hop. Use the existing rule ("PQ data never travels over
   a Classical connection"): a PQ stream's records go only on the server's PQ connection, which is opened when first
   needed. Join `rv2_relay` (RELAY-1) here, or write down why the existing two-connection rule makes it unnecessary.
3. **JEV in the router.** The JEV path (`rv2_gw_labels`, background slots) must work per device session.
4. **Wear on router device hops (4.5):** call `rv2_gw_wear` in the router's record path, both directions.
5. Tests: 3 devices of different classes on one router, each opens 2–3 streams (Classical, PQ-needing, `undefined`).
   Only the devices that open a PQ-needing stream escalate. The others stay Classical. No session drops.

### P1-2. Fleet simulation (3.5)
`scripts/sim_fleet.sh N M [--duration S] [--seed K] [--jev mock|real]`:
- Builds N device manifests from a class table (round-robin over the registry's classes, so every class is used) and
  signs them. Starts M servers and N `server --l2 --synth` devices over `unix:` sockets (no root), and one router
  gateway (P1-1).
- Each device opens its class's streams at random times. Some devices also open one `undefined` stream from a list of
  realistic declarations.
- Output: one CSV row per stream decision (device, class, type, flow A/B/C, rho, mode, escalated, time to ACCEPT), and a
  summary of handshakes, rekeys by reason, bytes per mode and records per mode. These are the inputs for the cost
  evaluation later.
- `make test-fleet` runs N=8, M=2 for 60 s and asserts: no session dropped, every decision matches the oracle, and
  every PQ stream ran only on PQ hops.

### P1-3. A JEV-enrolled type can be used by its name (1.3)
Today a named OPEN of an enrolled type is refused `type_not_in_manifest` until a person re-signs the manifest. The
device must keep sending `undefined` with the full declaration, which raises `unlisted_type_enrolled` every time.
**Recommended (decision D-4):** the gateway still holds no signing key. Instead:
- At enrolment, record `(device_id, type)` in an `enrolled_for` list that is persisted next to the registry file it came
  from.
- A named OPEN from that device for that type is admitted as if it were in the manifest. Log
  `admitted=enrolled_for` once per session, not an alert per use.
- The manifest stays the device's signed permission list. A person re-signs it offline to make the permission
  permanent, using the existing `enroll_type.py --sign-manifest` on the issuer's machine.

### P1-4. The description JEV receives (2.4, 2.5)
- **Forward `direction` (key 5):** pass it to `enroll_type.py` and to `build_description`, and add it to the cache key.
  Stop forcing `--initiator device`; derive it from direction.
- **`data_class`:** stop forcing `telemetry`. Add an optional key 6 `kind` (0 telemetry, 1 event, 2 bulk upload,
  3 configuration) so a one-off type can be enrolled as one-off. Absent → telemetry, as now.
- **Retention hint:** add an optional key 7 `retention` (0 seconds, 1 days, 2 years, 3 permanent). It may only **raise**
  the horizon JEV gives (horizon = max(JEV, hint)), never lower it. Log both. This keeps "a device cannot lower its
  mode by its wording".
- Update encoder, decoder, the strict-CBOR checks (keys in order, shortest ints), the round-trip tests, the handbook
  §6 table and the mock JEV.

### P1-5. Make the time and reload paths demonstrable (4.2, 4.3, 5.3)
- `--now YYYY-MM-DD` on the gateway (test builds or any build, but log it loudly at start). It feeds
  `rv2_engine_cfg.clock`.
- Policy and registry reload: `SIGHUP` and console `/reload`. Validate first; on failure keep the old policy and log.
  Escalation events go through the single path from P0-3.
- `calendar_tick_hours`: use it. The gateway tick period becomes `min(60 s, calendar_tick_hours)`, and
  re-evaluation runs when the tick period has passed. Or remove the field from policy and docs. Pick one and say which.
- e2e: start at `--now 2026-11-19` with an `equipment-asset-scan`-like type just below rho = 1, then `/reload` a policy
  whose curve rises slightly → the session escalates with reason `policy_reload`.

### P1-6. Key age limit (4.4)
- New policy field `wear.key_age_seconds` (default **0 = off**, so existing results do not move). When > 0, a key older
  than this gets a same-mode rekey with reason 0x04 (or a new 0x05 `key_age`; if you add a reason, update the wire docs
  and both sides).
- Rationale for the handbook: wear limits bound how much data one key protects; an age limit bounds how long a stolen
  session key is useful. It is about classical key compromise, not quantum risk, and it never changes the mode.
- `wear_rekey_fresh_exchange`: implement it (false → derive new keys from the current secret with HKDF, as TLS 1.3
  KeyUpdate does, no new KEM; true → full exchange), or remove it. Implementing it is better: it makes wear rekeys
  cheap on PQ sessions.

### P1-7. Policy ownership and safety checks (5.1, 5.2, 5.5, 5.6)
- **Tier rule into policy.** `tier_rule` table in `policy.json` (reversibility × aggregation → tier). Default = the
  current max() rule. The loader checks that all 6 cells are present and valid.
- **Curve vs saturation.** The loader warns when the last curve point is below `saturation_threshold`, and refuses
  when `now + max(horizon) + y` is past the last point. Log the `clamped` flag in the decision line when it is set.
- **Literals:** move the 60 s tick, the JEV timeout, retry and background slots, and `RV2_MAX_PENDING` into policy or
  gateway config with today's values as defaults. The duplicated wear fallbacks in engine.c:58 and policy.c:156 come
  from one constant.
- Leave `365.25`, `86400` and the wire limits as code constants, but name them.

### P1-8. Test coverage of the whole label space (3.2, 5.10)
Do **not** add entries to the catalogue (the data owner decides, D-3). Instead:
- `tests/risk_v2/fixtures/registry_full_grid.json`: 24 synthetic types, one per horizon × reversibility × aggregation.
- `tests/risk_v2/fixtures/policy_curve_{low,mid,high}.json`: three curves (section D-1).
- A table test runs the engine and the oracle over 24 types × 3 curves × `y ∈ {0, 2, 5}` × `now ∈ {2026, 2030, 2035}`
  and asserts agreement. Its CSV is the input for the sensitivity figure.
- Add boundary tests: rho = 1 − 1e-9, exactly 1, 1 + 1e-9.

### P1-9. ESP32 stream layer (1.6, WIRE-6)
Unchanged from `STREAM_FLOWS_IMPLEMENTATION_BRIEF.md` section 4, plus keys 6 and 7 from P1-4. Do it after P1-1, so the
device can also be tested against the router.

---

## P2. Docs
- Handbook §6, §20.8: `device_pc` (`tools/l2_device_pc.c`) has no stream layer. Only `server --l2` does (2.6). Fix the
  text, or give `device_pc` the stream layer and keep the text.
- Handbook §18: replace the enrolment-on-restart note after P0-2.
- Document the background job slots, `--sign-manifest`/`--audit`, the label cache key, and `enrolled_for` (P1-3).
- Every new flag and policy field goes into handbook §20 and `policy.json` `_notes`.

---

## D. Decisions for the team and the data owner (do not decide in code)

| # | Question | What the audit found | Recommendation |
|---|---|---|---|
| D-1 | Is the arrival curve consistent with its source? | The curve gives F(10) ≈ 0.54. The GRI 2025 report gives 28–49% for a CRQC within 10 years. So the curve is above even the top of that range at 10 years. | Re-check the fit and the `survey_offset_years` assumption. Keep three named curves (low = GRI lower reading, mid, high = GRI upper reading) and report results for all three. |
| D-2 | `equipment-asset-scan`: PQ or Classical? | rho = 1.086 under the current curve. The 4 unit + 1 crypto failing tests are this one case. With F(10) at GRI's upper 49%, rho ≈ 0.98 → Classical, which is what `expected_modes.json` says. | Decide after D-1. Then update **either** the expectation **or** the label, never both. This type is the best example for showing sensitivity to the curve. |
| D-3 | Do the 7 empty label combinations need catalogue entries? | Empty: ephemeral × {partial, irreversible} × both aggregations, short-term × irreversible × one-off, permanent × recoverable × recurring, permanent × partial × recurring. | Probably not all are realistic (ephemeral + irreversible is rare). The synthetic grid (P1-8) covers testing either way. |
| D-4 | How does an enrolled type become usable by name? | Needs a re-signed manifest today. | `enrolled_for` list (P1-3); manifest re-signing stays offline. |
| D-5 | `y` = 0? | `y_years` is 0. No source cited. | Defensible for this design: the gateway can switch a stream to PQ at once, so the Mosca migration time applies to the fleet (device firmware), not to the per-stream decision. Write that down, or set y from the device fleet's upgrade cycle. NIST IR 8547 (final, Oct 2026) puts the end of classical key exchange at 2035. |
| D-6 | Horizon years: sources | ephemeral 0.02, short-term 1, long-term 10, permanent 50. No sources in the policy. | long-term 10 matches common US state retention of 7–10 years after the last encounter. permanent 50 matches HIPAA's protection of a decedent's records for 50 years after death. Cite both in `_notes`. |
| D-7 | Key age value | none today | Off by default; the data owner picks a value (for example 24 h). The demo uses a short value to show it. |
| D-8 | Pure ML-KEM vs hybrid X25519 + ML-KEM for "PQ" | still open | Hybrid. The final NIST IR 8547 allows FIPS validation of hybrid key establishment when one input is approved. |

---

## Order and done criteria

P0-1 → P0-2 → P0-3 → P0-4 → P1-5 → P1-7 → P1-8 → P1-1 → P1-2 → P1-3 → P1-4 → P1-6 → P1-9 → P2.
(P1-5 and P1-7 come early because the later tests need `--now`, reload and the policy checks.)

Done when: all existing suites pass, except the D-2 expectation, which stays failing with a note until it is decided;
`make test-fleet` passes; the audit summary table has no MISS left except items waiting on section D; and the handbook
matches the code.
