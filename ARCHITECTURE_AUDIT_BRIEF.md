# Architecture audit brief: is the hybrid design actually in the code?

**For Claude Code.** Audit only: do not change engine, registry or policy code or data. Run from the repo root on the
latest branch (`git branch -a`, `git log --oneline -5`; record the commit hash). Write the report to
`build/audit/ARCHITECTURE_AUDIT.md`. For every item give: **IMPLEMENTED / PARTIAL / MISSING / DOCS-ONLY**, the file and
line(s), the test that proves it (or "no test"), and a one-line proposed fix where it is not IMPLEMENTED.
"DOCS-ONLY" means the handbook or slides describe it but no code path does it. Read the code, not the docs, to decide.

Source of the intended design: `HANDBOOK.md` sections 6–9, `claude/STREAM_FLOWS_IMPLEMENTATION_BRIEF.md`,
Progress Presentation 4 slides 23–26.

---

## 1. Hybrid flow: registry path vs JEV path

Intended: two paths. **Registry path** (no JEV) for stream types the data owner defined in the registry and for types
JEV enrolled earlier. **JEV path** only for a type the registry does not know. In both, rho decides the mode.

- [ ] Draw the call graph from the stream OPEN handler (`rv2_gw_open`, `rv2_gw_attach`, `rv2_gw_step`,
      `rv2_gw_labels`, `rv2_label`). Mark each branch: registry path, JEV path, JEV-down path.
- [ ] A registered type never calls JEV, even when a description is attached. Test that asserts zero JEV requests?
- [ ] After a JEV enrolment, the **same gateway process** treats the type as a registry hit (no second JEV call).
- [ ] After a **gateway restart without `--registry`**, is the enrolled type still known? (Handbook 18 says no.) Report
      exactly what is loaded at start: the base catalogue only, or the newest `registry-N.json` in `--jev-work`.
- [ ] Is the hybrid flow available in **router mode** (many devices, many servers)? Handbook 10/18 says the router does
      not run the stream layer. Confirm in `gateway.c` router code.
- [ ] Is the hybrid flow available for **ESP32 firmware** (WIRE-6)? Confirm whether `device_session.c` / `esp32/`
      sends `WIRE_CAP_STREAMS` and can build an OPEN.
- [ ] Note: "registry path" ≠ "Classical". Confirm the code never maps a registry hit straight to Classical without
      computing rho.

## 2. New streams send a description that JEV classifies

- [ ] The OPEN for an unknown type carries the CBOR declaration (1 name, 2 device type, 3 field names, 4 department,
      5 direction). Encoder: `rv2_wire_build_open_undefined`. Decoder: `rv2_wire_ctl_parse`. Round-trip test exists?
- [ ] Trace the declaration from the decoder into `enroll_type.py` and into the JEV request body. Quote the exact
      text JEV receives for `--open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"`.
- [ ] Which declaration fields actually reach JEV, and which are dropped or only logged?
- [ ] Limits: text 1–40 chars of `[A-Za-z0-9 _-/&]`, 1–8 fields. Report whether there is any free-text "purpose" or
      "retention" field. (There is none in the handbook. Flag it if the code agrees: JEV has to guess horizon from
      field names alone.)
- [ ] Which senders can produce it: `server --l2` / `device_pc` (yes per handbook), ESP32 (no per handbook), server-opened
      streams over TCP (check).

## 3. Data streams, registry, simulation, multi-stream and multi-session

- [ ] Registry: `risk_v2/config/registry/medical_catalogue.json`. Count the types. Table: type, horizon, reversibility,
      aggregation, tier, allowed_classes, initiator.
- [ ] **Coverage of the label space.** There are 4 horizons × 3 reversibility × 2 aggregation = 24 combinations.
      List which combinations the registry covers and which are empty.
- [ ] Device classes: list the classes and which types each may open (`allowed_classes`). Check that each class has
      several types, so one device can open several streams.
- [ ] **Data generation.** Is there any code that generates *realistic payloads per stream type* (rate, record size,
      burstiness; for example ECG at ~250–500 Hz, vitals every 1–5 s, heartbeat every 30–60 s)? Or does the device
      only send typed console lines or fixed test payloads? Name the file, or report MISSING.
- [ ] **Fleet simulation.** Can one command start N simulated devices (different classes, different manifests) and
      M servers, end to end? Name the script, or report MISSING.
- [ ] **Multi-stream on one session:** a session opens stream 1, then stream 2 and 3 later, each OPEN decided by rho
      separately. Test name? Show the `[RV2] ev=stream_open` line for each.
- [ ] **Multi-session:** more than one concurrent session on the gateway **with the per-stream risk decision on each**.
      Single-peer mode runs one session; router mode runs many but (per handbook) without the stream layer. Report
      whether any mode does both at once.
- [ ] Server-initiated streams vs device-initiated streams: both decided by rho? Both tested?

## 4. Escalation and rekey

- [ ] Escalation on OPEN of a more sensitive stream: Classical session → hold the stream → rekey to PQ (reason 0x03)
      → ACCEPT. Same session id, no reconnect, other streams keep flowing. Test name.
- [ ] Escalation from the calendar tick (`rv2_tick`): as `now` advances, F(now) changes, P_Q rises, a stream crosses
      rho ≥ 1 → escalation without any OPEN. Is there a test that fakes the clock to show this? Is `now` overridable for
      tests?
- [ ] Escalation from a registry or policy reload. Test name.
- [ ] Key wear: counts bytes and records per key; at the limit, same-mode rekey (reason 0x04). Report the limit values in
      `policy.json` and compare with RFC 8446 §5.5 (AES-GCM: key update before 2^24.5 full-size records). Is there also
      a **key age** limit (time)? If not, report MISSING.
- [ ] Wear on router device hops: handbook 18 says not implemented. Confirm.
- [ ] Only one escalation per session at a time; mode never goes down (CLOSE, reload, renegotiation). Test names.
- [ ] Peer that cannot do PQ → the PQ stream is refused (`peer_cannot_pq`), never downgraded. Test name.

## 5. The risk score: parameters, config, and the arrival curve

- [ ] Find where F(t) is computed. Quote the code. Report: the curve points in `policy.json` (year → probability), the
      interpolation (step, linear, monotone spline), what happens before the first and after the last point, and
      whether the curve is checked to be non-decreasing and within [0, 1] on load.
- [ ] Confirm P_Q = (F(now+L) − F(now)) / (1 − F(now)) uses **that** curve, with saturation at F(now) ≥ 0.99, and that
      the 0.99 threshold comes from `policy.json` (or report it as a hard-coded literal).
- [ ] Where does `now` come from (system clock, policy field, CLI flag)? Can a test set it?
- [ ] Horizons: the years per bucket (ephemeral, short-term, long-term, permanent) and `y`, with their sources if any.
      Are they all in `policy.json`? Can a registry entry override the horizon with a number of years?
- [ ] Reversibility and aggregation → tier rule: give the full 3 × 2 table the code uses. q per tier from `policy.json`.
- [ ] grep the C sources for numeric literals in the engine (`risk_v2/src/core`, `rv2_engine*`) and list every one
      that should be policy.
- [ ] Which file does the **data owner** edit, and is anything they'd expect to set missing from it? (Curve, horizons,
      y, q, tier rule, saturation, wear, tick, per-type labels.)
- [ ] List every value marked PLACEHOLDER.
- [ ] Run the oracle from `READINESS_CHECKLIST.md` 2b if it exists; otherwise write `build/audit/rho_oracle.py` and
      compare against the engine for every registered type.
- [ ] **Distinct outcomes.** With bucketed horizons, the engine can produce at most 4 horizons × 3 tiers = 12 distinct
      rho values. List all 12 with their mode under the current policy. Say how many are PQ and how many Classical.

## 6. Report

Summary table: one row per checkbox, status, evidence. Then: blocking gaps, should-fix, note-only. Then a short list
of anything implemented that the docs do not mention.
