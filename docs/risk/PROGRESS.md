# Risk Module — Progress & Status

> **Last updated:** 2026-09-20
> **See:** [`docs/risk/RISK_SYSTEM.md`](./RISK_SYSTEM.md) for the current canonical source of truth.
> **Role:** Historical narrative and investigation log. Read this to understand *why* we chose the weights we did and what each gap entails.

This document preserves the detailed reasoning and investigation logs behind the risk module's current design. It should always reflect reality, not the original design doc.

**Last update snapshot:** 2026-09-20 — Phases 0-4 of the risk-engine redesign landed
(log-odds ERS, key-wear counters, per-socket anomaly, DSS + t=0 floor + app tracing).
See "Phases 0-4 — Redesign" below for the narrative; `docs/risk/phase-reports/` for the
full per-phase detail. Everything above that section (2026-08-07 and earlier) is the
prior narrative, left as historical record.

**Current scope:** the redesign kept the original server–gateway-only scope for actual
gateway wiring (client–gateway / TB1 is still dormant), but the *engine's own logic* now
covers considerably more than ERS alone — see below.

---

## Phases 0-4 — Redesign (2026-09-20)

Driven by `CLAUDE_CODE_RISK_REDESIGN_PROMPT.md` and the adversarial review in
`RISK_CRITIQUE_AND_CALIBRATION.md`. One branch per phase's worth of intent
(`risk/redesign-risk-arch`), full detail in `docs/risk/phase-reports/PHASE_{0..4}_REPORT.md`
— this is the condensed "why," not a duplicate of that detail.

**Phase 0 — Recon and baseline.** No code changes. Verified every formula/signature the
redesign prompt assumed against the real code (all checked out true), inventoried the
DSS prototype branch, and found five small discrepancies worth knowing before touching
anything: `SYNTHETIC_RUNNER.md` described a config that hadn't existed in the scoring
code for a while; `risk_config.c`'s compiled-in `threshold_classical` default (40.0)
disagreed with all three deployed JSON configs (25.0); `gateway.c`'s demo log printed
stale weight labels; `gateway_risk_patch.c` was confirmed stale (still true, unfixed);
and the DSS prototype's 4-entry `reversibility_modifier` table turned out to be a
deliberate reserved slot, not a bug.

**Phase 1 — Log-odds ERS + saturation override (Flaw C).** Added an opt-in `"logit"`
ERS model alongside the existing linear one (`ers_model` config switch, default stays
`"linear"`) — fixes the dilution flaw where a strong single-channel anomaly (70/100)
couldn't cross the threshold alone under the old linear weights. Added a saturation
override: any channel ≥90 forces PQ regardless of the combined score. Every new
constant is a config PLACEHOLDER, not calibrated.

**Phase 2 — Key-wear counters replace wall-clock age (Flaw E).** The critique doc's
concrete example — an idle 4-hour session that sent 12 packets scoring as risky as a
saturated one — is fixed: wall-clock age demoted to a small freshness term
(`w_session_age`: 0.30→0.05), replaced as the dominant signal by
`bytes_under_current_key`/`messages_under_current_key`, reset only by a new
`risk_notify_rekeyed()` call wired into both of `gateway.c`'s rekey-completion paths.
Limits cited against NIST SP 800-38D §8.3 and RFC 8446 §5.5 (fetched and cross-checked
this session, not quoted from memory), set well below the actual ceilings.

**Phase 3 — Per-socket TCP_INFO replaces host-wide /proc/net/snmp for anomaly (Flaw D).**
Gap #9 below is now fixed for any session that calls the new `risk_register_socket()`
(the live gateway does, right after `session_id` exists) — falls back to the old
host-wide path, now visibly labeled (`RiskDecision.anomaly_source`), for any session
that doesn't register or whose socket errors. Sidestepped the kernel-version
compatibility question the redesign prompt raised for `tcpi_segs_in/out` by reusing the
app-level packet counter `risk_report_tx()` already tracks, instead of needing those
newer, less-universally-available fields at all.

**Phase 4 — DSS ported + t=0 policy floor + application packet tracing (Flaw A).**
The biggest phase. DSS (formula, 17-type registry, conservative-by-failure fallback,
per-session escalation scope) is now inside `risk_engine/` (`risk_dss.c`), gated end to
end by `dss_enabled` (default false). CRS is finally implemented (`α·DSS + β·ERS` for
the linear model; DSS folded in as another log-odds term for the logit model, per
explicit instruction) — replacing the `crs_score = ers` placeholder that stood since
before this redesign started. New `declaration_mismatch` scoring checks observed
traffic against each session type's expected envelope. **Explicitly, deliberately does
not touch `session-management/protocol.h` or `gateway.c`'s handshake parsing** — there
is still no wire field for `session_type`, and extending the protocol was scoped out
pending a discussion with the session-management team. See `RISK_SYSTEM.md §3`'s urgent
callout — this is the single biggest thing left before any of Phase 4 reaches a real
device. Also caught and fixed a real bug while porting: this doc's/`RISK_SYSTEM.md`'s
own DSS registry table had `physiological-alarm`'s classification wrong (and several
DSS values arithmetically wrong), found by checking the actual prototype source instead
of trusting the existing table.

---

## Where we are

The risk module scores every gateway session and picks Classical vs. PQ crypto based on it. Right now it only implements the **application-agnostic layer** — the Environmental Risk Score (ERS), built from session age, behavioral anomalies, transmission pattern, and network boundary. The **application-specific layer** (Data Sensitivity Score, from data classification / type / payload size) has not been started — that's a separate phase, out of scope for everything below.

**Overall: ~85% done** for the server–gateway scope. The scoring math, background scoring loop, and gateway integration are real and working end-to-end for a single session per gateway process. Rekey policy, boundary-weight config, and the transmission-pattern baseline have all been fixed/solidified this pass. What's left is mostly small cleanup items (stale reference files, doc/config sync) plus calibration that needs real traffic data.

---

## Agreed PoC Configuration

Three decisions locked in on 2026-08-07 — this section is the canonical reference for "what number is it supposed to be." If a config file disagrees with this table, the config file is wrong.

**Topology:** Gateway and Server run on **separate machines over real interfaces** — this is the actual PoC deployment, not a loopback stand-in. `risk_config.json` keeps real interface names accordingly. `risk_demo.c`/`risk_demo_config.json` remain an intentional exception: a single-process, single-machine convenience tool for exercising the engine without needing two hosts. It uses `lo` on purpose and is **not** meant to represent the real deployment topology — don't read its interface config as a claim about production.

**Sampling cadence:** `learning_window_seconds=60`, `full_score_interval_seconds=10` → the learning window collects **~6 real samples** before closing (up from the razor-thin n=2 the first version of the demo exposed — see the entry below). Applied identically to both `risk_config.json` and `risk_demo_config.json`. `risk_config_validate()` now enforces `learning_window_seconds >= full_score_interval_seconds` so this class of misconfiguration fails loudly at startup instead of silently starving the baseline.

**`scoring_interval_seconds` removed.** It was loaded, validated, and printed but no scoring-loop logic ever read it — a dead field with no owning feature (unlike `profile_min_sessions`, which belongs to the still-planned, just-deferred device-profile work and stays). Removed from `GatewayConfig` (`risk_internal.h`), `risk_config.c` (defaults/load/validate/print), and both JSON files. `risk_config_print()` now shows `full_score_interval_s` and `fast_watch_interval_s` instead, since those are the fields that actually govern cadence.

**Canonical values** (both configs identical except interface names):

| Field | `risk_config.json` (deployed) | `risk_demo_config.json` (dev demo) |
|---|---|---|
| `tb1_interface` | `eth0` (dormant — TB1/client-gateway deferred) | `lo` |
| `tb2_interface` | `wlp4s0` (real, in active use) | `lo` |
| `boundary_risk_weight_tb1` | 1.0 | 1.0 |
| `boundary_risk_weight_tb2` | 1.3 | 1.3 |
| `learning_window_seconds` | 60 | 60 |
| `full_score_interval_seconds` | 10 | 10 |
| `fast_watch_interval_seconds` | 2 | 2 |
| `fast_watch_pkt_threshold` | 100 | 80 (tuned so it fires reliably during the demo's 100 msg/s burst but not its 20 msg/s baseline) |
| `fast_watch_err_threshold` | 10 | 10 |
| `profile_min_sessions` | 3 (unused — reserved for gap #6) | 3 |
| `w_session_age` / `w_anomaly` / `w_tx_pattern` | 0.30 / 0.35 / 0.35 (rebalanced 2026-08-07 — see below) | same |
| `threshold_classical` | 25.0 | 25.0 |
| `anomaly_min_packet_sample` | 20 (new 2026-08-07 — see below) | 20 |

The boundary weights (1.0/1.3) and `threshold_classical` (25.0) remain carried forward unchanged. `w_session_age`/`w_anomaly` were re-litigated once, below — see "Two fixes from isolated attack testing."

---

## Component status

| Component | Status | Notes |
|---|---|---|
| **Session Age** | ✅ Done, demoted | Exponential curve unchanged. Weight went 0.25→0.30 (2026-08-07) then 0.30→0.05 (Phase 2) once key wear took over as the dominant HNDL signal — see "Phases 0-4" above. |
| **Behavioral Anomaly** | ✅ Done, two paths | Per-socket `TCP_INFO` (Phase 3) is now preferred; host-wide `/proc/net/dev`+`/proc/net/snmp` is the labeled fallback (`anomaly_source`) — gap #9 below updated accordingly. Thresholds still unvalidated against real traffic. |
| **Transmission Pattern** | ✅ Done (intra-session) | Unchanged by the redesign. Cross-session device profiling ("Case 1") still deliberately deferred — not in scope. |
| **Key Wear** (Phase 2) | ✅ Done | `bytes_under_current_key`/`messages_under_current_key`, now the dominant ERS channel (0.25). Limits cited against NIST SP 800-38D / RFC 8446. |
| **Declaration Mismatch** (Phase 4) | ✅ Done, envelopes are placeholders | Observed vs. declared traffic envelope. Every envelope value in `session_registry.json` is an uncalibrated guess — see `RISK_SYSTEM.md §5.3b`. |
| **Network Boundary Context** | 🟡 Partial | Scoring math config-driven (gap #2 resolved, long since). Always scores TB2 today — TB1 classification still deferred (gap #3, unchanged by the redesign). Per-boundary logit weight blocks (Phase 1) are a first step toward genuinely different scoring but both blocks still hold identical values. |
| **Rekey policy** | ✅ Done | Unchanged: single-threshold, upgrade-only, no downgrade. |
| **Data Sensitivity Score** (app-specific layer) | ✅ Ported (Phase 4), gated by `dss_enabled` | See design note below — now superseded. |

---

## Design note: CRS = ERS only (for now) — SUPERSEDED by Phase 4

**Original question (pre-redesign):** since the server initiates the handshake
(`MSG_GATEWAY_HELLO` is Server→Gateway), doesn't it make sense for CRS to already
include the Data Sensitivity Score, since the server is effectively the data owner here?

**Original decision:** no, not yet — the wire protocol had no support for it, so
`CRS = ERS` for that phase.

**What changed (Phase 4, 2026-09-20):** CRS is now genuinely implemented
(`α·DSS + β·ERS` for the linear model, DSS folded into the logit model directly) and
gated by `dss_enabled` (default false, so `crs_score = ers` remains the actual default
behavior until that flag flips). The original blocker — no wire-protocol field for
`session_type` — is **still unresolved**; Phase 4 built the DSS/CRS machinery fully
inside `risk_engine/` but deliberately did not touch `session-management/protocol.h` or
`gateway.c`'s handshake parsing, pending a scoped discussion with the session-management
team. See `RISK_SYSTEM.md §3`'s urgent note. This design note is kept for the historical
"why," not as current guidance — `RISK_SYSTEM.md §3` is now authoritative.

---

## Known gaps (in priority order)

These are the concrete things standing between "works" and "matches the design." Each one is small and contained — none require a rearchitecture.

### 1. Rekey trigger logic — ✅ RESOLVED (2026-08-07)
**Decision:** single elevated threshold (`threshold_classical`). CRS (= ERS today) is monitored every scoring cycle; crossing the threshold upward escalates Classical→PQ and *that escalation is the rekey trigger*. No separate delta/absolute rekey threshold. No downgrades, ever — once PQ, a session stays PQ regardless of what ERS does afterward, and a rekey never fires on a score decrease.

Turns out `risk_decision.c` already implemented exactly this — the only things out of sync were the tests and docs, which assumed an older delta/absolute-threshold design that had been removed from the code without updating them. `RiskEngine.md` has been corrected. `test_decision.c` has been rewritten to test the actual (correct) behavior — new tests: threshold-crossing escalation fires rekey, staying below threshold doesn't, already-PQ doesn't re-fire, a score drop doesn't downgrade or rekey, and the first scoring cycle never rekeys.
`test_config.c` and `test_integration.c` still reference stale fields/types and don't compile — left alone for now, will be replaced with new tests.

### 2. Boundary weight config is dead — ✅ RESOLVED (2026-08-07)
`get_boundary_weight()` now takes `const GatewayConfig *config` and reads `boundary_risk_weight_tb1/tb2` from it instead of hardcoding 1.0/1.3. `compute_ers()` (which already had `config` in scope) passes it through. Editing the JSON values now actually changes scoring. Updated `risk_scores.h`, `risk_scores.c`, `risk_ers.c`, and the two direct-call tests in `test_scores.c` (now assert against an explicit config instead of a hardcoded expectation, so a regression here would be caught again). `make scores`, `make ers`, `make decisions`, `make all` all clean.

### 3. Trust boundary is hardcoded, not detected — deferred on purpose
`gateway.c` (`run_handshake`) always sets `g->trust_boundary = TB2`. Re-examined this: it's not actually wrong today — `TB2` is documented as Cloud/external, and the server–gateway link (the only link in scope right now) *is* that link. `TB1` (IoT/internal) corresponds to the gateway–client link, which is explicitly deferred. So this isn't a live bug — it's a dormant branch that will only need real classification logic once the client-gateway boundary is in scope, at which point there'll be two real boundaries to actually tell apart. Intentionally left alone for now.

### 4. Test suite needs a rewrite — deferred, not blocking
`test_integration.c` and `test_config.c` reference stale fields/types (removed `kem_mode_t` typedef, `rekey_delta_threshold`/`rekey_absolute_threshold`, `threshold_pq` — none of which exist anymore) and don't compile. New tests are being written from scratch rather than patched — don't sink time into these until that lands.

### 5. `gateway_risk_patch.c` is stale
This was the original "here's exactly what to paste into gateway.c" reference file. gateway.c has since moved on (its real `risk_evaluate()` call takes 4 args, including `device_ip`) but the patch file still calls the 3-arg version, so `make patch` fails. It's now a historical artifact, not a live reference — either fix it or delete it so it stops looking like documentation.

### 6. Cross-session device profile (tx-pattern "Case 1") never built
The code has comments (`REVIEW LATER: device profile removed for now`) marking where this was cut. Without it, a session that opens with malicious traffic learns *that* as its own baseline — tx-pattern scoring won't catch it, only the anomaly channel might. The `profile_min_sessions` config field is a leftover from this and is currently unused by any scoring function.

### 7. Docs vs. deployed config mismatch
`RiskEngine.md` documents `threshold_classical = 40` and an ERS 0–40/41–100 split. The actual deployed `risk_config.json` uses `threshold_classical = 25`. Not a bug, just needs the doc updated to match reality.

### 8. Unvalidated thresholds
Anomaly thresholds (5% error / 5% drop / 10% retransmit, weights 0.3/0.3/0.4) and the TB2 boundary weight (1.3×) are explicitly marked as placeholders in code comments — never tuned against real IoT traffic captures.

### 9. Anomaly scoring is per-interface, not per-session — ✅ FIXED with fallback (Phase 3, 2026-09-20)
`/proc/net/dev`/`/proc/net/snmp` counters are read per trust-boundary interface, shared by whatever's using it. Every session on the same boundary would see an identical anomaly score. Not relevant while the gateway only handles one session per process — explicitly out of scope until multi-session work is picked back up. Not just theoretical: `risk_demo.c` Run 2 (below) caught this happening for real — unrelated local traffic on `lo` twice produced a genuine `anomaly=40.0` reading with zero fault injection.

**Fixed in Phase 3:** `risk_register_socket(session_id, fd)` lets the engine read
per-connection `TCP_INFO` (`tcpi_total_retrans`, `tcpi_lost`, `tcpi_rtt`, `tcpi_rttvar`)
instead of the host-wide `/proc/net/snmp` counters — genuinely per-session, immune to
this exact false positive. `gateway.c` calls it right after `session_id` exists. Still
falls back to the old host-wide path (now labeled via `RiskDecision.anomaly_source =
RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED`, not silent) for any session that doesn't
register a socket, or whose fd later errors — so this gap is closed for the live
gateway's own sessions, not eliminated as a code path entirely. See
`docs/risk/phase-reports/PHASE_3_REPORT.md`.

### 11. (New, Phase 4) DSS has no wire-protocol path to the real gateway
`risk_evaluate_ex()`, `risk_redeclare_session_type()`, and `risk_report_app_msg()` are
fully implemented in `risk_engine/` and gated by `dss_enabled`, but
`session-management/protocol.h` has no field to carry `session_type` from device to
gateway, and `gateway.c` was deliberately not modified to parse one that doesn't exist.
This is now the single biggest gap standing between the redesign and a real deployment
— **flagged as urgent, needs a scoped discussion with the session-management team**
about the wire format (length-prefixed vs. fixed-size, versioning, bounds-checking)
before any protocol.h change lands. See `RISK_SYSTEM.md §3`.

### 12. (New, Phase 4) `session_registry.json`'s traffic envelopes are uncalibrated guesses
Each of the 17 registry entries carries a message-size/rate/direction envelope for
`declaration_mismatch` scoring, but every value is an order-of-magnitude guess based on
the session type's description (e.g. "imaging-upload gets a large one-off size"), not
measured from any real device. `declaration_mismatch` won't produce meaningful scores
until these are replaced with real captures — same category of gap as #8 (unvalidated
thresholds), just for a channel that didn't exist before Phase 4.

### 13. (New, Phase 1) Config's flat-JSON parser needed a small duplicate for the DSS registry
`risk_config.c`'s `find_key()`/`json_get_*()` helpers only handle a flat top-level
object — not nested arrays of objects, which `session_registry.json`'s 17-entry array
needs. Rather than generalize that parser (out of scope, and risks introducing a real
JSON-parsing bug for a config file that's only ever hand-edited), `risk_dss.c` has its
own small, purpose-built array-of-objects reader (~40 lines, brace-matching + the same
`find_key` pattern, scoped to session_registry.json's one fixed shape). Noting the
duplication here so nobody mistakes it for an oversight — it's the same "not a
general-purpose parser" philosophy the original `risk_config.c` comment already states,
applied to a second, differently-shaped file.

### 10. Transmission Pattern baseline was a single-snapshot bug — ✅ RESOLVED (2026-08-07)
Found while redesigning this component: `maybe_close_learning_window()` in `risk_api.c` wasn't learning a baseline at all — it grabbed whichever single scoring interval happened to be running the instant the window timer expired and froze that as "normal" for the rest of the session. If that one interval was quiet (rate=0), the baseline was zero, and `score_tx_pattern`'s `upper<=0` guard silently disabled tx-pattern scoring for that session permanently. Meanwhile `SessionState` already had `learning_rate_sum`/`learning_size_sum`/`learning_sample_count` fields for a proper running mean, and `tests/synthetic_runner.c` already implemented that correctly — it just never made it into the real scoring path.

**Fixed:**
- `update_learning_window()` (renamed from `maybe_close_learning_window`) now accumulates a sample every scoring interval during the window and computes a real mean at close. Idle intervals (`rate==0`) aren't sampled, and the window won't close on elapsed time alone — it waits for at least 1 real-traffic sample, so a quiet session start can no longer poison or permanently disable the baseline.
- Added running sum-of-squares (`learning_rate_sumsq`/`learning_size_sumsq`) and derived stddev (`baseline_packet_rate_stddev`/`baseline_packet_size_stddev`) — population variance from the same running sums, no second pass needed.
- **Boundary generation** is now `mean + 2σ` (statistical) instead of a flat `mean × 1.5`, once ≥2 samples exist. This self-calibrates per session instead of using one arbitrary percentage for every session regardless of how naturally variable its traffic is.
- **Deviation computation** is now a z-score: `(current − mean) / stddev`, scored as excess sigma beyond the 2σ boundary, saturating at 4σ → 100. Rate and size are evaluated independently, so one can be on the statistical path while the other falls back.
- **Fallback path** (<2 samples, e.g. right after the window closes with only one real sample) uses the old flat `mean × 1.5` tolerance — verified this reproduces the exact prior scores, so `test_scores.c`'s existing tx-pattern tests needed zero changes.
- **Baseline stays frozen** after the window closes — deliberate, confirmed decision. Deviation is still re-evaluated every scoring cycle against that frozen reference, so the signal doesn't go stale; freezing just anchors "normal" to session start rather than letting it drift, which is more resistant to slow-drift evasion.
- `k=2.0` (sigma multiplier) is a hardcoded constant in `risk_scores.c`, matching the existing convention for the anomaly thresholds (hardcoded + `REVIEW LATER`, not a config field) — needs calibration against real traffic, same as those.
- Sanity-checked manually against hand-computed z-scores (not committed as a test — test suite is being rewritten separately). `make scores`, `make ers`, `make decisions`, `make all` all clean.

Still deferred, unchanged by this fix: cross-session device profiling (gap #6, "Case 1").

---

## How the pipeline works today

```
gateway startup
  risk_engine_init()  → loads risk_config.json
  risk_set_available_modes() / risk_register_rekey_callback()
  risk_engine_start() → spawns fast-watch thread + full-score thread

new session
  trust_boundary hardcoded to TB2  ← gap #3
  risk_evaluate(session_id, boundary, session_created, device_ip)
    → creates session record, seeds counters
    → runs one scoring cycle synchronously, returns Classical or PQ

while session is active
  gateway calls risk_report_tx() after every send/recv
  fast-watch thread (every 5s)   → checks for traffic spikes
  full-score thread (every 30s)  → recomputes ERS, may fire rekey callback
  learning window: samples rate/size each cycle → frozen mean+stddev baseline
  ERS = clamp((0.25·age + 0.40·anomaly + 0.35·tx_pattern) × boundary_weight)
  ERS ≤ threshold_classical → Classical, else → PQ, escalation fires rekey (no downgrade, ever)

session ends
  risk_session_close() → cleanup
```

---

## This week's checklist

- [x] Resolve gap #1 (rekey logic vs. tests/docs) — single-threshold, upgrade-only, no downgrade. Docs fixed.
- [x] Resolve gap #2 (wire boundary weight config through)
- [ ] Fix or delete gap #5 (`gateway_risk_patch.c`)
- [ ] Decide fate of gap #6 (device profile) — implement or formally drop + remove dead config
- [ ] Update `RiskEngine.md` to match deployed config (gap #7)

Gap #3 (TB1 classification) is deferred on purpose until the client-gateway phase — not a current bug, see above. Test suite rewrite (gap #4), calibration (gap #8), and multi-session scoping (gap #9) are also deferred — out of scope for now.

---

## Live simulation against real data — ✅ available (2026-08-07)

`risk_demo.c` (repo root, `make risk_demo`) drives the real risk engine against real data: a genuine TCP loopback connection feeds real bytes through `risk_report_tx()`, and the engine reads the live `/proc/net/dev`/`/proc/net/snmp` on the actual machine — no path overrides, no fixtures. It deliberately avoids `net_utils.h`'s framed protocol and any crypto, so it builds and runs without libsodium/liboqs (those submodules are still uninitialized in this environment — `gateway`/`server`/`realtest` remain blocked on that).

### Run 1 (2026-08-07, before the cadence fix) — 60s, learning_window=10s / full_score_interval=5s

Confirmed the pipeline works against real data, but exposed the sampling problem that led to the cadence decision above:
- Learning window closed on genuine app-reported samples (`n=2, baseline: 19.6±0.4 pps, 200.0±0.0 B/pkt`) — the mean+stddev math from gap #10 running for real, not just sanity-checked by hand.
- Burst phase pushed a real z-score-driven tx_pattern score 0 → 61.1 → 100.0, ERS crossed `threshold_classical` (28.0 > 25), real `*** REKEY ***` fired via the actual callback.
- Mode stayed PQ through phase 4 even as ERS dropped back to 0.5 — no-downgrade confirmed live.
- `bw=1.30` throughout, genuinely read from config — confirmed gap #2's fix end-to-end.
- **Finding:** only **n=2** samples collected before window close → stddev razor-thin (0.4 pps) → any deviation saturates the z-score almost instantly. Not a bug, just too few samples — this is what drove the cadence decision recorded in "Agreed PoC Configuration" above.

### Run 2 (2026-08-07, agreed cadence) — 165s, learning_window=60s / full_score_interval=10s

- **Learning window closed with n=6** (up from n=2 in Run 1), `baseline: 19.8±0.2 pps, 200.0±0.0 B/pkt` — six real samples at ~10s spacing, exactly the agreed cadence delivering.
- **Burst phase**: tx_pattern saturated to 100.0 within the first post-burst cycle (t=102s), ERS=46.4, real `*** REKEY FIRED — escalated to PQ ***`. Held at PQ (ERS 46.4→46.7) for the rest of the burst.
- **No-downgrade confirmed again**: ERS dropped to 1.3–1.4 through all of phase 4, mode stayed `PQ` to the end. Final: `ERS=1.4, mode=PQ`.
- `bw=1.30` consistent throughout, config-driven.
- **Unprompted real anomaly signal, twice**: at t=48–57s and t=78–87s, `anomaly=40.0` appeared on its own (ERS briefly hit 21.2 and 21.5) — I did not run the `tc netem` fault injection this time. Something else on this machine generated real TCP retransmits on `lo` during those windows (40.0 = exactly `w_retransmit(0.4) × 100%`, i.e. the retransmit component alone hit its 10% cap), and the engine picked it up because `/proc/net/snmp` is host-wide, not session-scoped. This is gap #9 (per-interface, not per-session) actually happening, unprompted, in a live run — not hypothetical.
- **New observation**: more samples (n=6 vs n=2) did *not* meaningfully loosen the learned stddev (0.2 pps vs 0.4 pps — both razor-thin). That's because `risk_demo.c`'s traffic generator paces sends with `nanosleep()`, which is far more uniform than real IoT traffic ever would be. The z-score still saturates almost instantly on a real deviation, which is arguably *correct* for this traffic shape — but it means this demo's stddev isn't representative of what real device traffic will look like, and calibration against real captures (gap #8) remains necessary before trusting these exact numbers in production.

---

## Isolated attack scenarios — one component at a time (2026-08-07)

`risk_attack_sim.c` (repo root, `make risk_attack_sim`) complements `risk_demo.c`: instead of one realistic run of everything together, it's four scenarios, each engineered to move exactly one ERS component while holding the others near zero — for confirming each component actually detects the attack it's meant to, without the others muddying the signal. Run all four with `./risk_attack_sim`, or one at a time with `./risk_attack_sim age|anomaly|tx_pattern|boundary`.

Isolation mechanism: `anomaly`/`tx_pattern`/`boundary` override `/proc/net/dev` and `/proc/net/snmp` to a controlled fake file on a fake interface (`atk0`, never a real host interface) via the same `risk_collect_set_proc_net_*_path()` hooks the test suite uses — deterministic, not at the mercy of other real traffic on the host (unlike `risk_demo.c`, which reads genuinely live host counters on purpose). `age` needs no traffic at all — session_created is fabricated directly. `tx_pattern`/`boundary` drive one real TCP loopback connection, same mechanism as `risk_demo.c`. Uses a dedicated fast-cadence config, `risk_engine/config/risk_attack_config.json` (`learning_window=6s`, `full_score_interval=2s`) — this is a diagnostic tool, not a realistic-pacing demo, so it favors quick iteration.

All four scenarios run 2026-08-07, results:

| Scenario | Attack simulated | Result |
|---|---|---|
| `age` | Stale/replayed session token, no re-auth | Fresh: `ERS=0.0, Classical`. Backdated 7200s (2h) on TB1: `ERS=25.9, PQ`. Same on TB2: `ERS=33.7, PQ`. (Numbers below reflect the weight rebalance — see "Two fixes from isolated attack testing.") |
| `anomaly` | Link jamming/corruption/replay forcing errors, drops, retransmits | Clean baseline: `ERS=0.0, anomaly=0.0`. After injecting +35% errors/+27% drops/+47% retransmits: `ERS=45.6, anomaly=100.0, PQ`, real rekey fired. (ERS was 52.0 before the weight rebalance below — same attack, `w_anomaly` is now 0.35 not 0.40.) |
| `tx_pattern` | Compromised device suddenly exfiltrating / beaconing at 5x rate, 4x size | Post-baseline: `ERS=0.1, tx=0.0`. During burst: `ERS=45.7, tx=100.0, PQ`, rekey fired. |
| `boundary` | Identical burst traffic, scored once as TB1 and once as TB2 | TB1 (weight 1.0): `ERS=35.1`. TB2 (weight 1.3): `ERS=45.7`. Same bytes, **10.5-point** ERS gap from structural boundary context alone (35.1 × 1.3 ≈ 45.7, confirms the multiplier is exactly what's producing the gap). |

One fix worth remembering if this gets extended: the first version read the tx_pattern score *after* an extra `sleep(FULL_SCORE_WAIT)` following the burst, which let one more zero-traffic cycle run and decay the reading before it was printed (summary showed `tx=0.0` even though the raw `[risk]` log clearly showed `tx=100.0` mid-burst). Fixed by reading immediately when the burst call returns, not after an additional wait — a full-score cycle already lands during an 8s burst at a 2s cadence, so the peak is already captured.

### Two fixes from isolated attack testing (2026-08-07)

Running the four scenarios in isolation, then re-deriving the ERS formula by hand against each result (`ers = clamp((w_age·age + w_anomaly·anomaly + w_tx·tx) × boundary_weight, 0, 100)`, `risk_ers.c:29-32`), surfaced two real issues.

**Fix 1 — session age could never independently trigger PQ on TB1.** `score_session_age()` is `100·(1 − e^(−age/3600))` — asymptotic, never actually reaches 100 for any finite session length. With the old `w_session_age=0.25`, the weighted contribution's ceiling was exactly `25.0` — and the threshold check is strictly `ers > threshold_classical (25)` (`risk_decision.c:41`). On TB1 (boundary weight 1.0), age's contribution could only approach 25.0 from below, never cross it, no matter how stale the session got. On TB2 (1.3×) it could cross (at ~88 minutes), which is why the original `age` scenario "worked" — it used TB2. A stale-session-replay attack against a TB1-side session would never have been flagged by age alone.

Root cause was `w_session_age (0.25) × 100 = 25`, landing exactly on `threshold_classical (25)` — a coincidence of the specific numbers chosen, not a deliberate design decision. Fixed by rebalancing weights so age's ceiling clears the threshold on both boundaries: `w_session_age: 0.25 → 0.30`, `w_anomaly: 0.40 → 0.35` (taken from the component already flagged as oversensitive — see fix 2), `w_tx_pattern` unchanged at 0.35. New crossing points: age alone now reaches PQ at ~108 min on TB1, ~61 min on TB2. Verified empirically — `age` scenario now backdates to 7200s (2h) and shows both boundaries crossing: TB1 `ERS=25.9, PQ`, TB2 `ERS=33.7, PQ`.

Changed in: `risk_config.c` (`risk_config_set_defaults`), all three JSON configs, `test_ers.c` (4 numeric assertions updated to match: `ers_age_only_tb1`, `ers_anomaly_only_tb1`, `ers_age_and_anomaly_tb1`, `ers_null_session_uses_tb1_weight`).

**Fix 2 — anomaly rates computed from tiny packet samples are noise, not signal.** `score_behavioral_anomaly()` ramps linearly from 0 to 100 between 0% and its max threshold (5%/5%/10% for error/drop/retransmit) then clamps — so it's not literally binary, but the useful graduated range is narrow, and a rate computed from very few packets is statistically unreliable (1 retransmit out of 3 packets reads as 33%, instantly saturating that sub-score). Added `anomaly_min_packet_sample` (default 20, all three configs) — below this many rx packets in a scoring interval, `compute_anomaly_inputs()` returns a zeroed `AnomalyInputs` instead of computing a rate from too small a denominator (`risk_ers.c`, mirrors the "at least one real-traffic sample" gate already applied to the tx_pattern learning window).

**Honest caveat — this does NOT close gap #9.** The unprompted `anomaly=40.0` seen in `risk_demo.c` Run 2 (see above) came from ~200 real packets over 10s — nowhere near small-sample territory, so this specific fix would not have suppressed it. That false positive's actual cause is that `/proc/net/snmp`'s retransmit counter is host-wide, not scoped to the monitored session — any other TCP traffic on the machine gets attributed to whatever session happens to be scored that cycle. Closing that properly needs per-connection retransmit tracking (e.g. `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)` on the session's actual socket instead of parsing the host-wide `/proc/net/snmp`), which requires threading a live socket fd into the risk engine — an architecture change, not a config fix, and explicitly out of scope until the multi-session phase (gap #9's existing deferral stands). The 5%/5%/10% max thresholds also remain flagged as needing calibration against real IoT captures — this fix doesn't touch them, since guessing new percentages without real data wouldn't actually be more correct than the current ones, just a different guess.

Added 3 new tests to `test_ers.c`: `anomaly_inputs_below_min_sample_returns_zero`, `anomaly_inputs_at_min_sample_is_trusted`, `anomaly_inputs_gate_disabled_when_zero` (passing `min_packet_sample<=0` disables the gate — used by the 3 pre-existing tests to preserve their original behavior unchanged).

Full suite after both fixes: `scores` 19/19, `ers` 18/18 (was 15 — 3 new), `decisions` 15/15, `test_session` 9/9, `collect` 11/11. (`test_config.c`/`test_integration.c` remain pre-existing broken builds, unrelated to this change — left alone per earlier instruction, user plans to rewrite them.)

---

## Where things live

| File | What it is |
|---|---|
| `risk_engine/RiskEngine.md` | Public API reference — keep in sync with `include/risk_engine.h` |
| `risk_engine/INTEGRATION_GUIDE.md` | How to wire the module into gateway.c |
| `risk_engine/PROGRESS.md` | This file — current status, gaps, checklist |
| `risk_engine/src/risk_scores.c` | Pure scoring functions per component |
| `risk_engine/src/risk_ers.c` | Combines component scores into one ERS |
| `risk_engine/src/risk_decision.c` | ERS → crypto mode + rekey decision |
| `risk_engine/src/risk_api.c` | Public API + background scoring loop |
| `risk_engine/src/risk_collect.c` | Reads `/proc`, iptables, and per-socket `TCP_INFO` (Phase 3) |
| `risk_engine/src/risk_dss.c` | DSS formula + `session_registry.json` loader (Phase 4) |
| `docs/risk/phase-reports/` | Per-phase detail for the 2026-09-20 redesign (Phases 0-4) |
| `risk_engine/config/risk_config.json` | Tunable weights, thresholds, intervals (real deployment) |
| `risk_engine/config/risk_demo_config.json` | Same, tuned for the live demo (lo interface, agreed cadence) |
| `risk_engine/config/risk_attack_config.json` | Fast cadence for `risk_attack_sim.c` (diagnostic, not realistic pacing) |
| `risk_engine/config/session_registry.json` | 17-type DSS registry + traffic envelopes (Phase 4) |
| `risk_demo.c` | Live simulation against real `/proc` data + real TCP traffic — `make risk_demo` |
| `risk_attack_sim.c` | Isolated per-component attack scenarios — `make risk_attack_sim` |
| `risk_engine/tests/` | `make scores` / `ers` / `decisions` / `test_config` / `test_session` / `collect` / `integration` |
