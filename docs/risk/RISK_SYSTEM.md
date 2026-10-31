# Risk Module — Single Source of Truth

> **This is the canonical, living document for everything risk-related in this project.**
> If another doc in this repo disagrees with this one, **this file wins** — update the
> other doc or delete it. Every teammate picking up risk work should read this file
> first, and every teammate landing risk work should update it (see [§13 Changelog](#13-changelog)
> at the bottom) before moving on.
>
> Supporting documents (detailed historical narrative, API text, scenario walkthroughs)
> live alongside this file in `docs/risk/` — see [§12 File Map](#12-file-map). They are
> reference material, not a second source of truth, and are timestamped to show their age.

**Last updated:** 2026-09-20  
**Older reference docs (all timestamped):** RiskEngine.md (2026-09-20) | PROGRESS.md (2026-09-20) | INTEGRATION_GUIDE.md (2026-09-20) | SYNTHETIC_RUNNER.md (2026-09-20) | parameter-sharing.md (2026-08-07, historical — merged banner added 2026-09-20, body kept as the original prototype snapshot)
**Branch:** `risk/redesign-risk-arch` (Phases 0-4 of `CLAUDE_CODE_RISK_REDESIGN_PROMPT.md`)
**Overall status:** ERS now has 5 channels (age/anomaly/tx/key-wear/declaration-mismatch,
§4) with an opt-in log-odds model alongside the original linear one (§4.1). DSS is
**ported into `risk_engine`** (§5) and CRS is **implemented** (§3) — both gated by
`dss_enabled` (default false, so today's live behavior is unchanged).
**🚨 Not yet reachable from the live gateway:** there is still no wire-protocol field
carrying `session_type` from device to gateway — see the urgent note in §3 before
enabling `dss_enabled` anywhere real. Dual-trust-boundary scoring (different formulas
per boundary) is still **not fully implemented** — per-boundary logit weight blocks
exist (§4.1) but both boundaries currently hold identical values. See
[§8](#8-gap-analysis-what-the-requirements-ask-for-vs-what-exists).

---

## Table of Contents

1. [Purpose & Scope](#1-purpose--scope)
2. [System Architecture](#2-system-architecture)
3. [Combined Risk Score (CRS)](#3-combined-risk-score-crs)
4. [Environmental Risk Score (ERS) — Calculations](#4-environmental-risk-score-ers--calculations)
5. [Data Sensitivity Score (DSS) — Calculations](#5-data-sensitivity-score-dss--calculations)
6. [Decision & Rekey Policy](#6-decision--rekey-policy)
7. [Configuration Reference](#7-configuration-reference)
8. [Gap Analysis: Requirements vs. What Exists](#8-gap-analysis-what-the-requirements-ask-for-vs-what-exists)
9. [Gateway Integration Status](#9-gateway-integration-status)
10. [Progress Snapshot](#10-progress-snapshot)
11. [Testing & Threat-Model-Driven Weight Calibration](#11-testing--threat-model-driven-weight-calibration)
12. [File Map](#12-file-map)
13. [Changelog](#13-changelog)

---

## 1. Purpose & Scope

The Risk Module decides, per session, whether the gateway should use **classical** or
**post-quantum (PQ)** cryptography — and triggers a live rekey when a session's risk
escalates enough to warrant upgrading mid-session.

Risk is meant to have two layers:

| Layer | Name | Answers | Status |
|---|---|---|---|
| **Environmental** | ERS (Effective/Environmental Risk Score) | "How risky does this session's *behavior and context* look right now?" | ✅ Implemented, integrated into `gateway.c` |
| **Application** | DSS (Data Sensitivity Score) | "How sensitive is the *data* this session carries?" | ✅ Ported into `risk_engine` (Phase 4), gated by `dss_enabled` — 🚨 not yet reachable from the live gateway, see [§3](#3-combined-risk-score-crs) |

The two combine into one **Combined Risk Score (CRS)**, which is what actually drives
the crypto decision. See [§3](#3-combined-risk-score-crs).

**Current scope lock (per PROGRESS.md, carried forward):** solidifying the
**server↔gateway** trust boundary (TB2) first. Client↔gateway (TB1) is real in the
type system (`BoundaryID`) but not yet exercised end-to-end — `gateway.c` hardcodes
every session to TB2 today. Cross-session / multi-concurrent-session scoring is
explicitly out of scope until this phase closes.

---

## 2. System Architecture

### 2.1 Two trust boundaries

The system is meant to score two distinct links, each representing a different
adversary model and a different position in the data path:

```
┌─────────┐   TB1 (client ↔ gateway)   ┌─────────┐   TB2 (gateway ↔ server)   ┌────────┐
│  Client  │ ───────────────────────── │ Gateway  │ ─────────────────────────  │ Server │
│ (IoT dev)│      "internal" link       │ (Local CA)│      "external" link       │ (cloud)│
└─────────┘                             └─────────┘                             └────────┘
```

- **TB1 — Client ↔ Gateway.** The IoT device talks to the gateway. This is the
  "internal" boundary. Lower baseline trust cost today: `boundary_risk_weight_tb1 = 1.0`.
  This is the link where DSS actually plugs in conceptually — see [§5](#5-data-sensitivity-score-dss--calculations)
  — because the client is the one declaring `session_type` and the gateway is the one
  classifying it.
- **TB2 — Gateway ↔ Server.** The gateway talks to the upstream/cloud server. This is
  the "external" boundary. Higher baseline trust cost: `boundary_risk_weight_tb2 = 1.3`.
  This is the boundary `gateway.c`/`server.c` currently implement and the one all live
  demos (`risk_demo.c`, `risk_attack_sim.c`) exercise.

**Today, both boundaries run through the identical ERS formula** — `BoundaryID` only
selects a scalar multiplier (1.0 vs 1.3) applied to the same weighted sum. They do
**not** currently have different scoring logic, different weight sets, or different
DSS treatment. Requirement #2 (see [§8](#8-gap-analysis-what-the-requirements-ask-for-vs-what-exists))
asks for each boundary to follow genuinely different scoring — that is a design/build
gap, not something already in place. This document treats that as an open next step,
not a completed feature.

### 2.2 Two branches, one system — MERGED (Phase 4, 2026-09-20)

**Historical, kept for context.** The risk logic used to be split across two
unreconciled branches: `feat/session-risk-monitoring` (the full ERS pipeline, live in
`gateway.c`, but `crs_score` was literally the ERS value with no DSS term) and
`feat/application-specific-parameter-sharing` (the DSS formula + 17-entry registry +
`CRS = alpha·DSS + beta·ERS` logic, but only as a standalone mock gateway/device CLI —
no real ERS, no real crypto, not wired to any real session state, and its `protocol.h`
was an explicit reconstruction, not extracted from the real codebase).

**What actually happened:** Phase 4 of the 2026-09-20 redesign ported the DSS formula
and registry into this branch's real `risk_engine` (`risk_dss.c`,
`session_registry.json`) and replaced the `crs_score = ers` placeholder with the real
combination (§3) — gated by `dss_enabled` so existing behavior doesn't change until
explicitly opted in. **What did *not* happen:** the parameter-sharing prototype's
`protocol.h` reconstruction was never reconciled with the real
`session-management/protocol.h`, and still isn't — the real protocol has no
`session_type` field, so the ported DSS logic has no way to receive a real device's
declared type yet. See [§3](#3-combined-risk-score-crs)'s urgent note — this is the one
piece of "the central integration task" that's still open, not the DSS/CRS logic
itself, which is done. Full detail in `docs/risk/phase-reports/PHASE_4_REPORT.md`.

### 2.3 Data flow (today, ERS only, TB2 only)

```
gateway startup
  risk_engine_init(config_path)        → loads risk_config.json
  risk_set_available_modes(...)        → tells engine which crypto modes hardware supports
  risk_register_rekey_callback(...)    → registers on_risk_rekey()
  risk_engine_start()                  → spawns fast-watch thread (5s) + full-score thread (30s)

new session (server connects to gateway)
  trust_boundary = TB2                 ← hardcoded, see gap #3 in PROGRESS.md
  risk_evaluate(session_id, boundary, session_created, device_ip)
    → registers session, seeds counters, runs one scoring cycle synchronously
    → returns Classical or PQ (this becomes the session's initial kem_mode)

session running
  gateway calls risk_report_tx() after every send/recv        → feeds tx-pattern baseline
  fast-watch thread (every 5s)   → checks for traffic spikes
  full-score thread (every 30s)  → recomputes ERS, may fire rekey callback
  learning window (first 60s)    → samples rate/size, freezes mean+stddev baseline
  ERS = clamp((w_age·age + w_anomaly·anomaly + w_tx·tx) × boundary_weight, 0, 100)
  ERS ≤ threshold_classical → Classical, else → PQ
  escalation (Classical→PQ) fires the rekey callback — no downgrade, ever

session ends
  risk_session_close(session_id) → cleanup, before session_destroy()
```

---

## 3. Combined Risk Score (CRS)

**Implemented in Phase 4 (2026-09-20), gated by `dss_enabled` (default: false).**

```
mode = PQ if (DSS floor hit) OR (saturation override) OR (CRS > threshold_classical)
       else Classical

linear model:  CRS = α · DSS + β · ERS          (a raw weighted sum of two 0-100 scores)
logit model:   CRS ≡ ERS                        (DSS is folded in as another log-odds
                                                  term inside compute_ers()'s own
                                                  sigmoid, not blended afterward —
                                                  see §4.1)
```

`α = 0.5`, `β = 0.5` (config, PLACEHOLDER — ported from the prototype's defaults, not
re-derived). `dss_pq_required_floor = 90.0` (config, PLACEHOLDER): if `DSS ≥` this at
handshake, the session's initial posture is PQ regardless of ERS/CRS, and — like the
existing no-downgrade rule — this can only be raised further mid-session
(`risk_redeclare_session_type()`), never relaxed.

**When `dss_enabled` is false (today's default):** `compute_decision()` sets
`crs_score = ers` exactly as before Phase 4 — zero behavior change for any deployment
that doesn't opt in. This is the same gating pattern Phase 1's `ers_model` and Phase 2's
weight rebalance used: the new capability exists and is fully testable, but doesn't
change default behavior until explicitly turned on.

> **🚨 URGENT — needs session-management team coordination before this can go live.**
> `risk_evaluate_ex()` (the function that actually computes DSS) takes a `session_type`
> string, but **there is still no field in `session-management/protocol.h` to carry
> it from device to gateway.** This was true before Phase 4 (§5.4 item 5, pre-existing)
> and is still true after it — Phase 4 was scoped, on request, to **not** touch
> `session-management/protocol.h` or `gateway.c`'s handshake parsing, pending a
> deliberate discussion with that team about the wire format (length-prefixed vs.
> fixed-size field, versioning, bounds-checking). Until that discussion happens and
> lands, `dss_enabled` can be turned on and exercised directly (tests, a standalone
> caller), but the **live gateway has no way to learn a real `session_type`** and will
> keep calling the plain `risk_evaluate()` wrapper (`session_type = NULL`) — which,
> once `dss_enabled=true`, means every real session gets the worst-case DSS fallback
> (fails closed, not silently ignored — see §5.4 item 1 — but also not useful
> differentiation between session types). **Action needed: schedule this with
> session-management before flipping `dss_enabled` in any real deployment.**

**Why this note matters for calibration:** any weight-tuning work done on the ERS
weights is tuning **ERS alone**, which only equals CRS when `dss_enabled` is false. Once
DSS is enabled for real, per the parameter-sharing findings, DSS for most medical
session types already exceeds 12.5 (0.5 × DSS) on its own, meaning ERS's headroom under
the threshold shrinks for high-sensitivity session types. Flagged as an open calibration
question in [§11](#11-testing--threat-model-driven-weight-calibration).

---

## 4. Environmental Risk Score (ERS) — Calculations

Source of truth for this section: `risk_engine/src/risk_scores.c`, `risk_ers.c`,
`risk_decision.c` (code, not docs — verified 2026-09-09).

### 4.1 Top-level formula

Two models exist as of Phase 1 (`risk_ers.c::compute_ers()`), selected by
`config.ers_model`. **Default remains `"linear"`** — the switch to `"logit"` is a
config change any deployment can make, but it hasn't been reviewed/approved as the new
default yet. As of Phase 4, ERS has five channels, not three — see §4.2-§4.4b for what
each one measures.

**Linear (default):**

```
ERS = clamp( (w_session_age · age_score + w_anomaly · anomaly_score + w_tx_pattern · tx_score
              + w_key_wear · key_wear_score + w_declaration_mismatch · declaration_mismatch_score)
             × boundary_weight,
             0, 100 )
```

Current weights (`risk_config.json`): `w_session_age = 0.05`, `w_anomaly = 0.25`,
`w_tx_pattern = 0.25`, `w_key_wear = 0.25`, `w_declaration_mismatch = 0.20` (sum 1.0).
Boundary weight: TB1 = 1.0, TB2 = 1.3. DSS is **not** folded in here for the linear
model — see §3 for the separate CRS blend that happens after this.

**Logit (opt-in via `"ers_model": "logit"`):**

```
z_x = x_score / 100  for each channel x

logit_p = w0 + w_age·z_age + w_anomaly·z_anom + w_tx·z_tx + w_key_wear·z_key_wear
             + w_declaration_mismatch·z_decl
             + w_dss·z_dss                          (only if dss_enabled — §3)
             + boundary_logit_bias
ERS = 100 · sigmoid(logit_p)                          (== CRS when dss_enabled, §3)
```

`w0`/`w_age`/`w_anomaly`/`w_tx`/`w_key_wear`/`w_declaration_mismatch`/`w_dss` come from a
per-boundary block (`ers_logit.tb1.*` / `ers_logit.tb2.*`) so each boundary *can*
diverge — both blocks currently hold identical **PLACEHOLDER, not calibrated** values
(see §7). The boundary multiplier is replaced by an additive
`boundary_logit_bias_tb1`/`_tb2` in this model; `boundary_logit_bias_tb2 = ln(1.3)` was
chosen specifically to reproduce the linear model's 1.3× TB2 multiplier exactly in
odds-space, not re-guessed. `sigmoid()` in `risk_ers.c` is the numerically-stable
two-branch form; `compute_ers()` fails closed (`ERS = 100`) if `logit_p` is ever
non-finite.

**Saturation override (applies under either model):** if any single sub-score (session
age, anomaly, tx pattern, key wear, or declaration mismatch — each 0-100) reaches
`saturation_override_threshold` (config, placeholder 90), `compute_decision()` forces
`PQ` regardless of the combined ERS/CRS/threshold comparison, and records which channel
did it in `RiskDecision.override_reason` (`risk_decision.c`). This directly fixed the
original dilution case (Phase 1): under the logit weights, `anomaly = 70` alone (with
everything else at 0) crosses `threshold_classical` on its own even without saturating,
and any channel at ≥90 escalates unconditionally either way.

### 4.2 Component 1 — Session Age (demoted to a freshness term, Phase 2)

```c
score_session_age(age_seconds) = 100 × (1 − e^(−age_seconds / 3600))
```

Exponential, asymptotic to 100 — never actually reaches it for any finite session.
Reference points: ~63 at 1 hour, ~87 at 2 hours. **The formula itself is unchanged by
Phase 2** — only its weight changed (see below). This score alone can no longer force a
decision the way it used to; see §4.2b for the component that now carries that role.

**History (2026-08-07 rebalance, superseded by Phase 2's reweighting below):** with the
old `w_session_age = 0.25`, the weighted contribution's ceiling was exactly
`0.25 × 100 = 25.0` — landing exactly on `threshold_classical = 25`. Since the decision
check is strictly `ers > threshold` (`risk_decision.c:41`), age alone could approach but
never *cross* 25 on TB1 (multiplier 1.0), meaning a stale/replayed session on the
internal boundary could never be flagged by age alone, no matter how old. Fixed at the
time by raising `w_session_age` to 0.30 and lowering `w_anomaly` from 0.40 to 0.35.

**Phase 2 (2026-09-20) — demoted further, to `w_session_age = 0.05`:** wall-clock age was
always a weak proxy for the risk that actually matters for HNDL and key-wear exposure —
an idle 4-hour session that sent 12 packets scored the same as a saturated one of the
same age (`RISK_CRITIQUE_AND_CALIBRATION.md` §6.1). §4.2b below replaces it as the
dominant signal with something the engine can measure directly: bytes and messages
actually encrypted under the current key. Session age is kept only as a small
re-auth-freshness term — a session that has run a very long time without ever
rekeying is still slightly more suspicious independent of how much it actually sent —
not as the primary HNDL-exposure signal. Logit model: `w_age` demoted from 4.6 to 1.5
for the same reason (`risk_config.json`, both boundary blocks).

### 4.2b Component 1b — Key Wear (Phase 2 addition)

```c
key_wear = 100 × clamp( max( bytes_under_current_key / key_wear_bytes_limit,
                             messages_under_current_key / key_wear_msgs_limit ),
                        0, 1 )
```

`risk_scores.c::score_key_wear()`. Linear to the configured limit, not exponential —
these are hard usage ceilings from published AEAD guidance, not a decaying-hazard curve,
so "50" is meant to read as "half the policy budget used."

**Counters:** `bytes_under_current_key` / `messages_under_current_key` on `SessionState`
accumulate every call to `risk_report_tx()` (the same bytes/packets parameter it already
took — no signature change was needed) and are 64-bit and **saturating**, never wrapping,
so a counter overflow fails toward PQ rather than silently resetting to a low score.
They reset to 0 only on `risk_notify_rekeyed(session_id)` — a new public function that
both of `gateway.c`'s rekey completion paths (`handle_rekey_request()` and
`request_rekey()`) now call right after receiving `MSG_REKEY_DONE` (wired in this same
phase — see §9). Before any rekey, these counters simply track bytes/messages since
session start, which is the correct behavior for a session that has never rekeyed.

**Limits (config, POLICY PLACEHOLDERS — not the cryptographic hard ceilings themselves):**

| Field | Default | Hard ceiling it stays well below |
|---|---|---|
| `key_wear_bytes_limit` | 2^32 = 4,294,967,296 bytes (~4.3 GB) | ~2^38.5 bytes (~389 GB) per RFC 8446 §5.5's record-count limit |
| `key_wear_msgs_limit` | 2^20 = 1,048,576 messages | ~2^24.5 messages (~23.7M) per RFC 8446 §5.5 — the binding constraint, tighter than SP 800-38D's raw 2^32 IV-uniqueness bound |

**Cited sources (full citation with URLs in `risk_scores.c`):**
- NIST SP 800-38D §8.3 ("RBG-based construction"): a random 96-bit GCM IV limits a
  single key to 2^32 invocations across all uses of that key.
- RFC 8446 §5.5 ("Limits on Key Usage"): AES-GCM should rekey by 2^24.5 full-size
  (2^14-byte) TLS records per connection, keeping a ~2^-57 AE-security safety margin —
  this is the tighter, binding constraint on messages, not SP 800-38D's raw bound.
- RFC 9147 (DTLS 1.3) is **not** cited: this gateway's data phase runs over a persistent
  TCP connection (framed, not datagram), so DTLS's datagram/epoch-specific limits don't
  apply the way TLS 1.3's do.

### 4.3 Component 2 — Behavioral Anomaly

**Phase 3 (2026-09-20) replaced the primary measurement path.** There are now two paths,
selected per-session by whether a socket was registered and `TCP_INFO` was readable —
`RiskDecision.anomaly_source` reports which one produced `component_anomaly` this cycle.

**Preferred path — per-socket `TCP_INFO`** (`risk_collect_socket_tcp_info()` in
`risk_collect.c`, scored by `score_socket_anomaly()` in `risk_scores.c`):

```c
retransmit_rate = retransmit_delta / pkt_delta   // tcpi_total_retrans delta, this session's socket only
loss_rate       = loss_delta       / pkt_delta   // tcpi_lost delta, this session's socket only
rtt_spike_ratio = rttvar_us / max(rtt_us, 1)     // instantaneous jitter ratio, not a delta

rt  = clamp(retransmit_rate / socket_retransmit_max × 100, 0, 100)  // default max 0.10
ls  = clamp(loss_rate       / socket_loss_max       × 100, 0, 100)  // default max 0.05
jit = clamp(rtt_spike_ratio / socket_rtt_spike_max  × 100, 0, 100)  // default max 0.5

anomaly_score = clamp(socket_w_retransmit·rt + socket_w_loss·ls + socket_w_rtt_spike·jit, 0, 100)
```

`pkt_delta` is the same app-level packet count `risk_report_tx()` already accumulates for
tx-pattern scoring (reused here rather than adding a second counter), gated by the same
`anomaly_min_packet_sample` the host-wide path uses (same "too few samples to trust a
rate" reasoning). `rt`/`ls`/`jit` use their own PLACEHOLDER maxes/weights
(`socket_w_retransmit=0.40`, `socket_w_loss=0.30`, `socket_w_rtt_spike=0.30`), distinct
from the host-wide path's, because these are different physical quantities (segment-level
ratios and an RTT-jitter ratio, not interface error/drop rates) — reusing the host-wide
numbers would have been dimensionally wrong, not just imprecise.

**Fallback path — host-wide `/proc/net/dev`/`/proc/net/snmp`** (unchanged from before
Phase 3):

```c
error_rate      = rx_error_delta      / rx_packet_delta
drop_rate       = rx_drop_delta       / rx_packet_delta
retransmit_rate = retransmit_delta    / rx_packet_delta

e = clamp(error_rate      / 0.05 × 100, 0, 100)   // saturates at 5% error
d = clamp(drop_rate       / 0.05 × 100, 0, 100)   // saturates at 5% drop
r = clamp(retransmit_rate / 0.10 × 100, 0, 100)   // saturates at 10% retransmit

anomaly_score = clamp(0.30·e + 0.30·d + 0.40·r, 0, 100)
```

**When the fallback fires:** no `risk_register_socket()` call was ever made for this
session (`registered_fd == -1`), or `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)` failed
this cycle (e.g. `EBADF` because the caller closed the fd, or a kernel too old to
populate the fields this needs) — `risk_collect_socket_tcp_info()` logs once and returns
-1 rather than crashing, and `update_socket_anomaly()` in `risk_api.c` sets
`anomaly_source = RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED` so the degradation is visible
in `RiskDecision` and the gateway log, not silent.

**Small-sample guard (both paths):** if the relevant packet delta is below
`anomaly_min_packet_sample` (default 20), the affected rate(s) are held at 0 instead of
computing a rate from too few packets — added 2026-08-07 for the host-wide path (1
retransmit out of 3 packets reading as 33%), reused as-is for the per-socket path.

**Gap #9 (per-interface not per-session) — now fixed for any session that registers its
socket, degraded-not-broken otherwise:** the host-wide `/proc/net/snmp` path is still
exactly the flaw originally documented here — on a gateway handling more than one
session, every session sees the same reading, confirmed live in `risk_demo.c` Run 2
(unrelated loopback traffic produced a false `anomaly=40.0`). Phase 3 doesn't delete
that flaw, it makes it the *labeled fallback* instead of the *only* path: `gateway.c`
now calls `risk_register_socket()` right after `step2_evaluate_risk()` (session_id must
exist first), so the live gateway's own sessions use the per-socket path by default —
the host-wide path only fires for a session that skipped registration or hit a socket
error, and that fact is now recorded in `anomaly_source` rather than silently
conflated with a genuine per-socket reading.

### 4.4 Component 3 — Transmission Pattern

Learns a per-session baseline during the first `learning_window_seconds` (60s), then
scores ongoing deviation from it for the rest of the session.

**Baseline (learning phase):** running mean and variance of packet rate and packet size,
sampled once per scoring interval, **only on intervals with real traffic** (idle
intervals aren't sampled — this was a real bug, see §10 gap #10). The window doesn't
close on elapsed time alone; it waits for at least 1 real-traffic sample.

**Deviation scoring (post-baseline), two paths depending on sample count:**

Statistical path (`learning_sample_count ≥ 2` and `stddev > 0`) — z-score against a
`mean + 2σ` boundary:

```c
z = (current − mean) / stddev
deviation = 0                                    if z ≤ 2.0
          = clamp((z − 2.0) / 2.0 × 100, 0, 100)  if z > 2.0   // saturates at 4σ
```

Fallback path (`< 2` samples) — flat tolerance:

```c
upper = mean × 1.5
deviation = 0                                      if current ≤ upper
          = clamp((current − upper) / upper × 100, 0, 100)
```

Rate and size deviations are computed independently (one can be on the statistical
path while the other falls back), then combined:

```c
tx_score = clamp(0.6 × rate_deviation + 0.4 × size_deviation, 0, 100)
```

**Baseline stays frozen** after the window closes — deliberate: deviation is
re-evaluated every cycle against the session-start baseline rather than a rolling one,
which is more resistant to slow-drift evasion but means the "normal" reference never
adapts within a session.

**Known limitation (Scenario 3 in SYNTHETIC_RUNNER.md, "session-start attack"):** if an
attack is present *from session start*, the learning window learns the attack traffic
as the baseline — tx_score stays 0 even after the window closes, because there's no
deviation from a poisoned baseline. Only the anomaly channel catches this case today.
Cross-session device profiling (comparing against a device's history across *past*
sessions, not just this one) would close this gap — explicitly deferred (gap #6, "Case
1"), config field `profile_min_sessions` exists but is unused by any scoring function.

### 4.5 Component 4 — Network Boundary Context

Not a 0–100 sub-score — a multiplier applied to the weighted sum of the other three:

```c
boundary_weight = config.boundary_risk_weight_tb1   // 1.0, if BoundaryID == TB1
                 = config.boundary_risk_weight_tb2   // 1.3, if BoundaryID == TB2
```

Config-driven since 2026-08-07 (previously hardcoded, gap #2 — now resolved). The 1.3×
value for TB2 is an initial estimate, not validated against real traffic data.

Verified empirically (`risk_attack_sim.c boundary` scenario): identical burst traffic
scored once per boundary — TB1: `ERS=35.1`, TB2: `ERS=45.7`. `35.1 × 1.3 ≈ 45.7` —
confirms the multiplier is exactly what produces the gap, no other logic differs.
**This is the concrete demonstration that, today, the two boundaries differ only by this
scalar — not by different scoring.**

---

## 5. Data Sensitivity Score (DSS) — Calculations

**Status: ported into `risk_engine` in Phase 4 (2026-09-20) — `risk_dss.c` / `risk_dss.h`
/ `risk_engine/config/session_registry.json`.** Gated by `dss_enabled` (default false —
see §3). **Not yet reachable from the live gateway** — see the urgent note in §3: there
is no wire-protocol field carrying `session_type` from device to gateway, so
`gateway.c` still only calls `risk_evaluate()` (`session_type = NULL`). Everything
below is implemented and directly callable/testable (`risk_evaluate_ex()`,
`risk_dss_lookup()`), just not wired into the live handshake yet.

### 5.1 Concept

A device does **not** carry its own risk model. At firmware build time it only knows
two strings: `device_id` (e.g. `"monitor-001"`) and `session_type` (e.g.
`"patient-vitals-stream"`). All sensitivity knowledge — horizon, reversibility,
aggregation, and the DSS formula — lives exclusively in the **gateway's session
registry**. The gateway is the single authority that classifies a session type.

This is the natural fit for **TB1 (client↔gateway)** — the client is the one declaring
`session_type` at session open, and the gateway is the one scoring it — which is why
§2.1 frames DSS as belonging conceptually to the client↔gateway boundary, even though
today's implementation doesn't wire boundary to DSS at all.

### 5.2 Formula

```
DSS = clamp( horizon_base[h] × reversibility_modifier[r] + aggregation_addend[a], 0, 100 )
```

`risk_dss.c::risk_dss_score()`. Every value below is now a config field
(`dss_horizon_base.*` / `dss_reversibility_modifier.*` / `dss_aggregation_addend.*`,
§7), not hardcoded — ported verbatim from the prototype, values unchanged:

| Parameter | Values (ordered low → high sensitivity) |
|---|---|
| `horizon_base` | ephemeral = 5.0, short-term = 30.0, long-term = 70.0, permanent = 95.0 |
| `reversibility_modifier` | recoverable = 0.70, partially-recoverable = 1.00, irreversible = 1.25, reserved = 1.00 |
| `aggregation_addend` | one-off = 0.0, recurring = 10.0 |

### 5.3 Session type registry (17 medical types)

Ported into `risk_engine/config/session_registry.json`, loaded by
`risk_dss_load_registry()` at `risk_engine_init()`. **Correction made while porting:**
this table previously had `physiological-alarm` listed as
long-term/irreversible/recurring (DSS 97.5) — checked directly against the prototype's
`session_registry.c` source (not this doc) while porting, and the prototype actually has
it as **short-term/partial/recurring (DSS 40.0)**. That was a transcription error in an
earlier version of this doc, not in the prototype's code; fixed in both the table below
and the ported `session_registry.json`.

| Session Type | Horizon | Reversibility | Aggregation | DSS |
|---|---|---|---|---|
| `patient-vitals-stream` | permanent | irreversible | recurring | 100 (clamped) |
| `ecg-waveform-stream` | permanent | irreversible | recurring | 100 (clamped) |
| `physiological-alarm` | short-term | partial | recurring | 40.0 |
| `waveform-snapshot` | permanent | irreversible | one-off | 100 (clamped) |
| `therapy-status` | permanent | irreversible | recurring | 100 (clamped) |
| `medication-dispensing` | long-term | irreversible | one-off | 87.5 |
| `delivery-event-log` | long-term | partially-recoverable | recurring | 80.0 |
| `diagnostic-result` | permanent | irreversible | one-off | 100 (clamped) |
| `qc-calibration-result` | short-term | recoverable | recurring | 31.0 |
| `imaging-upload` | permanent | irreversible | one-off | 100 (clamped) |
| `imaging-annotation` | permanent | irreversible | one-off | 100 (clamped) |
| `device-registration` | short-term | recoverable | one-off | 21.0 |
| `device-heartbeat` | ephemeral | recoverable | recurring | 13.5 |
| `device-config` | short-term | partially-recoverable | one-off | 30.0 |
| `firmware-update` | long-term | irreversible | one-off | 87.5 |
| `audit-log-upload` | long-term | partially-recoverable | recurring | 80.0 |
| `patient-location` | long-term | partially-recoverable | recurring | 80.0 |

(These 17 DSS values are recomputed here directly from `risk_dss_score()`'s formula
against each type's horizon/reversibility/aggregation — several differ from the
pre-Phase-4 version of this table, which appears to have been computed by hand and had
more than just the `physiological-alarm` row wrong; e.g. `waveform-snapshot` clamps to
100, not 37.5. Treat this table, not the git history of this doc, as the source of
truth going forward — or better, treat `session_registry.json` + `risk_dss_score()` as
the actual source of truth and regenerate this table from them if it drifts again.)

### 5.3b Expected traffic envelope (Phase 4 part 3, new)

Each registry entry also carries an expected traffic envelope — message size range
(bytes), rate range (messages/sec), and direction ratio (fraction of bytes flowing
device→gateway) — consumed by `declaration_mismatch` scoring (§4.4b). **Every envelope
value in `session_registry.json` is a PLACEHOLDER**: an order-of-magnitude guess based
on each session type's description (e.g. `imaging-upload` gets a large one-off size
range, `device-heartbeat` gets a small recurring one), not measured from any real
device. See `session_registry.json`'s own `_comment` field.

### 5.4 Design issues, ported from the prototype's own notes

Carried over from the prototype's "Design Decisions" and "Open Questions" sections —
now answered/resolved where the engine-side work was in scope, still open where it
depends on session-management (§3's urgent note):

1. **✅ Done.** Conservative-by-failure fix ported as-is: `risk_dss_lookup()` maps a
   `NULL`/unregistered `session_type` to the registry's `unknown_fallback` triple
   (config-driven, default permanent/irreversible/recurring, DSS≈100) with
   `session_type_known=0` signaled in `RiskDecision`, never an all-zero default.
2. **✅ Done.** `SessionState.dss_score` lives on the per-session store
   (`risk_session.c`), keyed by `session_id`, not by device — a device that scores PQ
   in one session carries nothing into an unrelated future session. Confirmed by
   inspection, not by a new test (out of scope this phase).
3. **Threshold calibration — recommendation, not yet decided:** keep a single
   `threshold_classical` for now rather than splitting it. Splitting adds a second
   free parameter with no data to fit it against (same non-identifiability concern
   `RISK_CRITIQUE_AND_CALIBRATION.md` §5.3 raises for the ERS weights), whereas
   `alpha`/`beta` already give a blend knob for the linear model — if the "13-15 of 17
   resolve to PQ" behavior turns out to be too aggressive once real deployments exist,
   adjust `alpha` (weight DSS down relative to ERS) before introducing a second
   threshold. Revisit once §11's calibration framework has real data to check this
   against; recording this as a recommendation, not a silent decision, per the
   redesign prompt's instruction.
4. **`dss_flags` returned to the device — recommendation:** don't return it. The
   gateway is the sole classification authority (§5.1); handing `dss_flags` back adds
   an information-disclosure surface (device learns exactly how the gateway scored it,
   useful for an adversary probing the classifier) for a debugging convenience that a
   server-side log line already provides. If device-side test validation genuinely
   needs it, gate it behind a build-time debug flag, never in a production wire
   message.
5. **Still open — see §3's urgent note.** Wire protocol has no DSS/`session_type`
   field. `session-management/protocol.h`'s real message structs (confirmed by
   reading the file directly, not the prototype's reconstruction) carry no such field.
   Deliberately **not addressed in Phase 4** per an explicit scoping decision: this
   needs a scheduled discussion with the session-management team about the wire
   format before any protocol.h change lands.

---

## 6. Decision & Rekey Policy

Source: `risk_decision.c::compute_decision()`.

**Decision order (Phase 4 — evaluated in this sequence, first match wins):**

```
1. floor_applied?            (dss_enabled && dss_score >= dss_pq_required_floor)  -> PQ
2. saturation override?      (any ERS sub-score >= saturation_override_threshold) -> PQ
3. CRS > threshold_classical?                                                     -> PQ
   otherwise                                                                      -> Classical
```

Pre-Phase-4 (i.e. `dss_enabled=false`, today's default), step 1 never fires and CRS ==
ERS, so this reduces to exactly the pre-existing rule:

```
recommended_mode = Classical   if ERS ≤ threshold_classical (25.0)
                  = PQ         if ERS >  threshold_classical
```

**No-downgrade rule:** once a session has been recommended PQ, it stays PQ for the rest
of its lifetime, regardless of what the score does afterward. De-escalation only
happens at session restart, never mid-session. Confirmed design, not a bug — verified
live in `risk_demo.c` Run 2: ERS dropped to 1.4 after a burst subsided; mode stayed PQ
to the end.

**Rekey trigger:** fires exactly when the recommended mode *upgrades* (Classical → PQ)
relative to the previous scoring cycle. Already-PQ sessions never re-fire (there's no
higher mode to move to). The very first scoring cycle for a session never fires a
rekey (no prior mode to compare against). There is **no** separate delta-threshold or
absolute-threshold rekey trigger — that design existed in early docs/tests and was
removed from the code; the docs have since been corrected to match.

**Hardware fallback:** if `risk_set_available_modes()` was called and the recommended
mode isn't in the supported list, the engine downgrades PQ→Classical. If even Classical
is unavailable, it logs a warning and uses Classical anyway (marked `REVIEW LATER` in
code — no better fallback defined yet).

---

## 7. Configuration Reference

Canonical values, `risk_engine/config/risk_config.json` (deployed) —
`risk_demo_config.json` and `risk_attack_config.json` differ only in interface names
and cadence, tuned for local demo/diagnostic runs, not production topology.

| Field | Value | Meaning |
|---|---|---|
| `tb1_interface` | `eth0` | Dormant — TB1/client-gateway link not yet exercised |
| `tb2_interface` | `wlp4s0` | Real, in active use |
| `boundary_risk_weight_tb1` | 1.0 | TB1 ERS multiplier |
| `boundary_risk_weight_tb2` | 1.3 | TB2 ERS multiplier |
| `learning_window_seconds` | 60 | Tx-pattern baseline collection window (~6 samples at default cadence) |
| `full_score_interval_seconds` | 10 | Full ERS recompute cadence |
| `fast_watch_interval_seconds` | 2 | Fast anomaly-spike watch cadence |
| `fast_watch_pkt_threshold` | 100 | Packets/interval that trip the fast-watch path |
| `fast_watch_err_threshold` | 10 | Errors/interval that trip the fast-watch path |
| `w_session_age` | 0.05 | ERS weight, session age / freshness component (demoted, Phase 2 — §4.2) |
| `w_anomaly` | 0.25 | ERS weight, behavioral anomaly component (rebalanced, Phase 4) |
| `w_tx_pattern` | 0.25 | ERS weight, transmission-pattern component (rebalanced, Phase 4) |
| `w_key_wear` | 0.25 | ERS weight, key-wear component (rebalanced, Phase 4 — §4.2b) |
| `w_declaration_mismatch` | 0.20 | ERS weight, declaration-mismatch component (Phase 4 — §4.4b) |
| `threshold_classical` | 25.0 | CRS/ERS ≤ this → Classical; above → PQ |
| `key_wear_bytes_limit` | 4294967296 (2^32) | **PLACEHOLDER policy budget**, well below the ~389 GB RFC 8446 §5.5 ceiling (§4.2b) |
| `key_wear_msgs_limit` | 1048576 (2^20) | **PLACEHOLDER policy budget**, well below the ~23.7M RFC 8446 §5.5 ceiling (§4.2b) |
| `dss_enabled` | 0 (false) | Gates all of Phase 4 — see §3 URGENT note before setting to 1 |
| `alpha` / `beta` | 0.5 / 0.5 | CRS = α·DSS + β·ERS, linear model only (§3) |
| `dss_pq_required_floor` | 90.0 | **PLACEHOLDER.** DSS ≥ this forces PQ at t=0 (§3) |
| `session_registry_path` | `risk_engine/config/session_registry.json` | DSS registry file (§5) |
| `dss_horizon_base.*` | 5.0 / 30.0 / 70.0 / 95.0 | DSS formula axis, ported verbatim from the prototype (§5.2) |
| `dss_reversibility_modifier.*` | 0.70 / 1.00 / 1.25 / 1.00 | DSS formula axis, ported verbatim (reserved slot = 1.00, treated as partial) |
| `dss_aggregation_addend.*` | 0.0 / 10.0 | DSS formula axis, ported verbatim |
| `w_decl_rate` / `w_decl_size` / `w_decl_direction` | 0.40 / 0.30 / 0.30 | **PLACEHOLDER.** declaration_mismatch sub-weights (§4.4b) |
| `declaration_mismatch_tolerance_frac` | 0.5 | **PLACEHOLDER.** Distance outside declared range (as a fraction of range width) that saturates |
| `declaration_direction_tolerance` | 0.3 | **PLACEHOLDER.** Direction-ratio deviation that saturates |
| `anomaly_min_packet_sample` | 20 | Minimum rx packets/interval before an anomaly rate is trusted (both host-wide and per-socket paths, §4.3) |
| `socket_w_retransmit` | 0.40 | **PLACEHOLDER.** Per-socket anomaly weight, retransmit channel (§4.3) |
| `socket_w_loss` | 0.30 | **PLACEHOLDER.** Per-socket anomaly weight, loss channel |
| `socket_w_rtt_spike` | 0.30 | **PLACEHOLDER.** Per-socket anomaly weight, RTT-jitter channel |
| `socket_retransmit_max` | 0.10 | **PLACEHOLDER.** Retransmit-rate ratio that saturates the sub-score |
| `socket_loss_max` | 0.05 | **PLACEHOLDER.** Loss-rate ratio that saturates the sub-score |
| `socket_rtt_spike_max` | 0.5 | **PLACEHOLDER.** `rttvar/rtt` ratio that saturates the sub-score |
| `profile_min_sessions` | 3 | Reserved for cross-session device profiling — currently unused |
| `ers_model` | `"linear"` | Selects §4.1's formula: `"linear"` (default) or `"logit"` |
| `ers_logit.tb1.w0` | -4.6 | **PLACEHOLDER, not calibrated.** Logit intercept, TB1 block |
| `ers_logit.tb1.w_age` | 1.5 | **PLACEHOLDER.** Logit weight on `z_age` (freshness only, Phase 2), TB1 block |
| `ers_logit.tb1.w_anomaly` | 5.8 | **PLACEHOLDER.** Logit weight on `z_anomaly`, TB1 block |
| `ers_logit.tb1.w_tx` | 5.8 | **PLACEHOLDER.** Logit weight on `z_tx`, TB1 block |
| `ers_logit.tb1.w_key_wear` | 5.8 | **PLACEHOLDER.** Logit weight on `z_key_wear` (Phase 2), TB1 block |
| `ers_logit.tb2.w0` | -4.6 | **PLACEHOLDER.** Identical to TB1 block for now (§4.1) |
| `ers_logit.tb2.w_age` | 1.5 | **PLACEHOLDER.** Identical to TB1 block for now |
| `ers_logit.tb2.w_anomaly` | 5.8 | **PLACEHOLDER.** Identical to TB1 block for now |
| `ers_logit.tb2.w_tx` | 5.8 | **PLACEHOLDER.** Identical to TB1 block for now |
| `ers_logit.tb2.w_key_wear` | 5.8 | **PLACEHOLDER.** Identical to TB1 block for now |
| `ers_logit.tb{1,2}.w_declaration_mismatch` | 5.8 | **PLACEHOLDER.** Logit weight on `z_decl` (Phase 4) |
| `ers_logit.tb{1,2}.w_dss` | 5.8 | **PLACEHOLDER.** DSS folded in directly for the logit model (§3, §4.1) — only applied when `dss_enabled` |
| `boundary_logit_bias_tb1` | 0.0 | Logit-model boundary bias, TB1 — no bias, matches `boundary_risk_weight_tb1=1.0` |
| `boundary_logit_bias_tb2` | 0.2624 | Logit-model boundary bias, TB2 — `= ln(1.3)`, reproduces `boundary_risk_weight_tb2` exactly in odds-space, not independently guessed |
| `saturation_override_threshold` | 90.0 | **PLACEHOLDER.** Any single sub-score ≥ this forces PQ regardless of the combined score (§4.1) |

**How the logit placeholder weights were derived (not data-fitted — a documented
starting point per Phase 1 step 3):** solved so that (a) a quiet session's crossing
points stay in the same neighborhood as the linear model's (age alone crosses in the
mid-70s/100 instead of the low-80s/100 — close enough to reproduce every Phase 0
baseline decision, see `docs/risk/phase-reports/PHASE_1_REPORT.md`), and (b) a single
strong anomaly or tx-pattern reading (≥60/100) crosses `threshold_classical=25` on its
own, fixing the dilution flaw (`anomaly=70` alone previously scored `24.5` under the
linear model — just under threshold). `w_anomaly`/`w_tx` were set higher than `w_age`
to reflect that these are the two channels named in the flaw description; this is a
judgment call, not a derivation, and needs revisiting once real calibration data
exists (see `RISK_CRITIQUE_AND_CALIBRATION.md` Part III).

**Not yet a config field (design gap):** `alpha`/`beta` (CRS blend weights) and DSS
scoring constants (`horizon_base`, `reversibility_modifier`, `aggregation_addend`)
exist only as CLI flags / hardcoded values in the parameter-sharing prototype. When DSS
is ported, these belong in `risk_config.json` alongside the ERS weights.

---

## 8. Gap Analysis: What the Requirements Ask For vs. What Exists

This section exists specifically to keep the team aligned on **current reality** vs.
**stated goals**, per the three requirements given for this document.

### Requirement 1 — Integrate with the rest of the system (`gateway.c`)

**Status: mostly done, on an older gateway.c snapshot.** The risk engine is *already*
live-wired into this branch's `gateway.c`:

- `risk_engine_init()`, `risk_set_available_modes()`, `risk_register_rekey_callback()`,
  `risk_engine_start()` at startup (`gateway.c:855-866`)
- `risk_evaluate()` at session open to get the initial mode (`gateway.c:281`)
- `risk_report_tx()` after every send/recv (`gateway.c:725,735`)
- `risk_get_session_score()` for logging (`gateway.c:740,772`)
- `maybe_trigger_risk_rekey()` checked in the data loop (`gateway.c:678,737`)
- `risk_session_close()` / `risk_engine_stop()` on teardown (`gateway.c:877-878`)

**What's explicitly acknowledged as not current-priority (per the request that started
this doc):** the `gateway.c` on this branch is a **solid working base**, not the most
up-to-date version of the gateway elsewhere in the project. Re-integration work should
treat this file's risk wiring as the reference pattern to carry forward, not as
throwaway code. `docs/risk/INTEGRATION_GUIDE.md` documents the same five changes as a
standalone guide — it's now a description of what's *already* in `gateway.c`, useful as
a checklist when porting this wiring into a newer `gateway.c`, rather than a
forward-looking task list.

### Requirement 2 — Two trust boundaries, each with different scoring; CRS = ERS + DSS

**Status: partially real, partially not built yet.**

| Piece | Status |
|---|---|
| `BoundaryID` enum (TB1/TB2) exists in the type system | ✅ Done |
| TB2 (gateway↔server) is live and scored | ✅ Done |
| TB1 (client↔gateway) is real in config/types | 🟡 Dormant — hardcoded to TB2 in `gateway.c:765`, `tb1_interface` unused in practice |
| Each boundary follows a **different scoring formula** | ❌ Not built — both boundaries run the identical weighted ERS sum; boundary only selects a scalar multiplier (§4.5) |
| ERS (environmental) computed from established factors | ✅ Done (§4) |
| DSS (data sensitivity) computed from app-declared params | ✅ Ported into `risk_engine` (Phase 4, §5), gated by `dss_enabled` |
| CRS = α·DSS + β·ERS | ✅ Implemented (§3) — `crs_score = ers` only when `dss_enabled` is false (the default) |
| Real gateway can actually supply `session_type` | ❌ **Still not built** — blocked on a `session-management/protocol.h` change, deliberately out of scope for Phase 4 (§3 urgent note) |

**Remaining concrete build item:**
1. Decide what "different scoring per boundary" means concretely — e.g. separate
   `w_session_age/w_anomaly/w_tx_pattern` weight sets per `BoundaryID`, or a
   structurally different formula for TB1 (client-facing, where DSS is meaningful) vs.
   TB2 (server-facing, where it may not be). The per-boundary logit weight blocks
   (§4.1) are a first step toward this but both blocks still hold identical values —
   not yet decided — open design question, see §11.
2. ~~Port the DSS formula + registry into risk_engine, add alpha/beta, replace the
   crs_score = ers placeholder~~ — **done, Phase 4.** What remains is purely the wire
   protocol extension (§3 urgent note) — a session-management-team discussion, not
   risk-engine work.

### Requirement 3 — Complete the module; threat-model-driven weight calibration is the hard part

**Status: no formal threat-model calibration framework exists yet.** What exists today:

- A synthetic scenario runner (`docs/risk/SYNTHETIC_RUNNER.md` / `synthetic_runner.c`)
  with 4 fixed scenarios (quiet session, mid-session DoS, session-start attack, gradual
  escalation) — useful for regression-checking the formula, not for systematically
  searching the weight space against a threat model.
- An isolated-attack tool (`risk_attack_sim.c`) that moves one ERS component at a time
  — good for confirming each component independently detects what it's meant to, not
  for calibration against real traffic distributions.
- Every ERS weight, threshold, and axis table introduced across Phases 1-4 (§7 has the
  full current list — it has grown substantially: 5 ERS weights, the logit model's
  per-boundary blocks, key-wear limits, per-socket anomaly weights, the DSS axis tables,
  declaration-mismatch sub-weights) is explicitly marked **PLACEHOLDER, not calibrated
  against real IoT traffic** — none have been tuned against real data or a documented
  threat model. The redesign added structure (more channels, two models, DSS) without
  adding calibration data — see `RISK_CRITIQUE_AND_CALIBRATION.md`'s "Resolution
  status" table (top of that document) for which specific flaws that does and doesn't
  address.

This is genuinely the open, hard part of the module, not a documentation gap — see
§11 for a proposed approach and the concrete next actions.

---

## 9. Gateway Integration Status

Detailed change list preserved in `docs/risk/INTEGRATION_GUIDE.md`. Summary of what's
live vs. what a newer `gateway.c` will still need when this wiring is ported over:

| Item | This branch's `gateway.c` | Still needed when porting to a newer gateway.c |
|---|---|---|
| Risk engine lifecycle (init/start/stop) | ✅ Wired | Carry over as-is |
| Rekey callback + flag-based handoff to data loop | ✅ Wired | Carry over as-is |
| `risk_evaluate()` at session open | ✅ Wired, passes `device_ip` (4-arg form) | Confirm newer gateway's session-open path has `device_ip` available at the same point |
| `risk_report_tx()` per packet | ✅ Wired | Carry over as-is |
| `risk_notify_rekeyed()` after rekey completes (Phase 2) | ✅ Wired — both `handle_rekey_request()` and `request_rekey()` call it right after `MSG_REKEY_DONE` | Carry over as-is |
| `risk_register_socket()` after session_id exists (Phase 3) | ✅ Wired — called right after `step2_evaluate_risk()` in `run_handshake()` | Carry over as-is |
| `trust_boundary` set dynamically (not hardcoded TB2) | ❌ Still hardcoded | Needs real TB1/TB2 classification once client-gateway link is in scope |
| `risk_evaluate_ex()` / DSS / `session_type` (Phase 4) | ❌ **Deliberately not wired** — `risk_evaluate_ex()`, `risk_redeclare_session_type()`, and `risk_report_app_msg()` all exist and work, but `gateway.c` still only calls the plain `risk_evaluate()` | 🚨 **Blocked on `session-management/protocol.h`** — see §3's urgent note. Needs a scoped discussion with that team, not a mechanical port |
| `gateway_risk_patch.c` reference file | 🔴 Stale — calls the old 3-arg `risk_evaluate()` | Fix or delete; it no longer compiles (`make patch` fails) |

---

## 10. Progress Snapshot

Condensed from `docs/risk/PROGRESS.md` (full narrative + dated investigation logs
live there — this is the current-state summary).

**Overall (post-Phase-4, 2026-09-20): the engine's own logic is essentially complete**
for what the redesign prompt scoped — 5-channel ERS with two selectable models, DSS
ported and CRS implemented, per-socket anomaly measurement, key-wear tracking.
**What's still open is entirely at the boundary with the rest of the system:** TB1
classification (unchanged, pre-existing gap) and the DSS wire-protocol field (new,
urgent — §3).

| Component | Status |
|---|---|
| Session Age scoring | ✅ Done, demoted to a freshness term (Phase 2) |
| Key Wear scoring | ✅ Done (Phase 2), dominant HNDL/key-exposure channel |
| Behavioral Anomaly scoring | ✅ Done, two paths: per-socket `TCP_INFO` preferred (Phase 3), host-wide fallback labeled via `anomaly_source` |
| Transmission Pattern (intra-session baseline) | ✅ Done, unchanged by the redesign; cross-session device profiling still not built |
| Declaration Mismatch scoring | ✅ Done (Phase 4); traffic envelopes are uncalibrated placeholders |
| Network Boundary Context (multiplier) | 🟡 Config-driven and correct; per-boundary logit weight blocks exist (Phase 1) but both still hold identical values — still only a scalar difference in practice (§4.5, §8) |
| Rekey policy | ✅ Done, confirmed single-threshold upgrade-only design, unchanged |
| Log-odds (logit) ERS model | ✅ Done (Phase 1), opt-in, not the default |
| Saturation override | ✅ Done (Phase 1) |
| Data Sensitivity Score (DSS) | ✅ Ported into `risk_engine` (Phase 4), gated by `dss_enabled` (§5) |
| CRS = α·DSS + β·ERS | ✅ Implemented (Phase 4, §3); reduces to `crs_score = ers` while `dss_enabled` is false (the default) |
| Gateway integration (this branch's gateway.c) | ✅ Phases 0-3's wiring live (§9); Phase 4's DSS/app-tracing calls **deliberately not wired** — blocked on protocol.h |
| Test suite | 🟡 Unchanged by the redesign — `test_scores.c`, `test_ers.c`, `test_decision.c`, `test_session.c`, `test_collect.c` still pass (verified no signature changes broke them); `test_config.c`/`test_integration.c` still don't compile, still not rewritten |

**Open gaps carried forward from PROGRESS.md** (full detail there):
- Gap #3 — TB1 trust boundary detection is hardcoded/dormant (deferred on purpose, now blocking Requirement 2)
- Gap #4 — test suite rewrite for `test_config.c`/`test_integration.c`
- Gap #5 — `gateway_risk_patch.c` is stale, doesn't compile
- Gap #6 — cross-session device profiling never built (`profile_min_sessions` unused)
- Gap #8 — anomaly thresholds and boundary weight unvalidated against real traffic
- ~~Gap #9 — anomaly scoring is per-interface (host-wide), not per-session~~ — **fixed in Phase 3** for any session that calls `risk_register_socket()` (the live `gateway.c` does, right after session_id exists); a session that doesn't register, or whose fd errors, still falls back to the host-wide path, but that fallback is now labeled (`anomaly_source`), not silent — see §4.3
- 🚨 **Gap #11 (new, Phase 4) — DSS has no wire-protocol path to the real gateway.** The single biggest open item post-redesign. See §3's urgent note.
- Gap #12 (new, Phase 4) — `session_registry.json`'s traffic envelopes are uncalibrated guesses, same category as gap #8
- Gap #13 (new, Phase 1) — `risk_dss.c` duplicates a small array-of-objects JSON reader rather than generalizing `risk_config.c`'s flat parser; documented, not considered a defect

---

## 11. Testing & Threat-Model-Driven Weight Calibration

This is the explicitly-flagged hard part of finishing the module, and **the redesign
(Phases 0-4) deliberately did not attempt it** — it changed *what* the engine computes
(5 ERS channels, DSS, per-socket measurement), not how the weights are derived. There is
still **no formal process** for deriving any of the now-considerably-larger placeholder
set (§7 — every ERS weight, `α`/`β`, the DSS axis tables, the declaration-mismatch
sub-weights, the per-socket anomaly weights, every threshold) from an actual threat
model — every value in use today is a reasoned starting guess, confirmed only by
hand-verification that the formula behaves sanely (see PROGRESS.md's "isolated attack
scenarios" log and each phase report's before/after tables), not by calibration against
real attack data or a documented risk model. `RISK_CRITIQUE_AND_CALIBRATION.md`'s
"Resolution status" table (top of that document) tracks exactly which flaws this
redesign addressed and which — including all of that document's Parts II-III, weight
derivation and testing methodology — remain fully open.

### 11.1 What exists today (regression tools, not calibration tools)

- **`synthetic_runner.c`** (`make synthetic`) — 4 fixed scenarios exercising the full
  pipeline together (quiet session / mid-session DoS / session-start attack / gradual
  escalation). Good for confirming the formula doesn't regress; scenarios and their
  expected outcomes are cataloged in `docs/risk/SYNTHETIC_RUNNER.md`.
- **`risk_attack_sim.c`** (`make risk_attack_sim`) — isolates one ERS component at a
  time (age / anomaly / tx_pattern / boundary) against deterministic fake `/proc`
  data, confirming each component independently detects the attack it's meant to.
- **`risk_demo.c`** (`make risk_demo`) — drives the real engine against real
  `/proc` data and a real TCP loopback connection; the only tool that has surfaced a
  genuine unrelated-traffic false positive (gap #9) rather than a synthetic one.

None of these three sweep the weight space, compare against labeled real traffic, or
tie a specific weight choice back to a specific threat scenario's likelihood/impact.

### 11.2 Proposed next step — a threat-model-driven calibration framework

Not yet built. Proposed shape, for discussion before implementation starts:

1. **Enumerate threat scenarios explicitly**, each tagged to which ERS/DSS component(s)
   it should trip and on which trust boundary. Starting point: the four
   `SYNTHETIC_RUNNER.md` scenarios plus the four `risk_attack_sim.c` isolations already
   give 8 labeled scenarios — extend this list with scenarios specific to each trust
   boundary once Requirement 2's per-boundary scoring exists.
2. **Define target behavior per scenario** — not just "does mode become PQ" but at
   what ERS/CRS value, within what time window, and whether a rekey fires exactly once.
   `SYNTHETIC_RUNNER.md` already documents expected outcomes for its 4 scenarios; this
   needs to become a machine-checkable assertion set, not prose.
3. **Sweep weight configurations against the labeled scenario set** and report,
   per candidate weight set: false-negative scenarios (attack present, stayed
   Classical), false-positive risk (quiet scenarios crossing threshold), and
   time-to-detect. This turns "does it look reasonable" into a comparable, repeatable
   metric across candidate configs — currently the only artifact of this kind is the
   single hand-derivation logged in PROGRESS.md's "Two fixes from isolated attack
   testing" entry.
4. **Validate against real captures**, not just synthetic/attack-sim data, before
   locking any final values — this is blocked on gap #8 (no real IoT traffic captures
   collected yet) and is the single most-repeated caveat across every scoring function
   in the codebase.
5. **Re-run once DSS is merged (§8, Requirement 2)** — because `threshold_classical`
   will then be checked against `α·DSS + β·ERS`, not ERS alone, every weight set
   calibrated before that point will need re-validation.

### 11.3 Immediate, concrete next actions (updated post-Phase-4)

- [x] ~~Port DSS formula + registry into `risk_engine`, add `alpha`/`beta`, replace the
      `crs_score = ers` placeholder~~ — **done, Phase 4.**
- [ ] 🚨 Extend `session-management/protocol.h` to carry `session_type` from client to
      gateway (blocks DSS in the real system entirely — §5.4 item 5, §3 urgent note).
      **Now the single most consequential remaining item.**
- [ ] Decide and document what "different scoring per trust boundary" means concretely
      (separate weight sets? separate formula structure? — §8, Requirement 2). The
      per-boundary logit weight blocks (Phase 1) are infrastructure for this, not a
      decision — both blocks still hold identical values.
- [ ] Turn `SYNTHETIC_RUNNER.md`'s scenarios into machine-checkable assertions
      (currently manual "what to observe" prose) — now 9 candidate scenarios, not 4,
      per that doc's "New scenarios worth adding" section
- [ ] Replace every PLACEHOLDER value introduced by Phases 1-4 (§7 has the full list)
      with something calibrated — this set grew substantially this redesign and none of
      it has been fit to data
- [ ] Collect or source real IoT traffic captures to replace placeholder anomaly
      thresholds and calibrate the `session_registry.json` traffic envelopes (Phase 4,
      gap #12) — the two placeholder categories most likely to matter in practice
- [ ] Fix or delete `gateway_risk_patch.c` (still fails to compile — confirmed again in
      Phase 0, not fixed by this redesign)
- [ ] Rewrite `test_config.c` / `test_integration.c` against current fields (unchanged
      gap — confirmed the existing test suite still doesn't reference any of the new
      Phase 1-4 fields, since it doesn't compile in the first place)
- [ ] Decide fate of cross-session device profiling (`profile_min_sessions`) — build it
      or formally drop the dead config field

---

## 12. File Map

Everything risk-related now lives under `docs/risk/` (documentation) and
`risk_engine/` (code). This doc is the entry point; the others are reference material.

| File | What it is | Role now |
|---|---|---|
| **`docs/risk/RISK_SYSTEM.md`** | **This file** | **Canonical source of truth — read first, update on every risk change** |
| `docs/risk/RiskEngine.md` | Public API reference (lifecycle, structs, per-file architecture) | Reference — keep in sync with `risk_engine/include/risk_engine.h` |
| `docs/risk/PROGRESS.md` | Full dated narrative log: every gap, fix, and investigation with reasoning | Reference — the detailed "why" behind every decision summarized in this doc |
| `docs/risk/INTEGRATION_GUIDE.md` | The five gateway.c wiring points, as a standalone checklist | Reference — use when porting this branch's risk wiring into a newer gateway.c |
| `docs/risk/SYNTHETIC_RUNNER.md` | 4 scenario walkthroughs with expected outcomes | Reference — regression scenarios, calibration starting point (§11) |
| `docs/risk/parameter-sharing.md` | DSS formula, 17-type registry, mock gateway/device CLI (prototype, now merged — historical reference) | Reference — source material Phase 4 ported from (§5) |
| `docs/risk/phase-reports/` | Per-phase reports (Phase 0-4), the detailed "what changed and why" for the redesign | Reference — one file per phase, linked from §13 |
| `risk_engine/include/risk_engine.h` | Public API header | Code — authoritative for function signatures |
| `risk_engine/include/risk_internal.h` | Internal types (`SessionState`, `GatewayConfig`) | Code |
| `risk_engine/include/risk_dss.h` | DSS types, registry, formula (Phase 4) | Code — authoritative for §5's formula |
| `risk_engine/src/risk_dss.c` | DSS formula + `session_registry.json` loader (Phase 4) | Code |
| `risk_engine/src/risk_scores.c` | Pure per-component scoring functions | Code — authoritative for §4's formulas |
| `risk_engine/src/risk_ers.c` | Combines components into ERS (and, for the logit model when `dss_enabled`, CRS) | Code |
| `risk_engine/src/risk_decision.c` | ERS/CRS → crypto mode + rekey decision, DSS floor, saturation override | Code — authoritative for §6 |
| `risk_engine/src/risk_api.c` | Public API implementation + background scoring loop | Code |
| `risk_engine/src/risk_collect.c` | `/proc`, iptables, and per-socket `TCP_INFO` data collection | Code |
| `risk_engine/src/risk_config.c` | Loads/validates `risk_config.json` | Code |
| `risk_engine/config/risk_config.json` | Deployed config (real interfaces) | Config — authoritative for §7 |
| `risk_engine/config/risk_demo_config.json` | Demo config (loopback) | Config |
| `risk_engine/config/risk_attack_config.json` | Fast-cadence diagnostic config | Config |
| `risk_engine/config/session_registry.json` | 17-type DSS registry + traffic envelopes (Phase 4) | Config — authoritative for §5.3/§5.3b |
| `risk_engine/tests/` | Unit tests (`make scores`/`ers`/`decisions`/etc.) | Code |
| `risk_demo.c`, `risk_attack_sim.c` (repo root) | Live demo / isolated attack tools | Code |

---

## 13. Changelog

**How to use this section:** every time risk-related work lands — a fix, a design
decision, a config change, a gap closed or opened — add an entry here with the date.
Keep entries short; put full narrative detail in `docs/risk/PROGRESS.md` and link back
to it. This keeps this document trustworthy as the living current-state summary instead
of going stale like the docs it replaces did.

| Date | Change | Detail |
|---|---|---|
| 2026-09-20 | Phase 4: DSS ported into `risk_engine` (`risk_dss.c`, `session_registry.json`), gated by `dss_enabled` (default false); t=0 policy floor + CRS = α·DSS+β·ERS (linear) / DSS-as-log-odds-term (logit); new `risk_evaluate_ex()`, `risk_redeclare_session_type()`, `risk_report_app_msg()` + `declaration_mismatch` scoring against a per-type traffic envelope. **Deliberately does not touch `session-management/protocol.h` or `gateway.c`'s handshake parsing** — see §3's urgent cross-team note. Also fixed a pre-existing transcription error in this doc's own §5.3 table (`physiological-alarm` was listed with the wrong horizon/reversibility, and several other DSS values were wrong) | `docs/risk/phase-reports/PHASE_4_REPORT.md` |
| 2026-09-20 | Phase 3: per-socket `TCP_INFO` (retransmit/loss/RTT-jitter) replaces host-wide `/proc/net/snmp` as the preferred anomaly measurement path (gap #9), with an explicit, labeled fallback (`RiskDecision.anomaly_source`) when no socket is registered or the read fails; new `risk_register_socket()`, wired into `gateway.c` right after session_id exists | `docs/risk/phase-reports/PHASE_3_REPORT.md` |
| 2026-09-20 | Phase 2: key-wear counters (`bytes_under_current_key`/`messages_under_current_key`) replace wall-clock age as the dominant HNDL/key-exposure signal; new `score_key_wear()`, `risk_notify_rekeyed()`; `w_session_age` demoted to 0.05 (freshness only), `w_key_wear=0.30` added; wired into both `gateway.c` rekey-completion paths | `docs/risk/phase-reports/PHASE_2_REPORT.md` |
| 2026-09-20 | Phase 1: log-odds (`"logit"`) ERS model added alongside the existing linear model, opt-in via `ers_model` config (default stays `"linear"`); saturation override added (any sub-score ≥90 forces PQ, applies to both models); `RiskDecision.override_reason` added | `docs/risk/phase-reports/PHASE_1_REPORT.md` |
| 2026-09-09 | Created this document; consolidated `RiskEngine.md`, `PROGRESS.md`, `INTEGRATION_GUIDE.md`, `SYNTHETIC_RUNNER.md`, and the parameter-sharing prototype doc into `docs/risk/` | This file |
| 2026-08-07 | ERS weights rebalanced (`w_session_age` 0.25→0.30, `w_anomaly` 0.40→0.35); anomaly min-sample gate added | `docs/risk/PROGRESS.md` §"Two fixes from isolated attack testing" |
| 2026-08-07 | Transmission-pattern baseline bug fixed (single-snapshot → real running mean/stddev, z-score deviation) | `docs/risk/PROGRESS.md` gap #10 |
| 2026-08-07 | Boundary weight wired through config (was hardcoded) | `docs/risk/PROGRESS.md` gap #2 |
| 2026-08-07 | Rekey trigger logic confirmed as single-threshold, upgrade-only; docs/tests corrected to match code | `docs/risk/PROGRESS.md` gap #1 |

