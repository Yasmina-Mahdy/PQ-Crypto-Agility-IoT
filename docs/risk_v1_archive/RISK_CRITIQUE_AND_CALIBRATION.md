# Risk Module — Adversarial Critique, Testing Methodology, and Weight Calibration

**Status:** review document, 2026-09-13 (rev. 2 — rescoped to `risk_engine/` only)
**Reviews:** `docs/risk/RISK_SYSTEM.md` (2026-09-09) and the DSS prototype on
`feat/application-specific-parameter-sharing`
**Standard applied:** thesis / publishable. This is written as a hostile review —
the questions an examiner or a program-committee reviewer would ask — not as a
sign-off.

Companion to `RISK_SYSTEM.md`, which remains the source of truth for *what exists*.
This document is about *whether what exists is defensible*, and what would make it so.

---

## Resolution status (2026-09-20)

Flaws A, C, D, E (§1's table) were addressed by `CLAUDE_CODE_RISK_REDESIGN_PROMPT.md`'s
Phases 1-4 (branch `risk/redesign-risk-arch`, no commits yet — this table names the
phase report, not a commit hash, since the work is still in the working tree pending
review). Flaw B (cost premise / threshold derivation) and Flaw F (DSS near-degeneracy)
were **not** addressed — out of scope for the redesign prompt this round.

| Flaw | Problem | Phase | What changed | Still open |
|---|---|---|---|---|
| **C** | Non-commensurable sub-scores summed linearly; dilution (anomaly=70 alone stays Classical) | Phase 1 | Opt-in log-odds (`"logit"`) ERS model + saturation override (any channel ≥90 forces PQ) | Weights are placeholders, not fitted (§16-20 of this doc still apply in full — M1-M6 never run) |
| **E** | Anomaly measured host-wide (`/proc/net/snmp`), not per-session; confirmed false positives live | Phase 3 | Per-socket `TCP_INFO` (`risk_register_socket`) as the preferred path, host-wide kept only as a labeled fallback (`anomaly_source`) | The `e`/`d`/`r` correlation concern (§6.2 — "check ρ, collapse if >0.8") not investigated; needs real correlated-fault data, not code |
| **A** | Reactive escalation timing indefensible for `permanent`/`irreversible` session types (HNDL) | Phase 4 | DSS ported (`risk_dss.c`), t=0 floor (`dss_pq_required_floor`) forces PQ from session open for high-DSS types, gated by `dss_enabled` | **Not reachable from a real device yet** — no wire-protocol field for `session_type` (§23-equivalent gap, tracked as urgent in `RISK_SYSTEM.md §3`). The reframing in §2.4 (age/anomaly still drive *intra-PQ* posture, DSS drives *whether-PQ-at-all*) is implemented in spirit — DSS sets the floor, ERS still drives escalation above it — but the "posture ladder" (§4, R3: `HYBRID`/`PQ-1024`/`QUARANTINE`) was not built; the output is still a binary Classical/PQ, just with a floor added to it. |
| Session age as HNDL proxy (part of §6.1, folded into Flaw E's fix area) | Age is a weak proxy for real exposure; doesn't account for bytes/messages actually sent | Phase 2 | Key-wear counters (`bytes_under_current_key`/`messages_under_current_key`) replace age as the dominant channel; age demoted to a small freshness term | Key-wear limits are policy placeholders (cited against real specs, but not fitted to this system's actual traffic) |
| **B** | Threshold_classical assumes PQ is expensive; not supported by current ARM benchmarks | — | Not addressed | Fully open. `assumed_pq_cost_regime` (§3.3's suggestion) was never added to config. `threshold_classical` remains a free constant, not derived from an explicit `C_pq`. |
| **F** | DSS near-degenerate (13-15/17 types cross threshold from DSS alone; 5 types censored at exactly 100) | — | Not addressed — ported verbatim, degeneracy preserved | Fully open. §7.1's recommendation (3-class ordinal output, or the Mosca's-inequality reframing in §7.3) was not implemented; Phase 4 kept the prototype's continuous 0-100 formula as-is, per the redesign prompt's explicit instruction to port it, not redesign it. |
| §4 output space (one irreversible bit) | Four-plus sub-scores collapse to a single binary decision for long sessions | Phase 4 (partial) | The t=0 floor adds a second decision point (floor vs. reactive), so the output isn't purely a function of session duration anymore | The full posture ladder (R3) — `HYBRID`, graded PQ postures, `T_rekey`, quarantine — was not built. Still binary Classical/PQ. |

**Everything in Parts II-III of this document (test architecture, calibration
methodology, weight derivation) remains fully open** — no virtual clock, no L0/L1 test
seam, no M1-M6 calibration pass was run as part of this redesign. The redesign changed
*what* the engine computes; it did not add the testing/calibration infrastructure this
document's Parts II-III call for. That remains the next body of work, not something the
four phases above quietly covered.

---

## Scope of this revision

The first version of this review mixed two kinds of problems together: problems with
the risk engine's own scoring logic, and problems that only exist because of how the
risk engine is (or isn't yet) wired into the gateway, session management, the wire
protocol, and the FPGA hardware. Those are two different owners and two different
timelines, and conflating them made it hard to tell what `risk_engine/` itself needs
to fix versus what is a cross-team dependency to schedule later.

**Parts I–III of this document are scoped strictly to the risk engine** — the ERS
formula, the DSS formula, the CRS combination, `risk_decision.c`'s policy logic, the
config, and the weight-calibration methodology. Every critique, fix, test, and
calibration step in Parts I–III is something the risk-engine team can design, implement,
and validate **without** requiring a change to `gateway.c`, `session-management/`,
`session-management/protocol.h`, the crypto API, or the KR260 hardware. Where a fix's
*design* belongs to the risk engine but it has a small dependency on another team (e.g.
"the gateway needs to pass a socket fd in"), that dependency is named explicitly and
tracked in Part IV, not left implicit.

**Part IV collects everything that is genuinely a cross-team integration concern** —
wire protocol changes, gateway wiring, session-management/PKI work, hardware
benchmarking, and system-level tests that require the full stack. These are real and
should not be lost, but they are explicitly **out of scope for solidifying the risk
engine right now**, and are written as a tracked backlog rather than woven into the
main critique.

If a section title doesn't say "(Part IV / deferred)," it is a risk-engine-only
concern and is fair game to act on immediately.

---

## Table of Contents

**Part I — Critique of the risk engine itself**
1. [Verdict in one page](#1-verdict-in-one-page)
2. [The threat-model premise, as it constrains the engine's decision timing](#2-the-threat-model-premise-as-it-constrains-the-engines-decision-timing)
3. [The cost premise, as it constrains the engine's threshold policy](#3-the-cost-premise-as-it-constrains-the-engines-threshold-policy)
4. [The output space is one irreversible bit](#4-the-output-space-is-one-irreversible-bit)
5. [Score algebra: what is wrong with the equations](#5-score-algebra-what-is-wrong-with-the-equations)
6. [Component-by-component critique (ERS)](#6-component-by-component-critique-ers)
7. [DSS critique](#7-dss-critique)
8. [Adversary-awareness, within the engine's own measurement surface](#8-adversary-awareness-within-the-engines-own-measurement-surface)
9. [Construct validity: ERS does not measure what it claims](#9-construct-validity-ers-does-not-measure-what-it-claims)
10. [Recommended redesign (risk-engine-only changes)](#10-recommended-redesign-risk-engine-only-changes)

**Part II — Testing methodology for the risk engine**

11. [Test architecture (L0–L1, in-engine only)](#11-test-architecture-l0l1-in-engine-only)
12. [Ground truth and data sources for scoring calibration](#12-ground-truth-and-data-sources-for-scoring-calibration)
13. [Metrics that actually settle the claims](#13-metrics-that-actually-settle-the-claims)
14. [Scenario catalog (engine-level)](#14-scenario-catalog-engine-level)
15. [Experimental protocol and threats to validity](#15-experimental-protocol-and-threats-to-validity)

**Part III — Weight derivation**

16. [Why hand-tuned weights are indefensible here](#16-why-hand-tuned-weights-are-indefensible-here)
17. [Step 0 — make the parameters identifiable](#17-step-0--make-the-parameters-identifiable)
18. [Method ladder M1–M6](#18-method-ladder-m1m6)
19. [Deriving the threshold from decision theory](#19-deriving-the-threshold-from-decision-theory)
20. [Concrete calibration plan](#20-concrete-calibration-plan)
21. [Prioritized action list (risk-engine-only)](#21-prioritized-action-list-risk-engine-only)
22. [References](#22-references)

**Part IV — Deferred: cross-team integration concerns**

23. [Gateway wiring and wire-protocol gaps](#23-gateway-wiring-and-wire-protocol-gaps)
24. [Session management / PKI](#24-session-management--pki)
25. [Rekey mechanism correctness and abuse (gateway-side)](#25-rekey-mechanism-correctness-and-abuse-gateway-side)
26. [Hardware / FPGA cost characterization](#26-hardware--fpga-cost-characterization)
27. [Crypto Agility Layer dependency for the posture ladder](#27-crypto-agility-layer-dependency-for-the-posture-ladder)
28. [System-level and adversarial tests that need the full stack](#28-system-level-and-adversarial-tests-that-need-the-full-stack)
29. [Deferred action list](#29-deferred-action-list)

---

# Part I — Critique of the risk engine itself

## 1. Verdict in one page

**What is genuinely good and should be defended loudly:**

- **The escalation mechanism inside the decision logic.** A monotone, single-fire
  upgrade rule (`risk_decision.c`) that a background scoring loop can drive live is a
  clean, well-specified piece of policy logic. It is easy to reason about and easy to
  test in isolation from everything else.
- **Conservative-by-failure** on unknown `session_type` (unknown → worst-case triple,
  `session_type_known=0`). Correct, and correctly reasoned, as a scoring-layer decision.
- **The centralised-registry / thin-device model.** Keeping all sensitivity semantics
  inside the risk engine's registry and not distributing them to firmware is the right
  architecture, independent of how the registry eventually gets its input.
- **The document discipline.** `RISK_SYSTEM.md` distinguishing "designed" / "prototyped" /
  "integrated" and naming gap #9 as a confirmed live false positive is unusually honest.
  Keep that standard for this document too.

**What is fatal to the engine's own claims, as currently framed:**

| # | Problem | Severity | Fix lives in |
|---|---|---|---|
| A | The engine's reactive escalation timing does not protect data already sent in classical mode. Against harvest-now-decrypt-later, a delay before escalating is a design choice the *scoring logic* makes, and it is currently indefensible for any session type the registry itself calls `permanent`/`irreversible`. | **Fatal to the security claim** | `risk_decision.c` policy (§2, §10 R2) |
| B | The engine's threshold (`threshold_classical`) implicitly assumes PQ is expensive relative to staying classical. That assumption is not supported by current benchmarks and directly determines where the threshold *should* sit. | **Fatal to the calibration claim** | `risk_config.json` / §19 threshold derivation |
| C | `risk_decision.c`'s entire output is one irreversible bit per session, and the age sub-score alone forces it for any session over ~1 h. The scoring machinery (background threads, learning window, z-score baseline) is disproportionate to what the decision layer actually does with it. | **Fatal to the novelty claim** | `risk_decision.c` output space (§4, §10 R3) |
| D | ERS sub-scores are non-commensurable 0–100 constructs summed linearly inside `risk_ers.c`; the weights encode an undefined exchange rate and are non-identifiable against the boundary multiplier and the threshold. | **Blocks calibration entirely** | `risk_ers.c` (§5, §10 R4/R5) |
| E | The anomaly sub-score's own inputs (`risk_collect.c` reading `/proc/net/snmp`) are host-wide, not per-session — this is a defect in the risk engine's own measurement code, already confirmed producing false positives. Combined with the irreversible ratchet and no confirmation window, one false spike permanently upgrades a session. | **Invalidates one of three ERS channels** | `risk_collect.c` + `risk_decision.c` confirmation logic (§6.2, §10 R6/R7) |
| F | DSS is near-degenerate: 13–15 of 17 registered types cross the threshold from DSS alone. A scoring function whose output is constant over most of its domain is not doing discriminative work. | **Blocks the DSS contribution** | DSS formula (§7) |

All six are recoverable **inside `risk_engine/`**, without touching the gateway, the
protocol, or the hardware. That is the point of this rescoping: none of the fatal
problems above are integration problems in disguise.

---

## 2. The threat-model premise, as it constrains the engine's decision timing

### 2.1 What the quantum threat to a session actually is

Two distinct quantum-relevant threats exist, with opposite temporal structure:

- **Confidentiality / harvest-now-decrypt-later (HNDL).** An adversary records
  ciphertext today and decrypts it once a cryptographically relevant quantum computer
  (CRQC) exists. The decision that matters was made *at the moment the bytes went on
  the wire*. Nothing the engine does later repairs it.
- **Authentication / signature forgery.** Only matters at the moment of verification;
  migration urgency here is genuinely lower, and NIST guidance treats it that way.

`risk_decision.c` escalates confidentiality protection *reactively*, based on
in-session behaviour. For HNDL, reactive is the wrong tense for the *whether-PQ-at-all*
decision. If the engine lets a `patient-vitals-stream` session run classical for 61
minutes before the age term trips PQ, the engine's own registry has already classified
that traffic as `permanent`/`irreversible` — meaning the engine had the information it
needed, at t=0, to know that reactive timing was wrong for this session, and used it
anyway to justify a delay.

**This is the central methodological problem, and it is entirely inside the decision
logic**: the scoring machinery is sophisticated about a quantity (current session
behaviour) that is only weakly related to the quantity that should gate the
whether-PQ-at-all decision (declared data sensitivity, known at handshake).

### 2.2 The one-hour crossing point makes it concrete

From `RISK_SYSTEM.md` §4.2: age alone reaches PQ at ~108 min on TB1 and ~61 min on TB2.
The `3600 s` time constant in `100 × (1 − e^(−t/3600))` is therefore the single most
consequential number the *engine* computes — it alone sets the guaranteed exposure
window for any quiet session — and it lives in `risk_scores.c`, is undocumented as a
design choice, and has never been justified. Fixing this does not require touching
anything outside the engine.

Ask the examiner's version of the question: *what is the security argument that 61
minutes of classically-protected permanent physiological data is acceptable, but 62
is not?* There isn't one currently encoded. The number is a round number, not a bound.

### 2.3 What the regulatory baseline says

NIST IR 8547 (initial public draft) places 112-bit-classical (RSA/ECDSA/ECDH, which
includes X25519's security level) as **deprecated after 2030** and **disallowed after
2035**, framing hybrid modes as transitional. A medical IoT device deployed today has a
field life running through both dates. For a `permanent`/`irreversible` session type,
the defensible engine policy is "PQ from byte zero," not "start classical and escalate
if it looks risky" — and this is a statement about what `compute_decision()` should
return at session open, which is entirely inside the engine's remit.

### 2.4 The reframing that saves this — all inside `risk_decision.c`

Do not abandon the engine's escalation mechanism. Change what triggers it.

| Decision | Correct driver | Timing | Where it lives |
|---|---|---|---|
| **Is PQ required at all?** | DSS (known at handshake) | **At session open, statically.** Never deferred. | `risk_decision.c::compute_decision()` |
| **Which PQ posture (if graded — see §4)** | DSS + ERS | At session open, revisable | `risk_decision.c` |
| **Key lifetime / rekey cadence** | ERS | Continuous | `risk_decision.c` / `risk_ers.c` |
| **Re-authentication frequency** | ERS | Continuous | `risk_decision.c` |
| **Session termination / quarantine recommendation** | ERS | Continuous | `risk_decision.c` |

Under this framing, the engine's job stops being "classical vs PQ" and becomes
**intra-PQ posture management** — a job for which reactive scoring is the right tense,
because key lifetime, rekey cadence, and re-auth genuinely are decisions about the
future. This reframing changes the *policy logic inside the engine*; it does not require
the gateway or wire protocol to change at all in order to be designed, implemented, and
unit-tested (feeding it a DSS floor is already how the DSS prototype's registry works —
see §7). Whether the gateway actually *passes* a real `session_type` string is a
separate, deferred concern (§23).

Keep a classical→PQ escalation path for exactly one honest reason: it is the correct
engine behaviour for the *low*-DSS session types (`device-heartbeat`,
`qc-calibration-result`, `patient-location`) where a classical floor is genuinely
acceptable and an anomaly should upgrade it. That is a small, true, testable claim about
the engine's own logic. Make that the claim.

---

## 3. The cost premise, as it constrains the engine's threshold policy

### 3.1 The numbers

The threshold the engine enforces (`threshold_classical = 25`) implicitly encodes a
belief that staying classical is worth defending up to that score — i.e. that PQ has a
real cost the engine should be conservative about incurring. That belief is the
project's stated premise ("Running PQ crypto unconditionally... wastes compute and
bandwidth"), and it is empirically weak on current numbers: recent measurements on ARM
Cortex-M0+ (RP2040 @ 133 MHz) put ML-KEM-768 at a full handshake of 56.6 ms / 4.48 mJ,
against ECDH P-256 at 617 ms / 48.9 mJ — **ML-KEM-768 is ~11× faster and ~11× lower
energy** than classical ECDH on that class of hardware. The size ratios cited in the
project statement (37×, 46×) are correct for keys/signatures; the compute half of the
premise is not, at least on ARM cores of this class.

**Why this belongs in Parts I–III and not Part IV:** the engine's `threshold_classical`
is, in effect, a *price* the engine is willing to pay to avoid PQ. If that price is
wrong, the threshold is wrong, regardless of what the gateway or hardware eventually
measure. The risk engine's job is to have this cost premise be an explicit, named
parameter (`C_pq` — see §19) rather than a baked-in assumption behind a single hardcoded
threshold. Getting the *actual measured* `C_pq` for the KR260 is a hardware-team
dependency and is tracked in §26; but restructuring the decision logic so that
`threshold_classical` is derived from an explicit, swappable `C_pq` rather than being a
free constant is risk-engine work you can and should do now, using placeholder or
literature `C_pq` values until the real measurement lands.

### 3.2 The bandwidth argument amortises away on the engine's own target sessions

PQ handshake overhead is a one-time, per-session fixed cost (roughly 2–5 KB for
ML-KEM-768 + ML-DSA-65). The session types the DSS registry scores highest
(`patient-vitals-stream`, `ecg-waveform-stream`) are continuous streams running for
hours — so the *engine's own registry* identifies the sessions where the handshake cost
is amortised to a rounding error as exactly the sessions it is most conservative about
escalating for. That is an internal inconsistency in the engine's policy, not a
hardware question, and it is fixable by changing which sessions get a static PQ floor
(§2.4).

### 3.3 What the engine should assume, until real numbers land

Until §26 supplies a measured `C_pq`, treat the cost premise as **regime-dependent and
state which regime you are designing the threshold for**: bandwidth/duty-cycle-limited
radio and battery/transmit-energy-limited endpoints are where a real cost asymmetry is
plausible; compute-limited endpoints are, per current literature, not. Encode this as an
explicit config assumption (`assumed_pq_cost_regime` or similar) rather than an implicit
one, so that swapping in real KR260 numbers later is a config change, not a redesign.

---

## 4. The output space is one irreversible bit

Count the information `risk_decision.c` emits:

- Per session, over its whole lifetime, the engine produces a single binary value.
- That value is monotone (no-downgrade ratchet), so it can change at most once.
- For any session longer than ~61 min (TB2) / ~108 min (TB1), the age term forces it to
  PQ regardless of every other input.

Therefore: four sub-scores, two background threads, a learning window, a z-score
baseline, and a fourteen-parameter config all collapse, for long sessions, to a timer.
The measurable behavioural difference between the full engine and
`sleep(3660); upgrade_to_pq();` is confined to sessions shorter than an hour that
experience an anomaly. That is a very small operating envelope for this much apparatus,
and it is the first thing a sharp reviewer will compute. It is also entirely a property
of `risk_decision.c`'s output type — fixable without touching anything else.

**Fix:** widen the output type the engine emits. This is a change to
`RiskDecision`/`compute_decision()` and to the enum the engine's public API returns —
it does not require the crypto layer to actually *support* every rung of the ladder in
order for the engine's own logic and tests to be correct (whether the crypto/session
layers implement the full ladder is tracked in §27):

```
posture ∈ { CLASSICAL,
            HYBRID  (X25519 + ML-KEM-768),
            PQ-768,
            PQ-1024 + shortened key lifetime + periodic ML-DSA re-auth,
            QUARANTINE / terminate-recommended }
```

plus continuous outputs the engine computes and exposes: `T_rekey = f(risk)`, a
recommended re-auth interval, and a maximum bytes-per-key budget. Now the score has
somewhere to go, the ratchet becomes a monotone ladder rather than a one-shot, and
ablations become meaningful (does tx_pattern move the posture at all?). This single
change does more for the novelty of the engine's contribution than any amount of weight
tuning, and it is a self-contained change to the engine's decision function and its
tests.

---

## 5. Score algebra: what is wrong with the equations

### 5.1 Non-commensurable sub-scores summed linearly

```
ERS = clamp((w_age·age + w_anom·anomaly + w_tx·tx) × boundary_weight, 0, 100)
```

`age = 100` means "this session has run ~4+ hours." `anomaly = 100` means "≥5% of
packets errored." `tx = 100` means "packet rate is ≥4σ above baseline." These are three
different constructs on three arbitrary scales, and the weighted sum asserts an
exchange rate between them — *k* minutes of age is worth *m* percentage points of packet
error — that has never been stated, let alone justified. This is the classic
multi-attribute utility theory failure: **weights are meaningless until the attributes
are mapped to a common utility scale.** You cannot calibrate `w_age` because there is no
unit in which `w_age` is a quantity. This is the same objection levelled at CVSS's
formula (SEI, *Towards Improving CVSS*; NIST IR 8409), and your DSS reproduces it more
severely because it *multiplies* ordinals (§7.2).

**Fix (entirely inside `risk_ers.c`):** put every sub-score on one interpretable scale —
log-odds of a single well-defined event:

```
logit(ERS) = w₀ + w_age·z_age + w_anom·z_anom + w_tx·z_tx  [+ w_b·1{TB2}]
P(session is in an elevated-risk state) = σ(logit)
```

Now each `w_i` is a log-odds ratio — a real quantity with a unit, an estimator (logistic
regression), a confidence interval, and a calibration test (Brier score, reliability
diagram). The threshold becomes a probability, derivable from decision theory (§19)
instead of chosen. This converts the weakest part of the engine into the strongest, and
it is a modest, self-contained code change (`risk_ers.c` grows a sigmoid).

### 5.2 Compensability: a weighted sum lets low risk mask high risk

Linear aggregation is fully compensatory. A session with `anomaly = 100` (a strong,
specific attack signal) and everything else zero scores `0.35 × 100 × 1.3 = 45.5`. Fine.
But a session with `anomaly = 60` scores `27.3` — barely over — and a TB1 session with
`anomaly = 70`, `age = 0`, `tx = 0` scores `24.5` and **stays classical**, because there
is nothing else to add. A 70/100 behavioural anomaly score not crossing threshold is
hard to defend.

Security scoring usually wants **partial non-compensability**: a single channel that
saturates should be able to force escalation independent of the others. Either add an
explicit override (`if any sub-score > s_max → escalate`), or use a non-linear
aggregator (the log-odds form in §5.1 gives most of this for free, since independent
evidence adds in log-odds space). Both are `risk_ers.c`/`risk_decision.c` changes only.

### 5.3 The parameters are non-identifiable

Three non-identifiabilities inside the engine's own config, all of which make a weight
sweep meaningless until fixed:

1. **Boundary multiplier vs threshold.** `(Σ wᵢsᵢ) × b > T` is exactly equivalent to
   `Σ wᵢsᵢ > T/b`. The multiplier `b` and the threshold `T` are the same degree of
   freedom.
2. **Weight scale vs threshold.** Nothing constrains `Σ wᵢ = 1`. Doubling all weights and
   doubling `T` is the identity transformation. (They currently happen to sum to 1.0 —
   enforce it in `risk_config.c` as a validated invariant, or it silently dies the first
   time someone edits the JSON.)
3. **α, β vs threshold**, once CRS lands, for the same reason.

**Fix (entirely inside `risk_config.c` / `risk_config.json`):** constrain `Σw = 1` and
`α + β = 1` in config validation, delete `boundary_risk_weight_*`, and replace it with
**per-boundary thresholds** `T_TB1`, `T_TB2` (where `T_TB2 = T/1.3 ≈ 19.2` reproduces
today's behaviour exactly). This is behaviour-preserving, removes a fake degree of
freedom, and makes visible that "this session is on the external boundary" is currently
being treated by the engine as evidence the session is *older* (since the multiplier
amplifies the age term too) — which is not a claim the engine should be making silently.

### 5.4 Clamping destroys information exactly where you need it

`clamp(..., 0, 100)` at every level. Above the ceiling, the gradient is zero: a session
at "should be 100" and a session at "should be 300" are indistinguishable, so the
ratchet cannot ladder (§4) and calibration on clamped targets is a biased,
censored-regression problem — and DSS is heavily censored (§7.1). **Fix:** keep scores
unbounded internally (log-odds is naturally unbounded), clamp only at the
presentation/logging boundary. Entirely internal to `risk_scores.c`/`risk_ers.c`.

### 5.5 The `>` vs `≥` and ceiling-collision class of bug

The `w_session_age = 0.25` incident (ceiling exactly 25.0, threshold exactly 25.0, strict
`>` test, so age alone could never trip TB1) was found and fixed by hand. It will recur
with any future weight edit. This is not a bug to fix once; it is a **property to test**
— §11 makes it a permanent regression guard, entirely runnable against the engine's pure
functions with no external dependency.

---

## 6. Component-by-component critique (ERS)

### 6.1 Session age — `100 × (1 − e^(−t/3600))`

- **The functional form encodes a claim that hasn't been made.** Exponential saturation
  says risk accrues fastest early and plateaus. For HNDL, exposure accumulates *linearly
  in bytes transmitted*, without bound. For key-wear / cryptanalytic limits (AES-GCM
  nonce reuse bounds, SP 800-38D data limits), risk is a function of **bytes and messages
  under one key**, not wall-clock.
- **Age is a proxy for something the engine can measure directly.** Replace or
  supplement with `bytes_under_current_key` and `messages_under_current_key` — both
  already available to the engine from `risk_report_tx()`, no new integration needed.
  These have actual cryptographic significance and turn a hand-waved "old sessions are
  risky" into a citable bound. An idle 4-hour session that sent 12 packets is not risky;
  today it scores 87.
- **The `3600 s` constant is unconfigurable and unjustified.** Move it to
  `risk_config.json` as `age_tau_seconds` and sweep it (§18 M5) — it is likely more
  sensitive than any of the three weights.

**Recommendation:** `age_score = f(bytes_under_key, messages_under_key, wall_time)` with
the first two dominant, tied to SP 800-38D limits; keep wall-time as a minor term for
re-authentication freshness. Entirely a `risk_scores.c` change — `risk_report_tx()`
already supplies byte/message counts to the engine today.

### 6.2 Behavioural anomaly — the channel is measuring the wrong system

Gap #9 in `RISK_SYSTEM.md` is described as a known limitation. It is more serious: a
**construct validity failure**, not a precision limitation. `/proc/net/snmp` is
host-wide, so the sub-score named "behavioural anomaly *of this session*" is computed
from counters that include every other session and unrelated host traffic — already
observed live producing `anomaly = 40.0` with zero injected fault.

Consequences that compound with the rest of the design:

1. On a multi-session gateway, all sessions receive **identical, correlated** anomaly
   scores. Any evaluation on a single-session testbed will systematically overstate the
   channel's quality, because the confound is absent there.
2. `w_anom = 0.35` is the largest weight (tied), so the noisiest channel carries the most
   authority.
3. With no confirmation window, a single false positive **permanently and silently
   upgrades an unrelated session.**
4. **Any weight fitted to this channel is fitted to noise** — do not calibrate `w_anom`
   before this is fixed.

**Fix, engine-side:**
- The correct fix is per-connection `TCP_INFO` (`tcpi_retrans`, `tcpi_lost`, `tcpi_rtt`,
  `tcpi_rttvar`) instead of `/proc/net/snmp`. This is a change to `risk_collect.c`'s
  sampling function. **It has exactly one external dependency: the caller (gateway) needs
  to pass the session's socket fd into `risk_report_tx()` or an equivalent call** — a
  small, mechanical addition to an existing call site, tracked in §23, not a redesign.
  The scoring-side fix (reading `TCP_INFO` instead of `/proc/net/snmp` once given an fd)
  is 100% risk-engine work and can be built and unit-tested today against a
  fixture/mock fd.
- Independently of the fd plumbing: `e`, `d`, `r` are highly correlated (drops cause
  retransmits cause errors). Summing three correlated signals with weights
  0.30/0.30/0.40 triple-counts one underlying event — check the empirical correlation
  matrix on whatever data you have; if ρ > 0.8, collapse to one term. This part needs no
  external dependency at all.
- Add the **k-of-n confirmation window** (§10 R7) regardless of whether the measurement
  fix lands first — it is the cheaper, purely-internal mitigation for the "one false
  spike, permanent upgrade" problem, and should not wait on §23.

### 6.3 Transmission pattern

- **Baseline poisoning is acknowledged and unmitigated.** `SYNTHETIC_RUNNER.md` scenario
  3 (attack present from session start) leaves `tx_score = 0` forever. The channel is
  blind by construction to a compromised-since-flashing device — the single most
  realistic IoT attack.
- **The frozen baseline trades one evasion for another.** Freezing resists slow-drift
  evasion but guarantees false positives on any session with legitimate phase structure
  (idle → alarm burst → therapy → idle), which medical device traffic is full of. A
  legitimate alarm-state burst reads as an attack.
- **Fix (entirely inside `risk_engine/` — the registry already lives there):** use a
  **per-`session_type` population baseline** learned offline across many sessions —
  this is where `profile_min_sessions` should actually be used — and keep the
  intra-session baseline only as a secondary, short-window term. The registry already
  carries `session_type`; this is a natural second use of infrastructure the DSS
  prototype already built, and requires no gateway or protocol change beyond what DSS
  already needs (§7). It also directly fixes the poisoning problem, since a poisoned
  intra-session baseline cannot poison a population baseline built from many sessions.
- **`k = 2.0σ` and the 4σ saturation are unjustified**, and a Gaussian z-score assumes
  roughly-normal packet rates, which bursty IoT traffic usually is not. Test normality on
  whatever traces you have, or switch to a quantile/MAD-based robust deviation — a
  two-line change in `risk_scores.c`.
- The `< 2` samples fallback path (`mean × 1.5`) is discontinuous with the statistical
  path at the transition. Test for continuity (an L0 property, §11) or make the fallback
  a shrinkage estimator toward a prior.

### 6.4 Trust boundary context — currently a policy constant wearing a measurement's clothes

`boundary_weight ∈ {1.0, 1.3}` is not a measurement; it is a prior, and applying it
multiplicatively after the sum amplifies the age term too — asserting that time passes
more dangerously on external links. §5.3 gives the identifiability fix.

**What "different scoring per boundary" should concretely mean** (this is a design
decision the engine's own logic makes; *whether the gateway actually classifies TB1
traffic yet* is a separate, deferred question — §23):

- **TB1 (client↔gateway):** `session_type` is declared here, so DSS should dominate;
  adversary model is a compromised/spoofed device; relevant channels are behavioural
  anomaly and tx-pattern deviation vs the session-type population baseline (§6.3). Age
  matters little.
- **TB2 (gateway↔server):** carries aggregated multi-device traffic, so per-session
  behavioural signals are weak; relevant risk is exposure volume (bytes under key) and
  long-lived key wear. DSS here should be a **max or quantile over the DSS of the
  multiplexed device sessions**, not a single declared value — aggregation *raises*
  sensitivity, which the `aggregation_addend` axis already gestures at but does not
  implement across a boundary.

That is a genuinely different feature set and DSS semantics per boundary, which is a
`risk_engine`-internal design and implementation task, independent of whether TB1 is
exercised end-to-end by the gateway yet.

---

## 7. DSS critique

### 7.1 It is near-degenerate

13–15 of 17 types cross the threshold from DSS alone. Five session types
(`patient-vitals-stream`, `ecg-waveform-stream`, `medication-dispensing`,
`delivery-event-log`, `audit-log-upload`) are all censored at exactly 100 — the formula
cannot distinguish them. A score constant over 80% of its domain and saturated over 30%
is not carrying information, and fitting α/β against it (§16) will be unidentifiable.

**Fix:** you don't need DSS to spread over 0–100 — you need it to make the decisions the
engine actually has. If the honest answer is "everything except
heartbeat/QC/location needs PQ," say that: a 3-class ordinal output (`PQ_REQUIRED` /
`PQ_PREFERRED` / `CLASSICAL_ACCEPTABLE`) is more truthful than a fake continuum, and is
defensible as a **policy classification**, which is what it is. This is purely a change
to the DSS scoring function's output type.

### 7.2 Multiplying ordinals

```
DSS = horizon_base[h] × reversibility_modifier[r] + aggregation_addend[a]
```

`horizon_base = [5, 30, 70, 95]` assigns interval values to an ordinal ranking, then
multiplies by another ordinal-derived constant — the same objection as CVSS (SEI 2018;
NIST IR 8409), worse because of the product. Also: `reversibility_modifier` has **four
entries for three documented levels**, and the fourth is 1.00 — check whether that's an
undocumented fourth level or an indexing bug, and cover it with a test asserting
`len(modifier) == num_reversibility_levels`.

**Fix:** either (a) elicit the values properly (SWING or AHP, §18 M2), or (b) drop the
arithmetic entirely and use a **lookup table from the (h, r, a) triple to a policy
class** — 4×3×2 = 24 cells, enumerable by hand with a domain expert. Fully auditable, no
fake numbers, an afternoon of work. Purely a change to the DSS formula file.

### 7.3 The axis that is missing is the one that matters

The decision-relevant HNDL quantity is *will this plaintext still be sensitive when a
CRQC exists?* — Mosca's inequality territory. Your `horizon` axis is the right idea, but
it's buried as one of three multiplied factors instead of being the decision.

**Reframe DSS around Mosca explicitly**, inside the DSS module: map `horizon` to
shelf-life in years, compare against a configurable `crqc_horizon_years`, and require PQ
whenever shelf-life exceeds it. `reversibility` and `aggregation` become modifiers to
*posture* (parameter set, rekey cadence — §4) rather than to the binary. This gives DSS a
citable theoretical grounding, makes `crqc_horizon_years` an explicit tunable assumption,
and turns the §7.1 near-degeneracy into a *finding* ("Mosca's inequality implies PQ for
14 of 17 session types today") rather than an embarrassment. This is entirely a DSS
scoring-function change.

### 7.4 Note: `session_type` is attacker-controlled input (flagged, not fixed here)

The device declares its own `session_type`, so a compromised device can declare
`device-heartbeat` and stream vitals under classical crypto. **Fixing this requires
binding the declaration to the device certificate — that is session-management/PKI work
and is deferred to §24.** What belongs in the engine now is simply to document the trust
assumption ("the engine assumes an honestly-declared `session_type`") so it's stated
before a reviewer finds it, and to make sure the engine's own tx-pattern population
baseline (§6.3) is positioned as the eventual enforcement mechanism once §24 exists.

---

## 8. Adversary-awareness, within the engine's own measurement surface

The current evaluation tools (`synthetic_runner.c`, `risk_attack_sim.c`) test whether the
engine detects *non-adaptive* attacks. Restricting to adversaries that only exploit the
engine's own scoring logic and measurement surface (not the gateway, protocol, or
hardware — those adversaries are in §28):

| Attack | Mechanism | Fix location |
|---|---|---|
| **Threshold-hugging** | Adversary computes ERS and holds traffic just under the escalation point (e.g. error rate at 4.9%, rate at mean + 1.9σ). All sub-scores stay sub-threshold indefinitely. | Randomised thresholds, CUSUM/cumulative drift detection, or budget-based escalation (integrate risk over time) — all `risk_decision.c`/`risk_ers.c` changes. |
| **Baseline poisoning** | Attack from session start; the learning window learns it as normal. | Population baselines (§6.3, §10 R8) — engine-internal. |
| **Ambient-noise induction** | Generate unrelated host traffic to push host-wide `/proc` counters and escalate *other* sessions. | Per-connection `TCP_INFO` (§6.2, §10 R6) — engine-internal scoring fix, with the one named fd-plumbing dependency tracked in §23. |

Type-downgrade, escalation-as-DoS, and rekey-window races involve the gateway and
session management directly and are covered in §25/§28.

---

## 9. Construct validity: ERS does not measure what it claims

| Claimed construct | Actual measurement | Valid? |
|---|---|---|
| Per-session behavioural anomaly | Host-wide `/proc/net/snmp` deltas | **No** (§6.2) |
| Session risk from age | Wall-clock time, not bytes/messages under key | Weak proxy (§6.1) |
| Deviation from normal behaviour | Deviation from this session's own first 60s | Circular when the session starts compromised (§6.3) |
| Trust-boundary risk | A configuration constant | It's a prior, not a measurement (§6.4) |
| Data sensitivity | Ordinal product, censored at 100 for 5 types | Degenerate (§7.1) |

Three of five constructs are not measuring what the variable name says, and all three
are fixable inside `risk_engine/` (§6.2, §6.1, §6.3, §6.4). Any thesis result of the form
"ERS correctly detected X" needs these caveats stated alongside it until fixed.

---

## 10. Recommended redesign (risk-engine-only changes)

Ordered by value-per-effort. Every item here is buildable and testable without a change
outside `risk_engine/`, except where a specific, small dependency is named.

**R1 — Reframe the contribution (documentation only, ~0 code).**
"Risk-adaptive selection between classical and PQ" → "**a risk-driven policy engine for
crypto-agility, demonstrated on classical→PQ escalation and generalising to intra-PQ
posture management.**" Add an explicit deployment-regime statement (§3.3) and an
explicit HNDL limitation statement (§2). Answers the fatal framing critiques.

**R2 — DSS sets a floor at session open; ERS only escalates above it.**
```
floor        = policy_class(DSS)          // static, at handshake, never deferred
posture      = max(floor, ers_posture)    // monotone ladder
```
A pure change to `compute_decision()`. Testable today by calling it with a synthetic
`session_type` string — does not require the gateway to actually pass one yet.

**R3 — Widen the output from a bit to a ladder** (§4), plus continuous outputs
(`T_rekey`, re-auth interval, bytes-per-key budget). A change to `RiskDecision`'s type
and `compute_decision()`'s logic. Whether every rung is *enforceable* by the crypto layer
is tracked in §27, but the engine's own decision logic and tests don't need to wait for
that.

**R4 — Move to log-odds aggregation** (§5.1). Unblocks all of Part III. `risk_ers.c` only.

**R5 — Fix the identifiabilities** (§5.3): `Σw = 1`, `α + β = 1`, per-boundary thresholds
replacing the multiplier. `risk_config.c`/`risk_config.json` only, behaviour-preserving.

**R6 — Fix the anomaly measurement** (§6.2): per-connection `TCP_INFO`. Scoring-side work
is entirely in `risk_collect.c`; the one dependency (gateway passes a socket fd) is
tracked in §23 and is small enough to request without blocking the rest of this list.

**R7 — Add a confirmation window before the irreversible ratchet.** Require k-of-n
consecutive cycles above threshold. `risk_decision.c` only, no dependency at all —
**do this regardless of R6's timeline.**

**R8 — Per-session-type population baselines**, distributed via the registry that
already lives in `risk_engine`/DSS (§6.3). No new external dependency beyond what DSS
itself needs.

**R9 (deferred to §24)** — cert-bound `session_type`. Not an engine change.

**R10 (deferred to §25)** — gateway-side rekey rate limiting. Not an engine change.

**R11 — Make the magic numbers configurable**: `age_tau_seconds` (3600), anomaly
saturation points (5%/5%/10%), tx `k = 2.0σ` and 4σ saturation, sub-weights
(0.30/0.30/0.40 and 0.6/0.4), `crqc_horizon_years`. **Nothing can be swept that lives in
a `#define`.** Purely `risk_config.c`/`risk_config.json`, and the hard prerequisite for
all of Part III.

---

# Part II — Testing methodology for the risk engine

Goal: a test suite that (a) prevents regressions in `risk_engine/`, (b) produces the
numbers the calibration work in Part III needs, and (c) does all of this **without
requiring the gateway, session management, the wire protocol, or the KR260 to be ready**.
Everything in this Part runs against `risk_engine/`'s own functions with injected or
replayed input. System-level tests that need the full stack are in §28.

## 11. Test architecture (L0–L1, in-engine only)

### Prerequisite: make the engine testable in isolation

Two changes gate everything else, and both are entirely inside `risk_engine/`:

1. **Virtual clock.** Replace every `time()`/`clock_gettime()` call in `risk_engine/`
   with `risk_now()` behind a function pointer, injectable in tests. Without this,
   testing a 4-hour session requires 4 hours and thread timing makes tests flaky. With
   it, a 24-hour session test runs in milliseconds and is deterministic. **This is the
   single highest-value engineering change in this document.**
2. **Input injection seam.** `risk_collect.c` gets an interface
   (`struct risk_source { int (*read_counters)(...); }`) with three implementations:
   live `/proc` (used only outside tests), a fixture replayer (reads a recorded trace),
   and a synthetic generator. `risk_attack_sim.c` already fakes `/proc` — promote that
   from a standalone tool to the standard test seam.

### L0 — Property tests on the pure scoring functions

No clock, no threads, no I/O. `risk_scores.c`, `risk_ers.c`, `risk_decision.c`. Use
randomised inputs (a small hand-rolled generator is enough, or `theft`/Hypothesis via a
Python binding).

Invariants to assert:

- **Boundedness:** every sub-score and ERS ∈ [0, 100] (or unbounded log-odds, post-R4)
  for all inputs, including NaN, Inf, negative deltas, zero denominators, and 32-bit
  `/proc` counter wraparound (test it — a wrap currently produces a huge negative delta).
- **Monotonicity:** each sub-score is non-decreasing in its driving input; ERS is
  non-decreasing in each sub-score.
- **Boundary ordering:** `ERS(TB2, x) ≥ ERS(TB1, x)` for all x.
- **Saturation:** each sub-score reaches its ceiling at the documented input and stays.
- **Reachability (the ceiling-collision test, §5.5):** for every component *i* and
  boundary *b*, compute `max_ERS(component i alone, b)` and assert it is on the intended
  side of `T_b` with a stated margin (≥20% relative). **Permanently closes the bug class
  that produced the `w_session_age = 0.25` incident**, and fails loudly whenever anyone
  edits a weight.
- **Continuity at path switches:** tx-pattern statistical vs fallback at
  `learning_sample_count = 2`; anomaly small-sample gate at `rx_packet_delta = 20`.
- **Identifiability invariants:** `Σw = 1 ± ε`, `α + β = 1 ± ε`, all weights ≥ 0, all
  thresholds within reachable range. Enforce in `risk_config.c` load-time validation;
  test that invalid configs are *rejected*.
- **Decision monotonicity / ratchet:** mode never downgrades within a session; rekey
  callback fires at most once per upgrade; never fires on the first cycle.

### L1 — Component tests with injected inputs

Deterministic fixtures through the injection seam, virtual clock. One test per
(component × scenario) cell — `risk_attack_sim.c`'s existing "isolation" runs promoted
to assertions with numeric expectations and tolerances, not prose to read.

This is as far as this document takes the test pyramid. **L2 (gateway + real crypto),
L3 (full-stack adversarial), and L4 (KR260 performance) all require components outside
`risk_engine/` and are described in §28/§26** so they aren't lost, but they are not part
of "solidify the risk engine" and should not block it.

---

## 12. Ground truth and data sources for scoring calibration

Three tiers, usable entirely through the L0/L1 injection seam — none require the
gateway or hardware.

### Tier 1 — Synthetic, label-by-construction (have it; extend it)

`synthetic_runner.c` extended with the virtual clock, turned into machine-checkable
assertions. Necessary for regression and controlled sweeps. **Not sufficient for any
false-positive-rate claim**, since you wrote the benign traffic yourself. Never report an
FPR from synthetic benign traffic without saying so.

### Tier 2 — Public dataset replay (feasible now; do this)

Replay labelled IoT traffic through the injection seam and score it with the engine's
pure functions.

| Dataset | What it gives you | Caveats for this system |
|---|---|---|
| **IoT-23** (Stratosphere) | 20 malware + 3 benign captures from real IoT devices | Best available benign corpus. Consumer, not medical. |
| **CIC-IoT-2023** | 105 real IoT devices, 33 attacks, flow features | Large, modern; attacks mostly volumetric (good for tx-pattern, weak for subtle) |
| **TON_IoT** | Telemetry + network + OS logs, labelled | Closest public analogue to your device-level signals |
| **Bot-IoT** | Botnet/DDoS, huge | Extremely imbalanced — do not use to estimate base rates |

**Critical honest caveat:** none of these contain `/proc/net/snmp`-style host-stack
signals. From a replayed dataset you can legitimately derive packet rate/size (the
tx-pattern channel) and session duration (age), and estimate retransmits from TCP
sequence analysis — but not error/drop rates as currently defined, which you'd instead
generate with `tc netem` at controlled rates through the injection seam. Calibration is
necessarily hybrid: tx-pattern and age from real replayed traffic, anomaly from
netem-injected known-rate faults. State this explicitly as a limitation.

Map dataset flows to *sessions* before scoring (your unit of analysis), and document the
mapping rule (timeout? 5-tuple? device?) and hold it constant.

### Tier 3 — note only

A benign medical-IoT corpus (simulated device traffic with realistic phase structure, or
real captures) would be the strongest ground truth for false-escalation rate, but
generating or sourcing it touches the gateway/testbed and is tracked in §28.

---

## 13. Metrics that actually settle the claims

Reporting "the mode became PQ" is not a result.

- **ROC and precision–recall curves** over the decision threshold, per scenario class
  and aggregate. Report AUC-ROC *and* average precision (PR is informative under class
  imbalance).
- **Detection latency:** time (and bytes) from attack onset to escalation, as a
  distribution, not a mean.
- **Classical-bytes-at-risk (CBAR).** The headline security metric, and it doesn't exist
  yet: for each session, bytes transmitted under classical crypto before escalation,
  weighted by DSS: `Σ_sessions DSS × bytes_classical`. Computable entirely from the
  engine's own decision trace against replayed/synthetic sessions — no gateway needed.
- **Base rates and PPV.** `PPV = p·TPR / (p·TPR + (1−p)·f)`. At a realistic attack
  prevalence (say p = 10⁻³), even f = 1% gives PPV ≈ 9%. Report PPV at a stated,
  justified prevalence (Axelsson's base-rate argument, §22).
- **False escalation rate** on benign traffic, per session-hour. With the irreversible
  ratchet, an FP is permanent, so this is the deployability metric for the engine alone.
- **Rekeys per session-hour** (thrash), computed from the engine's decision trace.
- **Brier score, expected calibration error, reliability diagram** (post-R4, §5.1) — if
  the score claims to be a risk, it should be calibrated.
- **Comparative baselines — run these against the engine's own decision function, no
  gateway needed:** always-classical, always-PQ, DSS-only (static lookup, no ERS),
  random-escalation-at-matched-rate. **Run DSS-only first** — if the full ERS engine
  doesn't beat a lookup table, the engine isn't earning its complexity, and this is the
  comparison most likely to hurt, so find out early.
- **Ablations:** leave-one-component-out over {age, anomaly, tx}, leave-one-out over DSS
  axes {horizon, reversibility, aggregation}. Report ΔAUC and ΔCBAR. If removing a
  component doesn't degrade performance, it doesn't belong — given §6.2, there's a live
  chance the anomaly channel ablates to zero once its host-wide confound is removed;
  better to report that yourself.

---

## 14. Scenario catalog (engine-level)

Rows runnable at L0/L1 — pure scoring behaviour with injected inputs, no gateway needed.
Rows requiring the gateway, session management, or hardware are in §28.

| ID | Scenario | Expected | Primary assertion |
|---|---|---|---|
| S01 | Quiet benign session, 4h, low DSS | Escalates on age only, at `t = T_age` | No escalation before `T_age ± 5%`; exactly 1 rekey |
| S02 | Quiet benign session, high DSS | Starts PQ (post-R2) | Never classical; CBAR = 0 |
| S03 | Mid-session volumetric DoS | tx + anomaly trip | Detection latency < 2 scoring intervals |
| S04 | Session-start attack (poisoned baseline) | **Known failure today** | Document tx_score = 0; population baseline (R8) catches it |
| S05 | Gradual escalation (slow ramp) | Frozen baseline should catch | Escalation before ramp reaches 4σ |
| S06 | Threshold-hugging adversary | **Known failure** | Assert current behaviour; measure sustained sub-threshold duration |
| S07 | Legitimate phase change (alarm burst) | **Should not escalate** | False escalation — key FP test |
| S08 | Ambient host noise, unrelated session | **Known failure (gap #9)** | Quantify induced ERS; regression-guard after R6 |
| S13 | Counter wraparound | No spurious score | ERS unchanged across wrap |
| S15 | Unknown `session_type` | Worst-case + flag | DSS = max; `session_type_known = 0` |
| S16 | Concurrent multi-session (simulated via injection) | Scores independent | Cross-session score correlation < ρ_max (fails today, §6.2) |

Rows marked **known failure** are as valuable as passing ones — a thesis that enumerates
its own failure modes with quantified evidence is stronger than one showing only
successes.

---

## 15. Experimental protocol and threats to validity

- **Splits at session level, never packet or flow level** — leakage inflates every number.
- **Temporal splits** where the data supports it.
- **Repeat and report variance.** n ≥ 30 runs per configuration with different seeds;
  report median/IQR or mean ± 95% CI.
- **Pre-register the operating point.** Choose the threshold on a validation split,
  report on held-out test. Choosing on the test set is the most common way these papers
  overstate.
- **Threats to validity to state explicitly:** synthetic benign traffic understates FPR;
  a single-session testbed hides the §6.2 confound; public IoT datasets are consumer,
  not medical, so session-type profiles don't transfer; attack simulations are
  non-adaptive except where §8 applies; no CRQC exists, so the ultimate security claim is
  unfalsifiable by experiment and rests on the threat model, not the data.

---

# Part III — Weight derivation

## 16. Why hand-tuned weights are indefensible here

Current values (`0.30/0.35/0.35`, `1.3×`, `5%/5%/10%`, `k=2σ`, `τ=3600s`, `T=25`,
`α=β=0.5`) were chosen by reasoning and confirmed by inspection. `RISK_SYSTEM.md` is
honest that this is a starting point, not a result. Every number needs one of three
defensible answers:

1. **It was elicited** from domain experts by a documented protocol with a measured
   consistency check. (§18 M2)
2. **It was estimated** from labelled data by a stated estimator, with confidence
   intervals and out-of-sample validation. (§18 M3)
3. **It does not matter** — demonstrated by sensitivity analysis showing the output is
   insensitive to it over the plausible range. (§18 M5)

Run M5 early — it tells you which of the ~15–20 parameters deserve the expensive
treatment.

---

## 17. Step 0 — make the parameters identifiable

Nothing below works until §5.3/§5.4 are fixed and §10 R11 is done:

1. Enforce `Σw = 1`, `α + β = 1`, `w ≥ 0` in `risk_config.c` validation (L0-tested).
2. Delete `boundary_risk_weight_*`; introduce `threshold_classical_tb1`,
   `threshold_classical_tb2`. Set `T_TB2 = 25/1.3 = 19.23` to preserve current behaviour,
   verify with S01/S03 that nothing changed.
3. Promote every magic number to config (§10 R11's list).
4. Move to log-odds (R4) before calibrating, if you're going to — the weights mean
   different things afterwards.

Count the free parameters honestly: ~15–20. With ~17 session types and a synthetic
scenario set of ~16 rows, **you have more parameters than independent observations**,
and overfitting is guaranteed unless you fix most parameters by elicitation/first
principles and calibrate only a handful, or get substantially more data (§12). State
which you did — this is the single most likely examiner push-back on the calibration
chapter.

---

## 18. Method ladder M1–M6

Run in this order.

### M1 — Analytical constraint derivation (do first; hours)

Before any data, derive what the weights must satisfy for the engine to behave as
specified. For each component *i* and boundary *b*, `reach(i,b) = max ERS achievable from
component i alone`. State the intended policy per cell and solve for the weight
constraints those imply. Yields a feasible polytope in weight space — small, and
everything downstream searches inside it. This also formalises the fix already made for
the 0.25-ceiling bug, and is a clean, short, rigorous section to write up.

### M2 — Structured expert elicitation (do second; days)

**SWING weighting** (prefer over AHP — simpler, less criticised): define worst/best
case, ask "which single attribute would you move to best first?" (100 points), rate the
rest as a percentage, normalise. **AHP** as an alternative: pairwise comparisons on
Saaty's 1–9 scale, principal eigenvector, and report the **Consistency Ratio** (CR < 0.10
conventional bar) — reporting CR is what makes AHP defensible rather than decorative.

3–5 raters (supervisor, a security practitioner, ideally a clinical/biomedical engineer).
Document protocol, raw judgements, inter-rater agreement, aggregation. **Apply this to
the DSS tables above all** — `horizon_base = [5, 30, 70, 95]` is exactly the kind of
number that should come from elicitation, and DSS has no data source that could ever
estimate it.

### M3 — Data-driven estimation (do third; weeks)

Once you have labelled sessions (Tier 1 + Tier 2, §12):

1. Extract per-cycle feature vectors: `(z_age, z_anom, z_tx, boundary, DSS, label)`.
2. Fit **L2-regularised logistic regression** with non-negativity constraints on
   coefficients. Report coefficients with bootstrap CIs.
3. Normalise to the simplex if you keep the linear form.
4. Fit a gradient-boosted baseline (LightGBM/XGBoost) too — not to deploy, but to
   measure the interpretability cost. If linear gets AUC 0.93 and GBM gets 0.95, that gap
   is a quantified, defensible finding, and it directly positions the engine as the
   interpretable point in that design space (relevant to eprint 2026/1341, §22).
5. Grouped cross-validation by session; report fold variance.

**Do not run M3 on the anomaly channel before R6 is fixed** — you'd be estimating a
coefficient on host-wide noise.

### M4 — Multi-objective search over the feasible polytope (do fourth; days of compute)

Inside M1's polytope, sweep/search over weights, saturation points, and thresholds
together (M5 will likely show saturation points matter more than weights). Objectives to
minimise: sensitivity-weighted CBAR, false escalation rate, detection latency. Report the
**Pareto front**, select an operating point by a stated rule (§19), and justify it. A
Pareto front is a stronger artefact than a single tuned config — put it in as a figure.

### M5 — Global sensitivity analysis (run early *and* late; cheap)

Sobol indices (or Morris screening) over all ~15–20 parameters against each objective.
Run early to find what matters; report late as justification for parameters you didn't
calibrate ("total-order Sobol index < 0.02 over the plausible range"). Prediction worth
testing: `age_tau_seconds` and the anomaly saturation points will dominate, and the
headline weights `w_age/w_anom/w_tx` will be comparatively insensitive — if that holds,
it reframes the hardest open item in `RISK_SYSTEM.md` §11 from a failure into a result.

### M6 — Adversarial / robust selection (do last; optional, high value)

Select weights maximising worst-case performance against the adaptive adversaries of §8
(engine-scoped ones — threshold-hugging, baseline poisoning, ambient-noise induction),
not average-case performance against fixed scenarios. Even a coarse two-player grid
produces a defensible "robust" configuration.

---

## 19. Deriving the threshold from decision theory

`threshold_classical = 25` should not be chosen; it should be derived. Under the
log-odds form (R4), escalate when the expected cost of *not* escalating exceeds the
expected cost of escalating:

```
escalate  ⟺  P(risk) · L_breach  >  C_pq
          ⟺  P(risk)  >  C_pq / L_breach       (bounded-loss form: P* = C_pq/(C_pq+L_breach))
```

- `C_pq` — until §26 supplies a measured KR260 value, use the literature figures from
  §3.1 as a placeholder, tracked explicitly as an assumption to replace.
- `L_breach` — a stated policy parameter: the expected harm of exposing one session's
  data. Per session type, this is exactly what DSS expresses, so `L_breach = g(DSS)`,
  which **unifies DSS and ERS into one decision rule** instead of the unmotivated
  `α·DSS + β·ERS`:

```
escalate  ⟺  P_ERS(risk) · g(DSS)  >  C_pq        →  per-session-type thresholds, derived
```

This replaces α/β entirely, removes the non-identifiability of §5.3(3), and makes the
threshold a function of session type rather than one global constant — precisely the
behaviour §7.1's near-degenerate DSS was failing to produce.

**Now run the numbers and be ready for the answer.** With `C_pq` small (§3.1) and
`L_breach` large (permanent physiological data), `P*` comes out very close to zero — i.e.
**always escalate**. Two honest, publishable responses:

1. **Report it as the finding.** "A decision-theoretic threshold derivation for medical
   IoT under HNDL yields always-PQ for 14 of 17 session types; risk-adaptive
   classical/PQ selection is therefore only defensible in regimes where `C_pq/L_breach`
   is large" (§3.3). This is a strong, quantitative result and it *is* the contribution.
2. **Apply the same machinery to a decision where the ratio isn't degenerate** — rekey
   cadence, parameter-set choice, re-auth frequency (R2/R3). There `C` is recurring and
   comparable to the benefit.

Do both — (1) justifies the design change in (2), and neither requires anything outside
`risk_engine/` except the eventual real `C_pq` (§26).

---

## 20. Concrete calibration plan

**Phase 0 — Make it calibratable (1–2 weeks).** Virtual clock; injection seam; R11 (all
magic numbers → config); R5 (identifiability); config validation + L0 property suite
including the reachability test. *Artefact:* a test suite running in seconds, a config
schema with every parameter in it.

**Phase 1 — Fix the invalid measurement (1 week, mostly self-contained).** R7 (k-of-n
confirmation, no dependency). R6's scoring-side change against a mocked fd (real fd
plumbing tracked in §23, but the scoring logic can be built and tested now). Re-run S08
to quantify before/after on the confirmed false positive.

**Phase 2 — Analytical + elicited parameters (1–2 weeks).** M1 (constraint polytope, on
paper). M2 (SWING/AHP for DSS tables and ERS channel importance, 3–5 raters, report CR).

**Phase 3 — Scenario suite and baselines (1–2 weeks).** §14 S01–S16 automated. Baselines
(always-classical, always-PQ, DSS-only, random-matched) via the engine's own decision
trace — no gateway needed. **Run DSS-only early.**

**Phase 4 — Sensitivity analysis (days).** M5 Sobol over all parameters.

**Phase 5 — Data-driven estimation (2–3 weeks).** Tier-2 dataset replay (IoT-23 +
CIC-IoT-2023) through the injection seam. M3 logistic fit with CIs; GBM comparison.
Grouped CV.

**Phase 6 — Multi-objective search and threshold derivation (1 week).** M4 Pareto front;
§19 threshold using literature-placeholder `C_pq` (swap for real numbers when §26 lands).

**Phase 7 — Adversarial evaluation, engine-scoped (1 week).** S06, S08 as adaptive
attacks; M6 robust selection if time allows.

None of these seven phases require the gateway, session management, protocol, or KR260
hardware to be ready.

---

## 21. Prioritized action list (risk-engine-only)

**Do before anything else:**

- [ ] **R1** — reframe the contribution; state the deployment regime and HNDL limitation.
- [ ] **R2** — DSS sets a floor at session open; ERS escalates above it.
- [ ] **Phase 0** — virtual clock + injection seam + magic numbers into config.

**High value, low effort:**

- [ ] **R5** — identifiability fixes (behaviour-preserving).
- [ ] **R7** — k-of-n confirmation (no dependency — do this now).
- [ ] **L0 reachability property test.**
- [ ] **DSS-only baseline** — run it now.
- [ ] **M1** analytical constraints.
- [ ] Fix the 4-entry `reversibility_modifier` for 3 levels.

**High value, real effort:**

- [ ] **R6** — anomaly measurement fix, scoring side (fd plumbing tracked separately, §23).
- [ ] **R3** — widen the output to a posture ladder.
- [ ] **R8** — per-session-type population baselines via the existing registry.
- [ ] **R4** — log-odds aggregation.
- [ ] **§19** — derive the threshold; report the degenerate answer as a finding.

**Should happen, lower urgency:**

- [ ] M2 elicitation, M5 sensitivity, correlation check on the three anomaly sub-terms.

---

## 22. References

**Closest related work:**

- [A Modular Risk Assessment Module for Adaptive Cryptographic Selection in Q-OPSEC (IACR ePrint 2026/1341)](https://eprint.iacr.org/2026/1341) — risk-driven adaptive crypto selection; 58 ML-derived features, reports AUC-ROC 0.9895 / average precision 0.9344 / Brier 0.0421 at 1.8ms inference, tiered hardware evaluation down to ESP32. **This is the paper your engine will be compared to.** Differentiators to sharpen: interpretability (3-channel transparent score vs 58 ML features), the mid-session *rekey* mechanism, the centralised sensitivity registry. Their evaluation standard (AUC/AP/Brier + tiered hardware) is the bar for §13.
- [Adaptive Encryption Framework for Web Applications (MDPI Applied Sciences)](https://www.mdpi.com/2076-3417/16/17/8889)
- [Risk-adaptive transaction security framework (Scientific Reports)](https://www.nature.com/articles/s41598-026-59642-0)
- [Crypto-Agility in Post-quantum Cybersecurity with AI-Driven Dynamic Key Management (Springer)](https://link.springer.com/chapter/10.1007/978-3-032-22211-4_16)
- [ATIS — Strategic Framework for Crypto Agility and Quantum Risk Assessment](https://atis.org/resources/strategic-framework-for-crypto-agility-and-quantum-risk-assessment/)

**Standards and migration guidance (§2.3):**

- [NIST IR 8547 ipd — Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf)
- [NIST NCCoE — Migration to Post-Quantum Cryptography](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)
- [DigiCert — Post-quantum readiness for IoT](https://docs.digicert.com/en/device-trust-manager/get-started/overview/post-quantum-readiness-for-iot.html)

**Scoring-methodology critique (§5, §7.2):**

- [SEI — Towards Improving CVSS](https://www.sei.cmu.edu/documents/574/2018_019_001_538372.pdf)
- [NIST IR 8409 — Measuring the Common Vulnerability Scoring System Base Score Equation](https://csrc.nist.gov/pubs/ir/8409/final)
- [FIRST — CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document)

**Detection evaluation (§13):**

- [Axelsson, *The Base-Rate Fallacy and the Difficulty of Intrusion Detection*, ACM TISSEC 2000](https://dl.acm.org/doi/abs/10.1145/357830.357849)
- [Base-Rate Fallacy Redux and a Deep Dive Review in Cybersecurity (arXiv 2203.08801)](https://arxiv.org/pdf/2203.08801)

**Datasets (§12):**

- [IoT-23 — Stratosphere Laboratory](https://www.stratosphereips.org/datasets-iot23)
- [Bot-IoT](https://www.emergentmind.com/topics/bot-iot-dataset) — note extreme class imbalance
- [Labelled IoT flow-based network traffic dataset (PMC)](https://pmc.ncbi.nlm.nih.gov/articles/PMC13068586/)
- [Comparative evaluation of an IDS dataset for SDN-IoT vs InSDN, Bot-IoT, TON-IoT](https://www.sciencedirect.com/science/article/pii/S3050644125000155)

**PQ performance on constrained hardware (§3):**

- [Benchmarking NIST-Standardised ML-KEM and ML-DSA on ARM Cortex-M0+ (arXiv 2603.19340)](https://arxiv.org/html/2603.19340v5) — ML-KEM-768 handshake 56.6ms/4.48mJ vs ECDH P-256 617ms/48.9mJ on RP2040. **The single most important citation for §3.**
- [Evaluating Hybrid KEM/DSA for KpqC and NIST PQC on ARM Cortex-M4 (IACR ePrint 2026/1414)](https://eprint.iacr.org/2026/1414.pdf)
- [ML-KEM is Great! What's Missing? (NIST KEM Guidance Workshop 2025)](https://csrc.nist.gov/csrc/media/Events/2025/workshop-on-guidance-for-kems/documents/papers/ml-kem-is-great-paper.pdf)

---

# Part IV — Deferred: cross-team integration concerns

**These are real, worth keeping, and explicitly not blocking the risk-engine work above.**
Nothing in Parts I–III depends on anything in this Part being resolved first. Revisit
this Part once `risk_engine/` itself is solid and the other two teams are ready to
integrate.

## 23. Gateway wiring and wire-protocol gaps

- `trust_boundary` is hardcoded to TB2 in `gateway.c:765`; TB1 is real in the type system
  but never exercised end-to-end. The engine's per-boundary design (§6.4) is ready for
  this the moment the gateway classifies real TB1 traffic.
- `session-management/protocol.h`'s `msg_encrypted_payload_t` carries no field for
  `session_type` or a DSS classification — DSS cannot reach the real gateway until this
  is added. The parameter-sharing prototype's `protocol.h` is a reconstruction, not
  extracted from the real files, and needs reconciling first.
- Whether the real gateway should return `dss_flags`/`ers_score`/`crs_score` to the
  device (useful for debugging/test validation) or keep them server-side only — open
  question, no strong reason either way yet.
- **R6's one dependency:** the gateway needs to pass the session's socket fd into
  `risk_report_tx()` (or an equivalent call) so the engine can read per-connection
  `TCP_INFO` instead of host-wide `/proc/net/snmp`. Small, mechanical, not yet scheduled.
- `gateway_risk_patch.c` is stale and calls the old 3-arg `risk_evaluate()` — fails to
  compile. Fix or delete.
- `test_config.c` / `test_integration.c` reference removed fields and don't compile —
  rewrite pending, blocked on deciding the final config schema (Part III, Phase 0).

## 24. Session management / PKI

- **`session_type` is attacker-controlled** (§7.4). Fix: bind the permitted
  `session_type`(s) to the device certificate issued by the gateway's local CA (an
  X.509 extension or SAN/OID), and reject any declared type not present in the cert.
  Uses machinery the session-management team already owns.
- Certificate-driven enforcement is also the natural place to close the
  "type-downgrade" attack (S09 in the original scenario list) once it exists.

## 25. Rekey mechanism correctness and abuse (gateway-side)

- **Rekey correctness under load.** No dropped payloads across a Classical→PQ rekey,
  contiguous sequence numbers, no plaintext gap, no session teardown — this is the
  headline claim of the project and needs an automated integration test
  (gateway + session-management + real crypto, not just the engine's decision output).
- **Rekey latency and data-path stall**, measured end-to-end.
- **Key separation** across a rekey (no derivation reuse), and rejection of
  pre-rekey ciphertext replayed after rekey.
- **Rekey-window races** — payloads arriving *during* the rekey; assert no key confusion.
- **Escalation-as-DoS.** If PQ handshakes are meaningfully more expensive than
  classical (contested per §3, but plausible in some regimes), an adversary who can
  force escalation on many sessions simultaneously turns the risk engine into an
  amplification vector. Needs gateway-side rate limiting / an admission-control budget
  on rekeys — this is a gateway concern, though the tension it reveals (§3, §8) is worth
  keeping in the engine-facing narrative.
- **Hardware/mode fallback logging.** If `risk_set_available_modes()` reports PQ
  unavailable and the engine recommends PQ, the current fallback silently uses Classical
  (`REVIEW LATER` in code). Should be logged as an explicit policy violation — small
  gateway/engine boundary fix, worth scheduling early once the other two teams are
  engaged.

## 26. Hardware / FPGA cost characterization

The entire cost side of the trade-off (§3) needs real numbers from the KR260, and this
is squarely a hardware-team task:

| Quantity | How |
|---|---|
| Handshake wall-clock latency, per mode | timestamped, n≥100, median + p95 |
| Handshake bytes on the wire | packet capture |
| CPU cycles/ms per handshake op | `perf stat`, per keygen/encaps/decaps/sign/verify |
| Peak RSS/stack per session | `/proc/self/status` or massif |
| Steady-state per-packet cost | should be identical across modes (AES-GCM) — verify, then confirm §3's argument |
| Max concurrent sessions / handshakes-per-second ceiling | ramp test |
| Rekey cost | latency, bytes, data-path stall |
| Energy | inline power monitor or derived from cycles |
| FPGA AES-GCM (BACKEND_HW) vs software | needs its own number — the "hardware acceleration path" project goal is currently unmeasured |

The resulting `C_pq` feeds directly into §19's threshold derivation the moment it's
available — that integration point is a config value swap, not a redesign, precisely
because Part III was built to expect it.

## 27. Crypto Agility Layer dependency for the posture ladder

§4/§10 R3 widens the engine's *decision output* to a graded posture ladder (hybrid,
PQ-768, PQ-1024 + shortened key lifetime, quarantine). The engine's own logic and tests
don't need this to be enforceable yet, but **actually acting on every rung** requires:

- The crypto API (`crypto_api.h`) to support hybrid mode and multiple PQ parameter sets
  as first-class, selectable options — not yet built, called out as an extensibility
  goal in the project description.
- Session management to support a variable, engine-recommended key lifetime and
  re-authentication cadence, rather than a fixed handshake-to-teardown lifecycle.

Track this as a dependency to raise with the Crypto Agility Layer and Session Management
teams once the engine's ladder design (§4) is finalized.

## 28. System-level and adversarial tests that need the full stack

From the original scenario catalog and adversary table, the rows that need the gateway,
session management, certificates, or hardware:

| ID | Scenario | Needs |
|---|---|---|
| S09 | Type-downgrade attack | §24 (cert binding) |
| S10 | Escalation-as-DoS, N sessions | §25 (gateway rate limiting) |
| S11 | Rekey under load | §25 (gateway + session management) |
| S12 | Rekey-window race | §25 |
| S14 | Hardware fallback (PQ unavailable) | §25 (logging), real mode negotiation |

Plus:
- **L2 (gateway + real crypto, no network)** and **L3 (full system on the KR260, `tc
  netem` fault injection)** test tiers from the original testing methodology — valuable,
  but they test the *integration*, not the engine's scoring logic, and should be built
  once the engine's own L0/L1 suite (§11) is solid and the other teams have something to
  integrate against.
- **L4 performance characterization** is §26 above.
- A benign medical-IoT traffic corpus generated on real hardware (Tier 3 in the original
  §12) — valuable for the strongest possible false-escalation-rate claim, but needs the
  testbed and is not required to calibrate the engine against Tier 1/2 data first.

## 29. Deferred action list

- [ ] Decide and document what "different scoring per boundary" means for the *gateway's*
      classification of TB1 vs TB2 traffic (the engine-side design is in §6.4; this is
      about the gateway actually producing a real `BoundaryID` for TB1).
- [ ] Extend `session-management/protocol.h` to carry `session_type` from client to
      gateway (blocks DSS in the real system — §23).
- [ ] Thread the session socket fd into the risk engine's tx-report call (§23; unblocks
      R6's fd dependency).
- [ ] Bind `session_type` to the device certificate (§24).
- [ ] Build automated rekey-correctness, rekey-latency, and rekey-race tests at the
      gateway/session-management integration level (§25).
- [ ] Add gateway-side rekey rate limiting (§25).
- [ ] Log the PQ→Classical hardware-fallback path as a policy violation, not a silent
      downgrade (§25).
- [ ] Run the full L4 KR260 cost characterization (§26) — feeds §19's `C_pq` directly.
- [ ] Scope hybrid-mode and variable-key-lifetime support in the crypto API and session
      management, once the engine's posture ladder (§4) is finalized (§27).
- [ ] Fix or delete `gateway_risk_patch.c` (§23).
- [ ] Rewrite `test_config.c` / `test_integration.c` against the final config schema
      once Part III Phase 0 lands (§23).
- [ ] Decide the fate of cross-session device profiling beyond what §10 R8 already
      covers inside the registry, if additional cross-boundary aggregation is wanted.

---

*This document is a review, not a source of truth. Decisions taken in response to it
belong in `RISK_SYSTEM.md` §13 Changelog. Part IV items, once scheduled, should get their
own tracking (e.g. issues) rather than living only here.*
