# Risk component: wrap-up plan (hybrid + evaluation)

Nov 1, 2026 · @Kareem Elnaghi

## Summary

**We finish with the hybrid: Risk v2 (registry + rho) decides every stream, and JEV only labels new types when a device is enrolled.** The path is: lock the decisions, get the v2 baseline green, finalise the registry, build the JEV enrolment tool, build the test sets, run the evaluation, write up. No gateway, protocol or firmware code is needed for any phase.

**The hybrid in one paragraph.** At stream open nothing changes from Risk v2: the gateway looks up the type in the registry and applies rho = P\_Q / q. JEV never runs on the gateway itself; it is a service on the GPU machine. When a new device or new stream type is enrolled, an enrolment tool sends JEV the 4 facts (device type, stream type name, field names, department), maps JEV's answers to a full registry entry, validates it with the v2 loader, adds it with `rv2_reload`, and only then signs the device manifest that lists the type. A type that appears at stream open without being enrolled is not refused: the gateway holds the stream, the same tool asks JEV, the new entry is added, and rho decides. If JEV does not answer in time, the stream runs PQ; it is never sent Classical.

**Why this shape.** The handshake is untouched, known types are decided in microseconds by a deterministic rule, and the signed manifest is the normal declaration channel. Only unknown types need new work: the OPEN message must carry the 4 facts, and the engine needs a held "waiting for JEV" state.

**Three rules that hold throughout:**

- The answer key (human labels) is frozen before anything is tuned or run, and the registry is never copied from it without recording the change.
- Nothing JEV produces can lower a mode; the v2 invariants (monotone, fail toward PQ, deterministic) stay as they are.
- Every number reported in the thesis comes with the model version, question-set version, policy version and registry version that produced it.

## Phase 0: lock the decisions

**Settle these in one meeting with the professor, then record each in `docs/risk_v2/DECISIONS.md`.** Everything later depends on them. The suggested answer is what this plan assumes.

| # | Decision | Suggested answer | Closes |
| --- | --- | --- | --- |
| 1 | Which approach do we build? | Hybrid: registry + rho decides, JEV labels new types at enrolment only | new |
| 2 | What does "JEV" mean in the engine docs? | The Open-Jev-9B labeller described in `JEV_ONBOARDING.md` | D-9 |
| 3 | Who signs registry labels in the prototype? | Arwa as stand-in data owner; entries say `approved_by: Arwa (stand-in)` | D-10 |
| 4 | Which policy for every candidate? | v2 policy: literature-fit curve, optimistic reading, q = 0.5 / 0.2 / 0.05; Z = 15 with margin 5 only as a sensitivity check | D-2, D-3 |
| 5 | Migration time y | 0 for the main results; y = 2 and 5 in the sensitivity runs | L-7 |
| 6 | Unknown type at stream open | Not refused: the stream is held, JEV labels the type, the entry joins the registry, rho decides. If JEV does not answer in time the stream runs PQ; it is never sent Classical | FR-2 (changed) |
| 7 | Does a JEV-labelled type need a human check? | No: H-trust is the design (JEV's labels are used directly). H-strict is run only as a comparison in the evaluation | new |
| 8 | What does "PQ" mean? | Confirm with the gateway owner: pure ML-KEM-768 or hybrid X25519 + ML-KEM-768 | open |
| 9 | Who is the second labeller? | Done: a second person labelled the 32 types blind and gave the same labels (full agreement) | new |

**Done when:** all nine rows have an answer written in `DECISIONS.md`, with the date and who decided.

## Phase 1: green baseline and a frozen answer key

**Before touching the registry, prove v2 runs on the current policy and freeze the human labels.** Otherwise option 2's results rest on stale tests, and the answer key could drift toward the registry.

**1a. Get v2 building and its tests green**

1. Install WSL with Ubuntu on the thesis PC (the repo scripts need `gcc`, `make`, libsodium and liboqs; Windows has none of them).
2. Run `tools/risk_v2/run_all_tests.sh` and the four checks (`verify_v1_untouched.sh`, `status_check.sh`, `prove_default_identical.sh`, `check_portable_core.sh`).
3. Expect failures from the policy change: `catalogue_expected_modes_match_policy`, COV-5 and the Asset-tag profile, because `equipment-asset-scan` is now PQ (rho 1.082) but `expected_modes.json` says Classical. Pin these tests to a frozen policy copy, or regenerate the expectations after Phase 2.
4. Update `docs/risk_v2/STATE.md` for the policy change.

**1b. Freeze the answer key**

1. Write a one-page labelling rubric: what PQ, Classical and Unsure mean, the Mosca rule in words, and 4 worked examples. It must not mention registry values.
2. Done: a second person labelled the 32 types blind and gave the same labels as Arwa (32 of 32 agree, kappa = 1.0).
3. Record the agreement, the second labeller's name and the date for the thesis.
4. Agree a final label for the 3 Unsure types with the professor, or keep them Unsure and report them separately; record the reason for each.
5. Commit the key as `answer_key_v1.csv` with a hash. From here on it changes only through a logged correction.

**Done when:** the suite passes (or every failure is explained and pinned), and `answer_key_v1.csv` is committed with kappa reported.

## Phase 2: finalise the data registry

**Keep two registries: v0 as written today (for a fair evaluation) and v1 reviewed and signed (for the system we ship).** If option 2 were evaluated on a registry already corrected toward the answer key, it would score perfectly by construction.

**2a. Snapshot v0.** Copy `medical_catalogue.json` (version `2026-10-29-proposed`) to `registry_v0.json` and never edit it. Phase 5 measures option 2 on this file.

**2b. Review every disagreement with the key.** Under the live policy these are the known ones; the second labeller may add more.

| Stream type | Answer key | v0 decision (rho) | Question to settle |
| --- | --- | --- | --- |
| physiological-alarm | PQ | Classical (0.065) | Is an alarm tied to a patient really short-term? This is the only false-Classical. |
| firmware-image-download | Classical | PQ (2.71) | Is firmware long-term confidential, or is its integrity what matters (ML-DSA, not KEM)? |
| cold-chain-temperature-log | Classical | PQ (2.71) | Does a temperature log need 10 years of secrecy? |
| equipment-asset-scan | Classical | PQ (1.082, marginal) | Long-term horizon, or should it be short-term? |
| patient-location | Unsure | PQ (2.71) | Settle in 1b |
| consent-preference-update | Unsure | PQ (4.93) | Settle in 1b |
| infection-contact-proximity | Unsure | Classical (0.258) | Settle in 1b; flips to PQ at about year 1.7 |

For each row, change the horizon, reversibility or aggregation label only (never the formula or q), and write the reason in `label_rationale`. If the key turns out wrong instead, correct the key through the logged-correction path and say so.

**2c. Sign every entry.** Set `approved_by` to the Phase 0 data owner, `approved_on` to the review date and `review_by` to one year later. Confirm the `sequencer` class added to `qc-calibration-result`.

**2d. Publish v1.** Bump the version (for example `2026-11-xx-approved`), run the loader validation, regenerate `expected_modes.json` and the device-profile expectations, and rerun the full suite.

**Done when:** `registry_v1.json` loads with no errors, every entry is signed, the suite is green, and a changelog lists each label changed and why.

## Phase 3: build the hybrid (JEV at enrolment)

**Build one Python tool, `enroll_type.py`, that turns a new type's 4 facts into a signed-off registry entry.** The C engine, the wire format and the handshake stay unchanged.

&#91;embedded content: hybrid flow · enrolment once, decision every stream\]

The top row runs once per new type on the GPU machine; the bottom row is Risk v2 as it is today. An unknown type at stream open takes the dashed path back up: the stream is held while the top row runs, then rho decides. If JEV is slow or down, the stream runs PQ.

**Steps**

1. **Freeze the JEV question set and rules.** Keep question set v2.1 and the R1 to R7 thresholds; tune only on S0 (the 49 rows), then record the version.
2. **Write the mapping, then freeze it.** JEV answers to registry labels:
   - horizon from the `data_kind` level: 0 ephemeral, 1 short-term, 2 long-term, 3 permanent;
   - reversibility: `lifelong_sensitive`, or patient health plus an identifier or link, gives irreversible; patient health alone gives partial; otherwise recoverable;
   - aggregation from the declared data class: waveform, telemetry or numeric streams are recurring, otherwise one-off;
   - a backup rule may only raise a label, never lower it.
3. **Fill the rest of the entry.** The v2 loader rejects missing fields, so the tool also writes `data_class`, `allowed_classes` (the enrolling device class), `initiator`, `status: active`, `approved_by: "JEV v2.1 / Open-Jev-9B"`, `review_by`, and a `label_rationale` that names JEV's top candidate and probabilities and contains the word "because".
4. **Validate and reload.** Run the v2 loader on the new registry; on success apply it with `rv2_reload` (atomic, can only raise modes) and bump the registry version.
5. **Sign the manifest.** Only after the reload, sign the device manifest that lists the new type with `rv2_manifest_tool sign`.
6. **H-strict switch (evaluation only).** A flag that stops before step 4 whenever the new entry would give Classical, and waits for the data owner to confirm.
7. **Auditor mode.** The same tool run over all approved entries, reporting where JEV's labels would change the decision; it writes a report and never changes the registry.
8. **Cache and log.** Key answers by device, type name, sorted fields, department, question-set version and model version; keep `raw_answers.json` for the thesis appendix.

**Unknown type at stream open (new engine and wire work, all inside `risk_v2`)**

1. **Extend the OPEN message.** Add an optional description after the type name: device type, field names and department, as length-prefixed strings. Bump the stream-protocol version; an OPEN without a description for an unknown type is still refused.
2. **Add a "pending label" result to the engine.** `rv2_open_stream` returns it for an unknown type with a description, with `data_allowed = 0`. The engine stays pure: it never calls JEV.
3. **Gateway adapter calls the JEV service.** Asynchronously, over an authenticated local link, with the sanitised 4 facts; on an answer it runs the Phase 3 tool and applies the entry with `rv2_reload`, which re-evaluates the held stream.
4. **Timeout means PQ.** If no valid entry arrives within the hold time (raise the 5 s held-stream limit to allow for JEV warm-up), the stream is treated like NFR-6's undecided case: PQ-required, escalated, or refused only if a hop cannot do PQ.
5. **Manifest rule for new types.** A device may open a type not in its manifest only if the type is unknown to the registry; the new entry's `allowed_classes` is that device's class, and an alert is logged so the manifest can be re-issued.
6. **Tests:** unknown type with description is decided; JEV timeout gives PQ; a second session with the same type does not call JEV again; a known type that is not in the manifest is still refused.

**Done when:** the tool enrols a made-up type end to end on the thesis PC, the new registry passes the v2 loader and the suite, an unknown type opened mid-session is labelled and decided, and a test shows a JEV-down run puts the stream on PQ, never Classical.

## Phase 4: build the test sets

**Six sets, each with a fixed purpose; only S0 may ever be used for tuning.** All labels come from the Phase 1 rubric, written before any candidate is run on that set.

| Set | Contents | Labels from | Purpose |
| --- | --- | --- | --- |
| S0, tuning | The existing 49 JEV rows | Claude's labels, reviewed with the rubric | Tune JEV thresholds and the mapping; frozen afterwards |
| S1, known | The 32 catalogue types | `answer_key_v1.csv` | Accuracy on types the registry was written for |
| S2, hidden | S1 with 10%, 25% or 50% of types removed from `registry_v0.json`, 20 random draws each (fixed seeds) | `answer_key_v1.csv` | Simulates new types arriving (churn) |
| S3, new devices | 30 to 50 types written by someone who has not seen the catalogue | Both labellers, rubric, kappa | Generalisation to genuinely new data |
| S4, attacks | The attack tree below, on both hops and both initiators | Expected outcome per attack | Declaration security |
| S5, perturbed | S1 and S3 with renamed, abbreviated, reordered and other-language fields, and a changed department | Same label as the original row | Robustness of JEV |

**S3 must include the hard cases:** no explicit patient identifier, vendor-style names (`x1`, `PID_3`), abbreviations, one non-English set, misleading names, and at least 10 types that should be Classical.

**S4 attack tree (written as a document now, harness tests later).** For each attack, record what stops it and whether that defence exists today:

- change the offered modes, or the mode in ServerHello or ConfirmMode (handshake; transcript and Finished);
- change, inject or replay a stream type in the OPEN (AES-GCM records; replay resistance is deferred in v2: T-26 to T-28);
- swap or forge a manifest (Ed25519 signature; the certificate-serial binding still comes from a command-line flag);
- drop the rekey messages (stream held, then the session is closed; never Classical);
- feed misleading field names at enrolment (hurts JEV; out of scope while devices are trusted, but measured in S5);
- lower a registry label through a reload (governance: who may sign; open streams never drop, new sessions would);
- JEV down or slow when an unknown type opens (stream held, then PQ; never Classical); a device inventing a type to get Classical (JEV labels it; misleading names are measured in S5).

**Done when:** every set is a committed CSV or document with its label source, seed and version, and S3 has two labellers' kappa.

## Phase 5: run the evaluation

**Six candidates, eight experiments, one results table per experiment.** Every run records the model, question-set, policy and registry versions.

**Candidates**

| ID | What decides | Unknown type |
| --- | --- | --- |
| 1 | JEV with rules R1 to R7, Z = 15, margin 5 | Classified by JEV |
| 1b | JEV labels through the mapping, then rho | Classified by JEV |
| 2-refuse | `registry_v0.json` + rho (Risk v2 today) | Refused |
| 2-PQ | `registry_v0.json` + rho | Forced PQ |
| 3 H-trust | Registry + rho; JEV labels new types directly (the chosen design) | Enrolled by JEV |
| 3 H-strict | As H-trust, but JEV Classical answers need the data owner (comparison only) | Enrolled by JEV, Classical confirmed by a person |

On S1 (all types known) the hybrid equals option 2 by design, so the hybrids differ from option 2 only in E4 and on S3.

**Experiments**

| ID | Question | Candidates | Sets | Main metric |
| --- | --- | --- | --- | --- |
| E1 | How accurate on known types? | 1, 1b, 2 | S1 | False-Classical, false-PQ |
| E2 | Are JEV's labels right, part by part? | 1b | S1, S3 | Horizon, reversibility and aggregation agreement with v0 and the key |
| E3 | Can the declaration be downgraded? | All | S4 | Attacks ending in Classical |
| E4 | What happens as churn grows? | 2-refuse, 2-PQ, 3 H-trust, 3 H-strict, 1 | S2, S3 | False-Classical, refusals, PQ share, approvals per new type |
| E5 | Does wording change JEV's answer? | 1, 1b | S5 | Decision flips per perturbation |
| E6 | Is it deterministic? | All | S1, 10 repeats; again after a model change | Identical outputs |
| E7 | How sensitive to policy? | 1, 1b, 2 | S1 | Decisions under the 3 curve readings, Z from 10 to 30, y = 0, 2, 5 |
| E8 | What does it cost? | All | S1 to S3 | PQ share, delay at stream open, enrolment time per type |

**Statistics**

- Counts with 95% Wilson intervals, never percentages alone.
- Zero errors out of n means the true rate is below about 3 / n (32 rows: below about 9%); say so, and use S3 to grow n.
- McNemar's test for paired comparisons on the same rows.
- E4: mean and spread over the 20 draws per churn level.
- Unsure rows and refusals are reported separately from errors.

**Order:** E1, E2, E6 first (cheap, and they catch problems in the mapping), then E5 and E7, then E4 and E8, then E3 as a written analysis.

**Done when:** each experiment has a results CSV, a table, and the raw JEV answers committed.

## Phase 6: decide and write up

**Apply the ranked criteria in order, then write the result even if it does not favour the hybrid.** A clear negative result (for example "a reviewed registry beats JEV until churn passes X%") is a valid thesis finding.

**Decision procedure**

1. Drop any candidate with a false-Classical on an agreed label in any set.
2. Drop any candidate that loses an attack in S4.
3. Drop any candidate that is not 100% repeatable in E6.
4. Among the rest, prefer the fewest refusals plus false-PQ at medium churn (25%) in E4.
5. Break ties on cost (E8), then maintenance (approvals per new type), then simplicity.

**Thesis chapter outline**

1. Threat and requirement: HNDL, Mosca's inequality, why the decision must be per stream and before data flows.
2. The engine: Risk v2's rho rule, the registry, the arrival curve, and its invariants.
3. Where labels come from: the registry, JEV, and the hybrid with JEV at enrolment.
4. Declaration security: why the type travels in the encrypted OPEN and the signed manifest, and the S4 analysis.
5. Evaluation: method, sets, results for E1 to E8, and the churn curve from E4.
6. Limitations: placeholder q and curve, y = 0, one stand-in data owner, small n, deferred v2 items, gateway integration not run.
7. Conclusion: which option for which application profile (closed, growing, open).

**Wording to keep consistent:** "JEV classifies the data; the registry and rho decide the mode." Never "JEV decides the mode."

**Done when:** the decision is written in `DECISIONS.md`, the chapter draft has every number traced to a results CSV, and the professor has reviewed it.

## Out of scope, dependencies and risks

**Out of scope for wrap-up, stated as future work in the thesis:** running v2 on a real two-hop gateway (RELAY-1), device firmware with the stream record layer (WIRE-6), live manifest-to-certificate binding, FR-9 key derivation from the old context, the deferred v2 items (downgrade resistance NFR-1, replay T-26 to T-28, mode bound into the MAC IF-11), and signature-mode choices (ML-DSA, L-6). These belong to other owners or later goals; none blocks Phases 0 to 6.

**Risks**

| Risk | Effect | Mitigation |
| --- | --- | --- |
| The suite does not build in WSL | Phase 1a stalls | Ask the repo owner for their build steps; as a fallback, compute option 2's decisions with a small Python port of `rv2_evaluate` and check it against the rho values in section 5.6 of the risk onboarding doc |
| The second labeller is not available | No kappa, weaker ground truth | Report single-labeller results and say so; at minimum get the 7 disputed rows reviewed |
| JEV's mapping gives false-Classical on S3 | Hybrid H-trust fails criterion 1 | Report it; H-strict shows what a human check on Classical answers would recover, as a fallback only |
| Tuning creeps onto S1 or S3 | Optimistic results | Freeze the mapping and thresholds with a hash before E1; any later change restarts the affected experiments |
| The policy changes mid-evaluation | Results not comparable | Pin the policy file by version for all runs; E7 covers alternatives |
| `equipment-asset-scan` sits at rho 1.082 | Small policy changes flip it | Report it as the marginal case in E7 |
