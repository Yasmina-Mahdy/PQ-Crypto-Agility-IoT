# HANDOFF: Jev-based data-sensitivity classifier for the PQ crypto-agility gateway

Written 2026-10-31 (Cairo). Audience: a Claude instance (or person) on the thesis PC with the RTX 3090,
the Open-Jev-9B download and the repo. Read this top to bottom before touching anything.
Nothing in this folder has been run against the real model. Everything marked VERIFIED below was
checked only on the pure-Python pieces (no Jev involved).

---------------------------------------------------------------------------------------------------
## 0. Files in this folder

| File | What it is | Status |
|---|---|---|
| `HANDOFF.md` | This document | - |
| `original_prompt_from_other_claude.md` | The handoff the user received from another Claude account. Defines the component, the model's question types, the old questions, the old rules, the 4-row result table and the 5 deliverables requested | Input, unmodified |
| `questions.py` | **Proposed v2 question set** (8-candidate `data_kind` + 6 literal yes/no questions), the policy table `LEVEL_OF`, the sentence builder `build_description()`, and `sanitize()` | New, not run on the model |
| `decision.py` | **Fixed policy rules** (Rules 1-7) as a pure function `decide(answers, cfg)`; includes hand-made smoke tests (`python decision.py`) | New. Smoke tests pass (VERIFIED) |
| `evaluate.py` | Scores `labels.csv` against the rules from a cache of model answers; `--sweep` grid-searches thresholds; `--mock` is a keyword fake for pipeline smoke tests | New. `--mock` runs (VERIFIED); real mode untested |
| `labels.csv` | **49 test rows** (not 47, an earlier chat message miscounted), format `device,data_type,fields,department,secrecy_level,correct_mode` | New. Labels written by Claude, NOT reviewed by a human (see section 6) |

**NOT included: `RISK_SYSTEM.md`.** It is the project's canonical risk document (Project "PQ Crypto Agility",
repo path `docs/risk/RISK_SYSTEM.md`, last updated 2026-10-23). It is ~50 KB and was not re-materialised as a
file here. Copy it from the repo or the Project. The parts that matter for this task are excerpted in section 4.

**NOT written: `jev_adapter.py`.** The code that calls Open-Jev-9B and turns its output into the `answers`
dict. I did not have the model's API, so I could not write it. That is the first job on the thesis PC (section 8).

---------------------------------------------------------------------------------------------------
## 1. Project context (what this is)

Thesis project "PQ Crypto Agility": a security gateway for IoT (target hardware AMD Kria KR260 FPGA) that picks,
per session, **classical** crypto (X25519, Ed25519, AES-256-GCM) or **post-quantum** (ML-KEM-768, ML-DSA), and can
**upgrade a live session to PQ by rekeying** without dropping it. Threat model: "harvest now, decrypt later"
(HNDL): an adversary records traffic today and decrypts it once a quantum computer exists. This is a
*confidentiality-over-time* threat, which matters for the design (section 5, point 2).

The existing **Risk Engine** (`risk_engine/`, C) scores each session continuously:
- **ERS** (environmental): 5 channels (session age, anomaly, tx-pattern, key wear, declaration mismatch) x a
  trust-boundary multiplier (TB1 client-gateway 1.0, TB2 gateway-server 1.3).
- **DSS** (data sensitivity): already **implemented** in the engine (`risk_dss.c`) but **hand-written**: a
  17-entry registry (`session_registry.json`), `DSS = clamp(horizon_base x reversibility_modifier + aggregation_addend, 0, 100)`.
- **CRS = alpha*DSS + beta*ERS** (alpha = beta = 0.5), gated by `dss_enabled` (default false).
- Mode = PQ if (DSS floor hit) OR (any ERS channel saturated >= 90) OR (CRS > threshold_classical); else Classical.
  Never downgrades within a session. Escalation Classical->PQ fires a rekey callback.

**The Jev idea (this task):** replace/augment the hand-written DSS registry with an LLM classifier
(Open-Jev-9B, an open copy of TypeSafe's "Jev System One") that judges *what kind of data* a session carries from a
one-sentence description, so unseen data types get a sensible answer without anyone writing a registry row.

---------------------------------------------------------------------------------------------------
## 2. How the Jev component works (facts from the original handoff, unmodified)

- Model runs **offline**, once per *kind* of data (e.g. "vitals_stream from a bedside monitor in the ICU"), ~0.9 s/call
  on the RTX 3090. Answers are cached in a **SQLite** table. At handshake the gateway only looks up the cached answer and
  applies fixed rules. The model is never in the handshake path. No cached answer -> **PQ (fail closed)**.
- The model does not generate text. It answers typed questions with probabilities:
  - **choice**: 1-8 candidates, each judged separately ("Proposed answer: <name>: <description>. Is this proposed answer
    correct? Yes/No"); returns a probability per candidate plus a confidence (0 = uniform guess, 1 = certain).
  - **score**: 2-10 ordered levels described in words (model sees descriptions, not positions).
  - **noul**: a yes/no statement; returns P(yes).
- Empirical finding: good at **literal, concrete** questions, bad at **abstract** ones. The old 4-level `impact` score gave
  ~25% to every level in one test and put device config / firmware at the worst level (0.55 / 0.41).
- The gateway only knows: device type, data type name, field names, department. These become one sentence, e.g.
  "A bedside monitor in the ICU department of a hospital is sending 'vitals stream' messages. Each message contains: heart rate, spo2, patient id."
- Constraints on questions: the model never sees policy (years, Z, thresholds); must be answerable from the one sentence;
  <= 8 choice candidates; plain wording (9B model).

Old setup results on 4 rows (all 4 decisions were right, but `impact` was wrong for config/firmware): see
`original_prompt_from_other_claude.md`.

---------------------------------------------------------------------------------------------------
## 3. What was proposed in this session (and why)

### 3.1 Question set v2 (`questions.py`)
- **`data_kind`**: 8 candidates (the maximum). The old 4 buckets lumped billing with "de-identified statistics" (level 2 = 20 years
  = PQ, wrong for aggregates) and had no home for imaging, audio/video, free text, RTLS/location, access control, drug pumps.
  New candidates and their policy levels (`LEVEL_OF`, never shown to the model):
  device and facility status (0); device settings and software (1); statistics without individuals (1); staff and access records (2);
  billing and administration (2); patient measurements and treatment (3); patient records, images, audio, video (3); patient identity or location (3).
- **`impact` dropped.** "Worst realistic outcome" invites worst-case thinking and is abstract. Replaced by literal yes/no questions:
  `about_patient_health`, `identifiable` (name/ID/MRN only), `linkable` (bed/room/tag/device serial matchable to one patient),
  `individual_level`, `free_form` (free text/images/audio/video), `lifelong_sensitive` (genetic/biometric/mental-health/HIV/reproductive).
- **Bed number moved out of `identifiable`** into `linkable`, so a status ping carrying a bed number is not treated as patient health data.

### 3.2 Rules (`decision.py`), all of which can only move a session *toward* PQ
| Rule | Condition | Why |
|---|---|---|
| R1 | no cached answer -> PQ | fail closed (unchanged) |
| R2 | data_kind confidence < 0.5 -> PQ | model unsure (unchanged; confidence recomputed on the 4-level distribution by default, see below) |
| R3 | Mosca: highest level with >= 20% probability; if `years[level] > Z - margin` -> PQ | unchanged policy: years [0,5,20,50], Z=15, margin=5 |
| R4' | `about_patient_health >= 0.7` AND max(identifiable, linkable, individual_level) >= 0.7 -> PQ | replaces old Rule 4 (identifiable AND impact>=2). Catches pseudonymised health data |
| R5 | `free_form >= 0.7` -> treat as at least level 2 | free text/images/audio can carry anything the field list does not bound |
| R6 | `lifelong_sensitive >= 0.7` -> level 3 | cannot be changed, stays sensitive for life |
| R7 | data_kind top level <= 1 but `about_patient_health >= 0.7` -> PQ | the two answers disagree -> fail closed |

Implementation notes:
- With several candidates per level, **sum candidate probabilities per level, then renormalise** before R2/R3 (`level_dist`).
- Confidence is **recomputed on the level distribution** (1 - normalised entropy), because close candidates (e.g. "patient measurements" vs
  "patient records") split mass and would otherwise lower the model's own confidence and trigger R2 false PQs. Set `Cfg(use_model_conf=True)` to use the model's value instead.
- Ratings like "aggregated" or "pseudonymised" are **never** allowed to lower a decision. A 9B model's judgement is not reliable enough
  to relax protection, and pseudonymised data is still re-identifiable.

### 3.3 What the gateway should (and should not) tell the model
- Add (optional, `build_description` args): message direction (telemetry vs command) and a size bucket (tiny < 1 KB, small < 100 KB, large > 1 MB). Helps imaging vs status.
- Do **not** tell it the destination or trust boundary. That is exposure, not sensitivity, and belongs to policy and ERS. Keeps the model a pure data classifier.
- Never send runtime values, only the *kind* of data.
- **Cache key** should hash: device, data type, sorted fields, department, size bucket, `QUESTION_SET_VERSION`, model version. Any edit invalidates stale answers.
- **Sanitise device-supplied strings** (`sanitize()`): they go into an LLM prompt, so a compromised device could write "heart_rate (non-sensitive)" into a field name.
  Preferably take names from an admin-enrolled device registry, not the wire.

### 3.4 Why Jev classifies but fixed rules decide the mode (user asked this)
Mode depends on facts the model cannot know from one sentence (secrecy years, Z, migration time, cost of error). "Should this use PQ?" is the most abstract
question possible (bundles data, quantum timeline and cost of being wrong). Rules give auditability ("PQ because 20 y > Z - margin"), let you re-run with Z=10 without
touching the model, and keep safety properties (fail closed, no downgrade, rekey before sensitive data) deterministic. **Check the thesis wording**: if it says Jev
"decides the mode", reword to "Jev classifies the data; policy rules decide the mode" and defend that as a deliberate design choice.

### 3.5 Why Jev at all vs. the existing hand-written DSS registry (user asked this)
The SQLite table is only a cache. The honest comparison is against the 17-type registry. Jev earns its place **only through generalisation to unseen data
types** (new device, new field set, new department with no row written). If the hospital's data types were a small fixed set, a registry would be simpler, more
accurate and fully auditable. The thesis must state this justification explicitly, and the test set must include types **not in the registry** (many rows in `labels.csv` are).

---------------------------------------------------------------------------------------------------
## 4. Excerpts from RISK_SYSTEM.md that bear on this task (verbatim facts; copy the full file from the repo)

**Decision order (sec. 6):** 1) DSS floor (`dss_enabled && dss >= dss_pq_required_floor` (90)) -> PQ; 2) saturation override (any ERS sub-score >= 90) -> PQ;
3) CRS > `threshold_classical` -> PQ; else Classical. No downgrade ever. Rekey fires only on Classical->PQ upgrade.

**Handshake crossing points** (smallest DSS giving PQ with all ERS channels at 0, `dss_enabled`): linear model 50.0 at threshold 25 (80.0 at the compile-time
default 40); logit TB1 60.37, logit TB2 55.85 at threshold 25. Shipped configs all use threshold 25, but the compile-time default in `risk_config_set_defaults()` is **40**
(a config that omits the key silently runs at 40).

**Existing DSS registry values (sec. 5.3)**, regenerated from the formula: patient-vitals-stream 100, ecg-waveform-stream 100, physiological-alarm 40.0,
waveform-snapshot 100, therapy-status 100, medication-dispensing 87.5, delivery-event-log 80.0, diagnostic-result 100, qc-calibration-result 31.0,
imaging-upload 100, imaging-annotation 100, device-registration 21.0, device-heartbeat 13.5, device-config 30.0, **firmware-update 87.5**, audit-log-upload 80.0, patient-location 80.0.

**Urgent open gap (sec. 3, gap #11):** there is **no field in `session-management/protocol.h` to carry `session_type` from device to gateway.** `gateway.c` only calls
`risk_evaluate()` (session_type = NULL). Any Jev-derived DSS has the same problem: the gateway has to learn data type / fields from *somewhere*.
Relevant existing APIs: `risk_evaluate_ex()`, `risk_redeclare_session_type()` (the mid-session "more sensitive data -> rekey to PQ before sending" path), `risk_report_app_msg()`.

**Every weight/threshold in the engine is a PLACEHOLDER, not calibrated against real data.** Do not present any of it as tuned.

---------------------------------------------------------------------------------------------------
## 5. Conflicts and risks found (each needs a decision from the team/professor)

1. **Jev layer overlaps with the DSS registry.** Proposed integration: Jev's result becomes the **t=0 PQ floor** (same path as `dss_pq_required_floor`), and ERS can
   still escalate Classical->PQ mid-session. Jev must never cause a downgrade. Undecided: whether Jev *replaces* the registry, feeds it (e.g. produces the
   horizon/reversibility/aggregation triple), or the registry stays as a golden-override/fallback and test oracle.
2. **Integrity/safety questions do not belong in the KEM decision.** HNDL is a confidentiality attack; integrity attacks on a pump/ventilator need a quantum computer *online*,
   not a recording. If integrity matters, it should drive the signature/authentication choice (ML-DSA) or an ERS weight. Also: fail-closed to PQ must never block life-critical
   traffic.
3. **Label conflicts with the registry.** `firmware-update` is 87.5 in the registry (-> PQ) but Classical in the original handoff and in `labels.csv` (vendor firmware has low
   confidentiality shelf life). `physiological-alarm` is 40.0 in the registry (-> Classical) but `labels.csv` has alarms with patient_id as PQ. Pick one source of truth.
4. **Old level-2 bucket was inconsistent**: "de-identified statistics" sat at 20 years (= PQ). v2 moves it to level 1. Staff/access and billing stay at level 2 (policy-dependent, see 6).
5. **Mosca naming.** The inequality is X + Y > Z. The original Rule 3 equals it only if margin = Y (migration time). Name it that way. Z = 15 is an assumption: expect the
   professor to ask for a sensitivity sweep (e.g. Z 10-30). Claim to verify before citing: NIST's draft transition plan (IR 8547) as recalled deprecates classical key
   establishment ~2030 and disallows ~2035. **I did not check this.**
6. **"PQ" should probably mean hybrid X25519+ML-KEM-768**, which is the usual recommendation; confirm what the gateway's PQ mode actually is, because a committee may object to pure-PQ.
7. **Thresholds (0.5, 0.2, 0.7) are uncalibrated.** Model probabilities from a 9B model are not calibrated. Sweep on labelled data; report false-Classical and false-PQ separately
   (false Classical on patient data is the costly error).
8. **Prompt-injection / spoofing**: see 3.3. A device that *under-declares* its data is the existing `declaration_mismatch` (ERS) channel's job, not Jev's.
9. **Wire protocol**: see sec. 4 gap #11.

---------------------------------------------------------------------------------------------------
## 6. `labels.csv`: how it was made and what is wrong with it

- 49 rows; ~half PQ, half Classical. Rubric: secrecy level 2-3 -> PQ, 0-1 -> Classical (consistent with years [0,5,20,50], Z=15, margin=5).
- Includes tricky pairs: status ping with `bed_number` (Classical, 0) vs with `patient_id` (PQ, 2); pseudonymised vitals (PQ, 2); research export with study subject code (PQ, 2);
  aggregates (ward occupancy; ICU `mean_heart_rate|mean_spo2|patient_count` = small-cell risk, Classical, 1); glucose reading with only a device serial (PQ, 2); free-text messages (PQ);
  camera in ICU (PQ) vs parking lot (Classical); RTLS asset tag (Classical) vs patient wristband (PQ) vs staff badge (PQ); drug cabinet dispensing (PQ) vs inventory (Classical).
- **Labels were written by Claude from its reading of the policy. No human reviewed them. Using them as ground truth unreviewed is circular.**
  Have the professor or a clinician review at least these policy-dependent rows: patient_id ping (row 5), bed_sensor occupancy, nurse_call_station, parking-lot camera,
  badge_reader, staff location, billing_terminal, appointment_kiosk, audit_log_upload, glucose-by-serial, free_text_message.
- Split into a **tuning set and a held-out set** before running `--sweep`; otherwise reported accuracy is optimistic.

---------------------------------------------------------------------------------------------------
## 7. What has and has not been verified

VERIFIED (pure Python, this session): `python decision.py` smoke tests pass (R1 fail-closed, quiet ping -> Classical, vitals -> PQ, bed-number ping -> Classical, R7 mismatch -> PQ,
uniform answer -> PQ); `build_description()` reproduces the handoff's example sentence; `data_kind` has exactly 8 candidates; `python evaluate.py --mock` runs.

The `--mock` run gave 47/49 correct. Its 2 "misses" (parking camera, ICU statistics row) are artefacts of the keyword fake (it treats `heart_rate` / `video` as patient data), **not** evidence about the rules or the model.

NOT VERIFIED: anything involving Open-Jev-9B; the exact Open-Jev API and output format; whether 8-candidate `choice` questions behave (the per-candidate yes/no judging could spread mass
oddly across near-synonym candidates); whether the model answers the new noul statements well; whether the labels are right; any integration with the C engine.

---------------------------------------------------------------------------------------------------
## 8. Next steps (in order)

1. **Write `jev_adapter.py` on the thesis PC.** Load Open-Jev-9B, build the sentence with `questions.build_description()`, send `QUESTIONS`, convert output into the `answers`
   dict (shape documented at the top of `decision.py`; `data_kind.probs` keyed by candidate name). Cache results in SQLite keyed as in 3.3, and dump `answers.json` for `evaluate.py`.
2. Run all 49 rows (~1 minute at 0.9 s/call x 7 questions/row at most). Run `python evaluate.py --cache answers.json`. Read every miss.
3. **Check the model first, before the rules**: for each question, does it give sensible, not-uniform probabilities on the easy rows? In particular check `data_kind` with 8 candidates,
   and `linkable` / `free_form`, which are new. If a question is uniform noise, rewrite it more literally (that is the one lesson from the old `impact`).
4. Get the labels reviewed (section 6), then split tune/held-out and run `--sweep` on tune only. Also sweep Z (10-30) for the sensitivity analysis.
5. Decide the integration question (5.1) with the team, and raise the protocol.h gap (#11), since without a channel for data type/fields the live gateway cannot use any of this.
6. If integrating: map the rule outcome onto `risk_evaluate_ex()` / the DSS floor, and use `risk_redeclare_session_type()` for mid-session escalation. Keep Jev out of the handshake path.
7. Update `RISK_SYSTEM.md` (its own rule: every risk change gets a changelog entry in section 13).

## 9. Things the next Claude must NOT assume
- Do not assume the labels are correct or that thresholds are tuned.
- Do not assume Open-Jev's API matches anything in this folder; the adapter is unwritten.
- Do not put policy (years, Z, margin, thresholds, `LEVEL_OF`) into any text sent to the model.
- Do not let any rule or label lower a PQ decision to Classical.
- Do not treat RISK_SYSTEM.md's registry values or the 17 session types as ground truth for the labels; they conflict in places (5.3).
