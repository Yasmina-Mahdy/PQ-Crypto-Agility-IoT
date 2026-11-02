# JEV for the PQ crypto-agility gateway: onboarding document

Written 2026-10-31 for a new Claude project (or a new teammate). Read it top to bottom. It says what we built, why, what worked, what did not, and what is still unproven. Section 9 lists our concerns about testing and about comparing against the existing risk model. Section 12 lists what we have not verified. Please do not skip it.

---

## 1. Summary

- **Project:** a hospital IoT security gateway (prototype on a Linux PC, target hardware AMD Kria KR260 FPGA). For each session it chooses **classical** crypto (X25519, Ed25519, AES-256-GCM) or **post-quantum** (ML-KEM-768, ML-DSA). It can **upgrade a live session to PQ by rekeying**, and it never downgrades.
- **Threat:** "harvest now, decrypt later" (HNDL). An attacker records traffic today and decrypts it once a quantum computer exists. This is a confidentiality-over-time threat. Data that must stay secret longer than the time until a quantum computer is the data that needs PQ.
- **Who:** Arwa owns the risk-assessment component. The requirements are in `/mnt/project-files/Risk Component Handoff Context and Requirements.md` (by Kareem Elnaghi). Arwa prefers simple wording, works on a Windows 11 thesis PC with PowerShell, and wants step-by-step commands.
- **The idea we are testing:** the professor proposed using **Jev** (a "System One" model from TypeSafe AI) as the risk assessor, after an earlier risk method failed. **We do not know why the earlier method failed**; this is still an open question (section 11).
- **Goal:** a **proof of concept**. We use an open-source Jev-like model (**Open-Jev-9B**) running locally, not TypeSafe's hosted Jev.
- **What Jev does in our design:** it **classifies what kind of data a session carries**, from a one-sentence description. Fixed, human-written **rules** then turn that classification into PQ or Classical. Jev never decides the mode itself.
- **Status:** the model runs locally (about 1 second per profile). On a 49-row test set it got **45/49 correct with 0 dangerous errors** (patient data sent Classical). **Caveat:** the rules were tuned on the same 49 rows and the labels were written by Claude and never reviewed by a human, so this number is promising but not proven (section 9). A second test set built from the team's real session types (32 types, labelled by a human) is ready but has **not yet been run**, and the old method's decisions on it have **not yet been computed**.

---

## 2. Background: the existing risk engine (the "classical", maths-based model)

Excerpts from the project's `docs/risk/RISK_SYSTEM.md` as relayed to us (last updated 2026-10-23). The full file is about 50 KB and is in the main repo, not here.

- The **Risk Engine** (`risk_engine/`, written in C) scores each session continuously:
  - **ERS** (environmental): 5 channels (session age, anomaly, tx-pattern, key wear, declaration mismatch), multiplied by a trust-boundary factor (TB1 client-gateway 1.0, TB2 gateway-server 1.3).
  - **DSS** (data sensitivity): implemented in `risk_dss.c`, but **hand-written**: a registry of 17 session types (`session_registry.json`). `DSS = clamp(horizon_base x reversibility_modifier + aggregation_addend, 0, 100)`.
  - **CRS = alpha*DSS + beta*ERS** (alpha = beta = 0.5), only when `dss_enabled` is true (default false).
- **Decision order:** (1) DSS floor: `dss_enabled && dss >= dss_pq_required_floor` (90) gives PQ. (2) Saturation: any ERS sub-score >= 90 gives PQ. (3) CRS > `threshold_classical` gives PQ. Otherwise Classical. Never downgrades within a session. A Classical to PQ escalation fires a rekey callback.
- **Threshold trap:** shipped configs use `threshold_classical = 25`, but the compile-time default in `risk_config_set_defaults()` is **40**. A config that omits the key silently runs at 40.
- **Every weight and threshold is a placeholder**, not calibrated on real data.
- **Useful APIs:** `risk_evaluate_ex()`, `risk_redeclare_session_type()` (the mid-session "more sensitive data, so rekey to PQ before sending" path), `risk_report_app_msg()`.
- **Urgent gap (gap #11):** `session-management/protocol.h` has **no field to carry `session_type`** from device to gateway. `gateway.c` only calls `risk_evaluate()` with `session_type = NULL`. Anything Jev-derived has the same problem: the gateway must learn the data type from somewhere.
- **Registry values (examples, sec. 5.3):** patient-vitals-stream 100, ecg-waveform-stream 100, physiological-alarm 40.0, imaging-upload 100, device-heartbeat 13.5, device-config 30.0, **firmware-update 87.5**, audit-log-upload 80.0, patient-location 80.0.
- **Team catalogue:** `medical_catalogue.json` (copy in `/mnt/project-files/jev-risk-v2/session_types/`) has **32 stream types** with horizon, reversibility, aggregation, identifier flag and a rationale. **Every entry says "PROPOSED - not reviewed by a data owner"**, and some are marked "REVIEW CANDIDATE".

**Note on "replace":** the intended replacement is of the hand-written DSS part. ERS (the environmental score) is a separate concern. Whether Jev replaces the DSS registry, feeds it, or runs next to it is **undecided** (section 8).

---

## 3. What Jev is and how it produces answers

- Jev is a language model used in a restricted way. It **never writes text**. It answers typed questions with probabilities. Open-Jev implements this as a LoRA plus a "decision head" on top of **Qwen3.5-9B**.
- **Question types:**
  - **choice**: each candidate has a name and a description. Open-Jev's code accepts 1 to 255 candidates (its public demo Space limits this to 8, and the handoff assumed 8 was the maximum; our local server accepted 8). Returns a probability per candidate, a chosen candidate, and a confidence. The Open-Jev code accepts `criteria` as `{candidate name: description}`. (An earlier attempt with an `options` list failed with HTTP 422.)
  - **score**: 2 to 10 ordered levels described in words. Returns the probabilities per level, an expected score and a confidence.
  - **noul**: a yes/no question. Returns P(yes).
- **How an answer is made** (read from Open-Jev's source, `jev/api.py`, `jev/serving.py`): each choice candidate becomes its own prompt, *"Context: ... Question: ... Proposed answer: name: description. Is this proposed answer correct? Answer Yes or No."* The model scores each prompt by how much it prefers "Yes" over "No". The scores go through a softmax with a **temperature** learned in training (1.897 on our server) to give probabilities. Confidence is computed from the probabilities (for Choice: `(pmax - 1/n) / (1 - 1/n)`).
- **For noul**, the prompt is the question followed by *"Is the answer to this question yes? Answer Yes or No."* **This matters:** a noul question written as a statement ("The messages include a patient ID") gave bad answers; the same question written as a real question works (section 7.4).
- **API:** `POST /v1/systemone` with `{model, state, questions}`. Response: `{model, answers, usage, metadata}`. Our Open-Jev server listens on `http://127.0.0.1:8791/v1/systemone`.
- **Observed strength and weakness:** it is good at **literal, concrete** questions ("is this patient health data?") and bad at **abstract** ones ("for how long would this data harm someone?"). That drove most of our experiments.
- **Other implementations:** TypeSafe's hosted Jev (needs an API key; sign-ups were paused); `razorback16/openjev` (DiffusionGemma 26B, needs Blackwell NVFP4 or similar; not usable on our GPU); Open-Jev 2B (runs on CPU, slow) and 27B (about 54 GB, too big).
- **Docs we used:** the walkthrough artifact https://claude.ai/artifact/WfyY981PL4SskesYcZ6vwG (section 8 = setup guide, section 9 = Windows steps) and the download guide https://claude.ai/artifact/J24HqBh7taehi53CBcaa63.

---

## 4. Setup: how it runs on the thesis PC

**Machine:** Windows 11, RTX 3090 24 GB, 64 GB RAM, i9-11900F, Windows user `admin`. Everything is under `C:\thesis\`.

**Model choice:** Open-Jev-9B on Qwen3.5-9B. The 27B needs about 54 GB, and the razorback16 model needs a newer GPU. The 9B was the best fit for a 3090.

**Steps that worked (summary):**
1. Python 3.11, a venv at `C:\thesis\Open-Jev\.venv`, PyTorch with CUDA 12.8 wheels, and `Open-Jev` cloned and installed there (`C:\thesis\Open-Jev`).
2. The Open-Jev 9B add-on (the LoRA plus head) downloaded; the checkpoint directory and kernel check returned True.
3. The **base model** `Qwen/Qwen3.5-9B` (revision `c202236235762e1c871ad0ccb60c8ee5ba337b9a`) downloaded **directly on the PC** into the Hugging Face cache (about 19.3 GB, about 14 minutes).
4. The server is started from the venv and listens on port 8791 (`"model": "Qwen/Qwen3.5-9B"`, `"method": "lora_decision_head"`). Open-Jev also has a browser workbench at `/examples/workbench/index.html`.
5. The client environment variables are:
   ```
   $env:JEV_URL="http://127.0.0.1:8791/v1/systemone"
   $env:JEV_TIMEOUT_S="300"
   ```

**Problems we hit (so you can skip them):**
- **Slow download at the university:** the Hugging Face "Xet" transfer failed with a "CAS Client Error ... error decoding response body" at about 50 kB/s. Fix: `HF_HUB_DISABLE_XET=1` plus an `HF_TOKEN`.
- **USB route abandoned:** a MacBook writing the cache to an exFAT USB drive turns the snapshot links into 1067-byte `XSym` text files that Windows cannot follow. A rescue script exists (`jev-risk/install_qwen_from_drive.ps1`, **untested**) but is moot now.
- **Wrong files on the drive:** the `E:\ollama-*` folders are GGUF files and are unusable by Open-Jev.
- **Security software** flagged `hf.exe` creating file links. This is normal Hugging Face cache behaviour and is safe to allow.
- **Token exposure:** Arwa's Hugging Face token appeared in a screenshot. We advised revoking it. **Never write tokens or keys into files, memory or documents.**
- **Zip handling:** unzipping into a folder inside the same folder left the old files in place, and one run used stale code. Check that the files are new (for example with a `Select-String` for a known new line).
- **First queries hung** in the workbench (stuck at "Processing 1/3") until the model had warmed up; later calls are about 1 second.

**Latency:** about 0.9 s per call for 3 questions at first, and about 1.05 to 1.4 s for all 7 questions of v2. Jev is **never** in the handshake path in our design (section 5).

---

## 5. Design

### 5.1 Principles
1. **Jev classifies, rules decide.** The mode depends on facts the model cannot know from one sentence (years until a quantum computer, migration time, cost of being wrong). Rules give an auditable reason ("PQ because 20 y > Z - margin"), let us change Z without touching the model, and keep the safety properties deterministic. **Check the thesis wording:** if it says Jev "decides the mode", reword it to "Jev classifies the data; policy rules decide the mode".
2. **Offline profiling, local decision.** Jev is asked once per *kind* of data (not per session) and the answer is saved (SQLite `profiles.db`). At handshake the gateway only looks up the saved answer and applies the rules. No network or model call in the handshake.
3. **Fail closed.** No saved answer, or Jev down, or unknown type: use **PQ**. The first session of an unknown type runs PQ while Jev answers in the background.
4. **Never downgrade.** A session that is PQ stays PQ. Both links (client-gateway and gateway-server) use the same mode.
5. **Mid-session switch.** If a device announces more sensitive data mid-session, the gateway **rekeys to PQ before that data is sent**. (This matches the engine's `risk_redeclare_session_type()` path.)
6. **Policy change.** If Z or the margin changes, re-run the rules on the saved answers. No new Jev calls. The sessions whose mode changes get rekeyed.
7. **Never forward raw device text to Jev.** Build the sentence from known facts and sanitise names (a compromised device could write "heart_rate (non-sensitive)" as a field name).
8. **No policy in the prompt.** The model never sees years, Z, thresholds or the level table.

### 5.2 What Jev reads
One sentence built from four facts: device type, session type name, field **names** (never values), and department. Example:
> "A bedside monitor in the ICU department of a hospital is sending 'vitals stream' messages. Each message contains: heart rate, spo2, patient id."

Optional additions that the v2 code supports but we do not use yet: direction (telemetry vs command) and a size bucket. We decided **not** to tell Jev the destination or trust boundary (that is exposure, not sensitivity, and belongs to policy and ERS).

### 5.3 How the gateway would learn the inputs (open design question)
- The handshake has no field for the session type (gap #11), so something must be added.
- **Option A, two-stage handshake:** an authenticated classical bootstrap channel, then the declaration inside it (bound to the transcript), then the decision, then a **fresh PQ exchange** before data if needed. Risks to state in the thesis: tampering and downgrade of the declaration (the bigger danger than eavesdropping); the PQ rekey must **not** derive its keys from the classical secret alone; the declaration metadata is exposed to a future quantum attacker.
- **Option B (Arwa's preference, "don't touch negotiation"):** at **device enrollment**, the device declares its types and fields once over a protected provisioning channel. Jev classifies them then. The gateway stores a profile per type and gives each an **ID**. At session start the device sends **only the ID** (one fixed-size field). Caveats: a plain hash of the declaration is dictionary-guessable (field lists come from a small vocabulary), so use a **random ID or an HMAC** with a device-gateway secret; the ID must be **MAC-bound to the handshake** so it cannot be swapped to force Classical; a per-session value avoids linkability; an unknown ID gives PQ; a hacked device can still lie about what it sends (that is the existing ERS `declaration_mismatch` channel's job). **Not yet prototyped.**
- **Deployment note:** a 9B model cannot run on the KR260. In every option Jev runs on a separate machine (or at enrollment time) and the gateway only holds the saved profiles.

---

## 6. Implementation: files and what they do

Everything is in `/mnt/project-files/`. Standard-library Python except where noted.

| Path | What |
|---|---|
| `jev-risk/` | **Version 1** starter code (4 secrecy categories). `jev_client.py`, `risk.py` (ProfileStore, `decide`, RiskComponent: start_session, switch_data_type, profile_pending, on_policy_change), `demo.py` (lifecycle demo), `evaluate.py`, `labels.csv` (4 rows), `policy.json`, `README.md`, `install_qwen_from_drive.ps1`, `open_jev_colab.ipynb` (untested). Still useful for the session-lifecycle logic in `risk.py`. |
| `jev-risk-v2/` | **Current version.** `questions.py` (question set v2.1, the level table, the sentence builder, `sanitize()`), `decision.py` (rules), `jev_adapter.py` (asks the Open-Jev server, writes `answers.json` and `raw_answers.json`), `evaluate.py` (scores `labels.csv`, `--sweep`, `--mock`), `labels.csv` (49 rows), `compare_sessions.py` (compare against the human-labelled session types), `HANDOFF.md` (the other Claude's detailed handoff), `README.md`. |
| `jev-risk-v2/session_types/` | `medical_catalogue.json` (the team's 32 types), `label_session_types.md` (blank) and `label_session_types_filled.md` (Arwa's labels), `session_types_for_jev.csv`, `claude_code_prompt_old_method.md` (prompt for computing the old engine's decisions). |
| `jev-risk.zip`, `jev-risk-v2.zip` | Zips of the folders. |
| `jev-onboarding/JEV_ONBOARDING.md` | This file. |

**Run order on the PC** (Open-Jev server running in another window; the venv is `C:\thesis\Open-Jev\.venv`):
```
cd C:\thesis\jev-risk-v2
C:\thesis\Open-Jev\.venv\Scripts\Activate.ps1
$env:JEV_URL="http://127.0.0.1:8791/v1/systemone"
python decision.py                          # rule self-test, no model
python jev_adapter.py                       # all 49 rows, about 1 minute
python evaluate.py --cache answers.json     # scoring
python evaluate.py --cache answers.json --sweep   # sensitivity to Z and thresholds
```
For the session-type comparison: `python compare_sessions.py --prepare`, `python jev_adapter.py session_types\session_labels.csv`, `python compare_sessions.py --cache answers.json --old <old_decisions.csv>`.

**Question set v2.1 (sent to the model).** `data_kind` is a choice question with 8 candidates, "What kind of data is this device sending?":

| Candidate | Description given to the model | Level (policy, never sent) |
|---|---|---|
| device and facility status | heartbeats, pings, battery level, uptime, link status, time sync, room temperature | 0 |
| device settings and software | settings, firmware, software updates, error logs, self-tests, calibration, schedules | 1 |
| statistics without individuals | counts, averages, totals, usage reports; no record about one person | 1 |
| staff and access records | staff names or IDs, badge and door events, logins, staff schedules | 2 |
| billing and administration | billing, insurance, appointments, check-in, patient contact details | 2 |
| patient measurements and treatment | vital signs, ECG, SpO2, glucose, alarms about a patient, drug doses, pump or ventilator data about a patient | 3 |
| patient records, images, audio, video | diagnoses, lab results, medical notes, scans, X-rays, camera or microphone feeds of patients | 3 |
| patient identity or location | patient name, patient ID, medical record number, where a patient is | 3 |

Six noul (yes/no) questions, each worded as a **question**: `about_patient_health` (describes a patient's body, condition, tests or treatment), `identifiable` (patient name, ID or MRN), `linkable` (bed, room, wristband or tag ID, or device serial that could be matched to one patient), `individual_level` (about one specific person, not a group), `free_form` (free text, images, audio or video), `lifelong_sensitive` (genetic, biometric, mental health, HIV, reproductive).

**Policy (kept out of the model):** years a level must stay secret `[0, 5, 20, 50]`; Z (years until a cryptographically relevant quantum computer) = **15**, an assumption; margin = **5** (Mosca's migration time Y). PQ if X + Y > Z, equivalently X > Z - margin = 10 years.

**Rules (`decision.py`, v2.1).** All can only move toward PQ.
- **R1:** no saved answer gives PQ.
- **R3 (Mosca):** sum the candidate probabilities per level and renormalise. PQ if the probability that the data needs more than Z - margin years is **>= 0.5**.
- **R4':** `about_patient_health >= 0.7` AND max(identifiable, linkable, individual_level) >= 0.7 gives PQ.
- **R5:** `free_form >= 0.7` gives at least level 2.
- **R6:** `lifelong_sensitive >= 0.7` gives level 3.
- **R7:** the data kind says low level but `about_patient_health >= 0.7` (inconsistent answers) gives PQ.
- Labels like "aggregated" or "pseudonymised" are **never** allowed to lower a decision.

---

## 7. Experiments, in order

### 7.1 Version 0: abstract Score question (failed)
Secrecy was a 4-level **Score** ("for how long would this data harm someone if read by an outsider?") and impact another Score; state sent as JSON. On the real model the answers were **near uniform** (about 25% per level, confidence 0.0), so every row hit the "model unsure" rule and went to PQ. Impact was also wrong (device_config at the worst level, 0.55).

### 7.2 Version 1: literal 4-category Choice (worked on 4 rows)
Secrecy became a **Choice** of four literal categories in secrecy order and the state became a plain-English sentence. Result on 4 rows: **4/4 correct**, confidence 0.62 to 0.80. A bug on the way: Open-Jev rejected `options` and wanted `criteria` (HTTP 422). The impact Score stayed unreliable.

### 7.3 Version 2: 8 candidates plus 6 yes/no questions (from the other Claude's handoff)
The other Claude (with the thesis repo context) wrote `questions.py`, `decision.py`, `evaluate.py` and 49 labels. We added `jev_adapter.py`. First real run: **38/49 correct, 0 false-Classical, 11 false-PQ**. The 11 were all device or facility rows. Reasons: the rule "confidence below 0.5 gives PQ" fired when the model's mass was split between two low-level candidates, and the "highest level with >= 20% probability" rule let small shares on patient candidates push device data to PQ.

### 7.4 Version 2.1: rule change and noul rewording
- **Rule change:** R2 and the 20%-tail rule were replaced by one rule (R3 above). **Re-scoring the same cached answers gave 45/49**, with 0 false-Classical.
- **Noul wording:** `identifiable` scored 0.02 to 0.04 even when `patient_id` was present (the old v1 wording got 0.98). Open-Jev appends "Is the answer to this question yes?", so we rewrote all six as questions. Re-run: `identifiable` now matches the field list on **49/49** rows, and the backup rules (R4', R5, R6) fire on 13 rows, all of them labelled PQ and on no Classical row.
- **Final on 49 rows: 45/49, 0 false-Classical, 4 false-PQ.** The 4: `rtls_reader asset_location`, `nurse_call_station call_event` (bed number), `bed_sensor occupancy_event`, `camera video_stream` in a parking lot. All four involve a room, bed or camera pulling the model toward "patient". Whether the *labels* are right for these is a policy question.
- **Sensitivity (on the first v2 answers):** with Z = 30 and margin 5 the result got worse, with 4 false-Classical rows. The labels assume Z = 15, so a different timeline needs different labels, not just a different rule setting.

### 7.5 Session-type test set (prepared, not yet run)
Arwa labelled the 32 types in `medical_catalogue.json` blind to the registry: **17 PQ, 12 Classical, 3 Unsure** (patient-location, infection-contact-proximity, consent-preference-update). The device, fields and department for each type are **Claude's draft** (the catalogue has none), and the fields include `patient_id` wherever the registry said identifiers are present. `compare_sessions.py` is tested only against a random mock server. **The run on the real model and the old method's decisions are both still to do.**

---

## 8. How Jev is meant to replace the old DSS model

**Options (undecided):**
1. **Replace** the registry: Jev's result becomes the t=0 PQ floor (the same path as `dss_pq_required_floor`); ERS can still escalate Classical to PQ mid-session. Jev must never cause a downgrade.
2. **Feed** the registry: Jev outputs the horizon, reversibility and aggregation triple that the existing formula consumes.
3. **Hybrid (our recommendation):** the registry first (as golden override and fallback), Jev **only for unknown types** and as a disagreement checker on the registry, and PQ if neither has an answer.

**Where Jev earns its place:** only through **generalisation to unseen data types** (a new device, field set or department with no registry row). If the hospital's data types were a small fixed set, a reviewed registry would be simpler, exact, instant and auditable, and would probably match or beat Jev. The thesis must state this explicitly.

**Integration work that remains:** map the rule outcome onto `risk_evaluate_ex()` / the DSS floor; use `risk_redeclare_session_type()` for mid-session escalation; keep Jev out of the handshake path; add the protocol field (gap #11); update `RISK_SYSTEM.md` (its own rule: every risk change needs a changelog entry in section 13).

**Do not mix up:** integrity and safety questions do **not** belong in the KEM decision. HNDL is a confidentiality attack. Integrity attacks on a pump need a quantum computer *online*, so integrity should drive the signature choice (ML-DSA) or an ERS weight. Also, fail-closed to PQ must never block life-critical traffic.

---

## 9. Concerns about performance testing and the comparison

Please read these as the main risks to the thesis, not as footnotes.

**9.1 Circular or weak ground truth**
- The 49 labels in `labels.csv` were **written by Claude from its reading of the policy and never reviewed by a human**. Using them as truth is circular. Have a clinician or the professor review at least: the patient_id ping, bed_sensor, nurse_call_station, the parking-lot camera, badge_reader, staff location, billing_terminal, appointment_kiosk, audit_log_upload, glucose-by-serial and free_text_message.
- The 32-type labels are human, which is better. They should still be done by **two people independently** and agreement measured (for example Cohen's kappa). Where they disagree is a policy question, and the thesis should say so.
- **The catalogue itself is "PROPOSED, not reviewed by a data owner".** So the old method's side is not a trusted answer key either.
- **Unsure rows** (3 of 32) are left out of the scores. They are also where the methods differ most, so report them separately.

**9.2 Overfitting to our own test set**
- We changed the rules (R2/R3) **after seeing the model's answers on the same 49 rows**. The 45/49 is therefore optimistic. We need a **tuning set and a separate held-out set**; run `--sweep` on the tuning set only and report only the held-out result.
- The thresholds (0.5, 0.7, 0.2) are **uncalibrated**. A 9B model's probabilities are not calibrated probabilities.

**9.3 The test is easier than it looks**
- Most PQ rows contain `patient_id` in their fields, so the test partly measures "does Jev notice a patient ID". The hard cases are rows **without** an explicit identifier, ambiguous names, and the policy-dependent rows.
- Field names in the test are clean. Real devices use vendor names (`x1`, `PID_3`, abbreviations, other languages). We have **not tested robustness** to renamed fields, synonyms, typos or obfuscation.

**9.4 Fairness of the comparison with the old model**
- The old registry was written **for exactly these session types**, so it has a home advantage. If the human key is copied from it, it scores 100% automatically. That is why the 32 types were labelled blind.
- **Which old threshold?** 25 (shipped configs) or 40 (code default) give different answers. Report both.
- The old method's decisions must be computed with the **engine's real code** (the prompt in `session_types/claude_code_prompt_old_method.md` does this), with ERS at 0 and no history, so DSS is compared on its own. It is a different quantity from the full CRS decision.
- The catalogue disagrees with our other labels in places: `firmware-update` is 87.5 (PQ) in the registry but Classical in our labels; `physiological-alarm` is 40.0 (Classical) in the registry but PQ in `labels.csv` and in Arwa's session labels. A source of truth must be chosen.
- Two systems answer different questions. The old model gives a **score** for a known type; Jev gives a **classification** for any type. Compare **decisions**, not scores.
- **The experiment that gives a meaningful comparison:** hide some types from the registry (leave-one-out) and compare how each approach handles them: registry plus "unknown means PQ", registry plus "unknown means Classical", and Jev for unknowns. Without this the comparison only shows whether Jev can copy the registry.

**9.5 Statistics**
- With 32 rows, one error moves the score by about 3%; with 29 scored rows, about 3.4%. Report **counts and confidence intervals**, not just a percentage.
- Report the two kinds of error **separately**: false-Classical (patient data left exposed, the costly one) and false-PQ (wasted PQ capacity). Also report the **share of data sent to PQ** (capacity), the confusion matrix, and the sensitivity to Z (10 to 30) and the margin.

**9.6 Reliability of the model itself (not yet measured)**
- **Run-to-run and wording sensitivity:** does a different department, field order or capitalisation change the answer? We did not test.
- **Model and question-set versioning:** any change to the questions or the model invalidates saved answers. The cache key must include the device, session type, sorted fields, department, size bucket, `QUESTION_SET_VERSION` and the model version.
- **Calibration:** are 90% answers right 90% of the time? Unknown.
- **Prompt injection and spoofing:** names come from devices. Sanitise and prefer an admin-held registry or the enrollment flow. A device that under-declares is the ERS channel's job.

**9.7 Deployment and cost**
- The 9B model needs a GPU machine (about 1 s per profile), so it cannot sit on the KR260. The thesis needs a clear statement of where Jev runs and what happens when it is down (fail closed to PQ).
- PQ capacity exhaustion if Jev (or the fallback) sends too much to PQ.
- Cloud privacy if the hosted Jev were used: the field names and device types would leave the hospital. A local model avoids this.

**9.8 Other**
- **Mosca naming:** the inequality is X + Y > Z. Our rule equals it only if the margin is Y (migration time). Z = 15 is an assumption; expect the professor to ask for a sweep. A claim to verify before citing: NIST's draft transition plan (IR 8547) as recalled deprecates classical key establishment around 2030 and disallows it around 2035. **We did not check this.**
- **"PQ" should probably mean hybrid** X25519 + ML-KEM-768. Confirm what the gateway's PQ mode is, because a committee may object to pure PQ.

---

## 10. Suggested test plan (what we would do next)

1. Run Jev on the 32 types and record raw answers (keep `answers.json` and `raw_answers.json` for the appendix).
2. Compute the old decisions at threshold 25 and 40 with the real engine code, blind to the labels.
3. Report: human label vs old method vs Jev, with both error types, the Unsure rows separately, and the kind-agreement check.
4. Add **hard cases**: no explicit identifiers, vendor-style field names, synonyms, other-language names, typos, misleading names.
5. **Hide-from-registry (leave-one-out)** experiment as in 9.4.
6. **Ablations:** without the yes/no questions; with the old 4-category question; without the backup rules R4' to R7.
7. **Repeatability:** repeat runs, and vary department and field order.
8. **Tuning/held-out split**, then a Z sweep (10 to 30) and margin sweep.
9. Two human labellers, with agreement reported.
10. Prototype the enrollment-ID flow (5.3, option B) and the integration with `risk_evaluate_ex()`.

---

## 11. Open questions

- **Why did the previous risk method fail?** Not known. It determines what Jev must do better.
- **Which Z and margin?** The team has not confirmed 15 and 5.
- **Replace, feed or hybrid?** Decide with the professor.
- **How does the gateway learn the session type?** Option A or B (section 5.3), plus the protocol field.
- **Are the 3 Unsure types PQ or Classical?** And firmware updates, physiological alarms, asset tags, bed sensors, nurse call and parking-lot cameras.
- **What does "PQ" mean in the gateway?** Hybrid or pure ML-KEM.
- **Where does Jev run in the deployment?** And what is the availability story?
- **Integrity-driven choices (ML-DSA)** and life-critical traffic: out of scope for Jev's confidentiality decision, but the thesis should say so.
- **API key and hosted Jev:** sign-ups were paused; irrelevant while we use Open-Jev.

---

## 12. What is verified and what is not

**Verified (run on the real model on the thesis PC):** the Open-Jev-9B server runs on the RTX 3090 at about 1 s per profile; the v1 and v2 pipelines run end to end; 45/49 on the 49-row set with 0 false-Classical (but see 9.1 and 9.2); the noul rewording fixed `identifiable` (49/49 agreement with the field list); `decision.py` self-tests pass.

**Tested only against mocks (Open-Jev's own request and response code, random answers):** `compare_sessions.py`, the session-types pipeline, and the v1 mock server.

**Not done:** the run on the 32 session types; the old method's decisions; any held-out evaluation; robustness, repeatability and calibration tests; the enrollment-ID prototype; any integration with the C engine; the Colab notebook and the USB rescue script (both untested and probably unnecessary now).

**Do not assume:**
- that the 49 labels are correct or that the thresholds are tuned;
- that the registry values or the 17 session types are ground truth;
- that Open-Jev's API matches the hosted Jev's in every detail (we found `criteria` vs `options`);
- that any rule or label may lower a PQ decision to Classical. They must not;
- that policy (years, Z, margin, thresholds, the level table) may appear in text sent to the model.

---

## 13. Glossary

- **PQ:** post-quantum (ML-KEM-768 for key exchange, ML-DSA for signatures). **Classical:** X25519 / Ed25519.
- **HNDL:** harvest now, decrypt later.
- **Mosca's inequality:** PQ is needed if X + Y > Z (X = years the data must stay secret, Y = years to migrate, Z = years until a quantum computer).
- **DSS / ERS / CRS:** data-sensitivity score / environmental score / combined risk score in the existing engine.
- **Rekey:** renegotiate the session keys, here to upgrade a Classical session to PQ.
- **Noul:** Jev's yes/no question type (the probability of yes).
- **Fail closed:** when unsure or missing an answer, choose PQ.
- **LoRA:** a small trained add-on to a language model.
- **False-Classical / false-PQ:** a session that should be PQ got Classical (dangerous) / a session that could be Classical got PQ (costs capacity).

## 14. Working with Arwa

Short, plain wording; step-by-step commands for Windows PowerShell; screenshots are how results come back, and any secrets seen in screenshots should be flagged. Ask before big design changes. For the thesis, keep a record of exact model versions, question-set versions and raw answers.
