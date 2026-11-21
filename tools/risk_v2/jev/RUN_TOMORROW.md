# Running the real JEV evaluation (step by step, PowerShell)

Everything below was built and tested against a **MOCK** server (a keyword fake, not the model). No result file in `results_mock/` is a Jev result and none may be reported.
Real runs write to `results/`. Real runs refuse to start until the thresholds and mapping are frozen (step 3).

Rule: JEV classifies the data; the registry and rho decide the mode.

## 0. Before you start the model
The GPU is shared with the other project. Start the Jev server only when that project has finished or paused; the server holds the model in GPU memory until you stop it.
Check free memory first: `nvidia-smi` (the 9B model needs the card mostly to itself). If memory is short, stop here; nothing else in this file needs the GPU.

## 1. Start the Open-Jev server (terminal 1, leave it running)
```powershell
cd C:\thesis_JEV\Open-Jev
.\.venv\Scripts\Activate.ps1
dir models                       # find the 9B folder name
python -m jev.server --checkpoint models\Open-Jev-9B\package\checkpoint --device cuda:0 --max-length 4096 --batch-size 1 --no-prefix-cache
```
(The checkpoint folder name above is from the README pattern; use the one `dir models` shows.) In a second terminal check it is up:
```powershell
curl.exe --fail http://127.0.0.1:8791/health
```
When you are done with the model, press Ctrl+C in terminal 1 to free the GPU.

## 2. Tune on S0 only (terminal 2)
```powershell
cd C:\Users\admin\Desktop\PQ-Crypto-Agility-IoT\tools\risk_v2\jev
python tune_s0.py --source live
```
It asks the 49 S0 rows once (raw answers are cached under `results\jev_cache`), then prints false-Classical / false-PQ for each threshold pair for candidates 1 and 1b. Choose thresholds with Arwa. If you change `decision.py` or `mapping.py`, do it now, then re-run this command to confirm. **Do not look at S1-S5 results before this step is finished.**

## 3. Freeze
```powershell
python freeze_hashes.py
```
This writes `frozen.json` with the SHA-256 of the question set, rules, mapping, answer key, S1/S2/S5 files, `registry_v0.json` and `policy.json`. Keep the output for the thesis. If any frozen file changes later, the experiments refuse to run.

## 4. Run the experiments in this order
```powershell
python experiments\e1_known.py --source live
python experiments\e2_labels.py --source live
python experiments\e6_determinism.py --source live          # calls the model 10 times per row, about 320 calls
python experiments\e5_wording.py --source live              # about 200 calls
python experiments\e7_sensitivity.py --source live
python experiments\e4_churn.py --source live
python experiments\e8_cost.py --source live
python experiments\e3_attacks.py                            # written analysis, no model
```
Each writes `results\E?_*.csv` and a `.meta.json` with model, question-set, policy, registry and mapping versions. After a model update, run E6 again with `--previous results\E6_answers_<old model>.json`.
About 650 model calls in total at roughly one second each.

## 5. S3 (needs a person)
S3 must be written by someone who has not seen the catalogue (Claude must not write it). Fill `sets\s3_template.csv` (see `sets\S3_README.md`), have two people fill `labeller_a` / `labeller_b` independently, save as `sets\s3_filled.csv`, then:
```powershell
python kappa.py sets\s3_filled.csv
python freeze_hashes.py        # S3 is a new input: record it, then re-run E2 and E4 (they pick up s3_filled.csv)
python experiments\e2_labels.py --source live
python experiments\e4_churn.py --source live
```

## 6. Enrol a made-up type end to end with the real model (the Phase 3 "done" check)
```powershell
python enroll_type.py --registry ..\..\..\risk_v2\config\registry\registry_v0.json --out $env:TEMP\registry_test.json `
  --device bedside_monitor --type oxygen-saturation-trend --fields spo2,heart_rate,patient_id --department ICU `
  --data-class numeric --device-class bedside-monitor --raw-dir $env:TEMP\raw
```
Then check `$env:TEMP\registry_test.json` loads with the v2 loader in WSL (`rv2_registry_report`). Add `--h-strict` to see the comparison mode.

## 7. Run the C and Python tests again in WSL (no GPU needed)
```powershell
wsl -d Ubuntu -- bash -lc "cd ~/rv2base && sh tools/risk_v2/run_all_tests.sh"
python -m unittest discover -s tests -v
```
(`~/rv2base` is the LF copy this work was tested in; to refresh it, run the sync script described in `docs/risk_v2/phase-reports/OVERNIGHT_REPORT.md`.)

## What needs Arwa's decision (nothing here was decided for her)
- The 7 label disagreements (`docs/risk_v2/phase-reports/WP2_DISAGREEMENTS.md`), then a decisions file for `make_registry_v1.py`.
- Final labels for the 3 Unsure types, or keep them Unsure.
- What "PQ" means: pure ML-KEM-768 or hybrid X25519 + ML-KEM-768.
- Approve or reject Phase 7 (`docs/risk_v2/PHASE_7_PROPOSAL.md`, section 8).
