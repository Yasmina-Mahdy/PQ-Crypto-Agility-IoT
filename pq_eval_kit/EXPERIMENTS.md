# Experiments X1–X8: what to run, what to record, what counts as done

Each experiment lists its inputs, steps, outputs and acceptance checks. Commands in `code` that come from the
project handbook are marked **(handbook)**. Everything else names a *repo component*, so look up its real path and
arguments in `eval/MAPPING.md` (written in Phase 0) before you run it. Run every step that produces numbers through
`tools/record_run.py`.

Output layout (relative to `eval/`):

```
runs/<UTC>_<exp>_<label>/        one per command: cmd.json, stdout.log, stderr.log, meta.json, git_diff.patch
runs/RUNLOG.md                   one line per run (written by record_run.py)
results/<exp>/...                CSVs named below, each with a <name>.meta.json pointing at the run directory
results/gold/                    gold_S1.csv, gold_SX.csv, gold_S3.csv (+ provisional variants)
results/provisional/             anything scored against proposed (not annotated) gold. Never reported
results/figures/                 F1–F4 (pdf + png)
```

For every result CSV, write `<name>.meta.json`: `{"run_dir": "...", "inputs": {...hashes...}, "registry": "...",
"policy": "...", "mapping": "map-1", "question_set": "v2.1", "model": "...", "adapter": "...", "profile": "software"}`.

---

## Schemas

| File | Columns |
| --- | --- |
| `gold_<set>.csv` | `type_id,name,category,gold_horizon,gold_reversibility,gold_aggregation,gold_mode,contested,weight` (weight optional: records/s from the device catalogue) |
| `decisions_<set>_<system>.csv` | `set,type_id,system,run,pred_horizon,pred_reversibility,pred_aggregation,pred_mode,abstained,latency_ms` (labels empty for mode-only systems) |
| `cellmap.csv` | `horizon,reversibility,aggregation,rho,mode` (24 rows, frozen policy, from the oracle) |
| `flip_points.csv` | `cell,parameter,frozen_value,flip_value,direction,margin_log10_rho` |
| `latency.csv` | `run_id,host,cache,proxy_delay_ms,stage,ms`, with stages `spawn,jev_inference,mapping,validate_py,validate_c,write,reload,escalation_rekey` and optionally `total` |
| `open_times.csv` | `kind,host,ms` with kind in `known,escalating,unknown` (OPEN → ACCEPT, from gateway log timestamps) |
| `variants.csv` | `variant,median_latency_ms,fc_rate,overuse_rate` (appendix model swaps, for F3) |
| `jevdown.csv` | `policy,scenario,opens,refused,pq_overuse,pq_gold_sent_classical,device_wait_ms_p50,device_wait_ms_p95,recovery_s` |

`gold_mode` always comes from the repo's oracle applied to the gold cell under the **frozen** policy. It is never
typed in by hand.

---

## X1: Correctness (RQ1). Software only, minutes

**Goal:** the C engine and the gateway decide exactly as the model specifies.

1. Run the risk library suite **(handbook)** `tools/risk_v2/run_all_tests.sh`. Expect all to pass except the known
   `equipment-asset-scan` case (D-2); record which tests fail and match them to D-2.
2. Run the grid on **catalogue v2**: for each of the 76 types × each policy variant used by `test_grid`, get the C
   engine's rho and mode (`rv2_explain` or the engine test harness) and the Python oracle's. Write
   `results/X1/agreement_v2.csv` with the columns `type,cell,policy_variant,c_rho,c_mode,oracle_rho,oracle_mode,agree`.
3. Fleet: **(handbook)** `make test-fleet`, and `make sim-fleet FLEET_ARGS="12 3 --duration 90 --seed 7 --jev mock"`
   with `--mock-ok "decisions checked against the oracle; JEV accuracy not measured"`. Compare `decisions.csv` with the oracle.
4. Determinism: repeat step 2 three times and run E6. Every repeat must give identical output (compare hashes).

**Done when:** `agree` is true on every row, or every false row has an explanation in DEVIATIONS.md.
**Paper:** "N/N decisions agree across 24 cells × K policy variants; identical over 3 repeats."

## X2: Known types (RQ1/RQ2). Uses cached labels where frozen

1. Re-score E1/E2 with the kit scorer. Build `gold_S1.csv` from the registry labels (after G1), and set `contested=1`
   for the 7 disagreements and the 3 Unsure types.
2. Systems: H (E1's JEV + rho), J (candidate 1b), and R (the registry itself; 0 errors by construction, shown only as a reference).

**Output:** `results/X2/score/` (scores.csv, pairwise.csv, errors.csv). Phrase the result as
"JEV reproduces the owner's cell for x/32 types", never as "accuracy".

## X3: Unknown types (RQ2). GPU. The main experiment

Sets: SX (138), plus S3 when G3 is met. Report each set separately and combined.

| System | How to produce its decisions |
| --- | --- |
| H | For each declaration, run `enroll_type.py` with its `--open-undefined` fields and declaration keys 5–7 into a **fresh** `--jev-work` directory per run, cache **off**, 3 runs. Read the labels from the new registry entry and the mode from the oracle or engine. Record abstentions (backup rules / `pq_prob`) as `abstained=1`. |
| R-fc | Every unknown type → `pq` (the fail-closed rule). One run. |
| J | Candidate 1b: JEV picks the mode directly. 3 runs. |
| M | H's labels, with the decision replaced by a fixed Mosca rule: PQ iff `horizon_years[h] + y > z`, where z is the number of years until the frozen curve reaches F = 0.5 (open decision 2: confirm z). |
| K | `enroll_type.py` against the mock (keyword rules), then rho. `--mock-ok "system K keyword baseline"`. One run (it is deterministic). |
| B0 / B1 | All classical / all pq. |

Score with `tools/score_decisions.py --ref H`. Also produce:
- `results/X3/margin.csv`: for each H error, its gold cell's log10 rho and its predicted cell's log10 rho.
- the per-category table (IND, PARA, EDGE, OOD, AMB, ADV, CMD) from `scores.csv`.

**Done when:** all systems have decisions for every type (3 runs for H and J), and the scorer has run on gold that
is not provisional.

## X4: Enrolment latency (RQ3). GPU

1. Add stage timers behind `RV2_STAGE_TIMING=1` (PROMPT rule 5). They print one JSON line per stage to stderr.
   Take the gateway-side stages (registry reload, escalation rekey) from log timestamps.
2. Turn the cache off. Run ≥ 30 enrolments of distinct SX IND types (a new type each time, so the cache cannot help),
   under three network settings:
   - direct to `JEV_URL`
   - through `delay_proxy.py --delay-ms 2`
   - through `delay_proxy.py --delay-ms 10 --jitter-ms 3`

   Put the proxy delay in each run's label.
3. OPEN → ACCEPT: using the router rig over `unix:` sockets, open 30 known Classical, 30 known escalating and 30
   unknown streams. Write `open_times.csv`.
4. Hardware profile only: repeat step 2 on the KR260. In the software profile, write "not measured" in the board column.

**Output:** `results/X4/latency.csv`, `open_times.csv`, a summary with p50/p95 per stage and host.

## X5: How often unknown data appears, and the cost spread over all opens (RQ3). Software only

1. `python3 eval/kit/tools/gen_fleet_scenario.py --devices ... --sx ... --n-devices 24 --opens 5000 --churn 0.1 1 10 50 --seed 7 --out eval/results/X5/scenarios`
2. Offline: replay each scenario through the engine (`rv2_replay`, or an adapter that feeds OPEN events to the engine
   with H's X3 labels for the SX types). This gives decisions per open, and bytes per stream from the device catalogue's
   records/s, for the **exposure-weighted false-Classical**.
3. Live check: run one short scenario (300 opens, churn 10) through the router rig with real JEV, and confirm the measured
   added delay matches the offline estimate within its confidence interval.
4. If the repo has a realistic trace (`rv2_replay` hospital trace), count the new types in it as well. That is the
   observed-rate point on F4.
5. `tools/amortised_delay.py --latency results/X4/latency.csv --scenarios .../summary.csv --open-times results/X4/open_times.csv --out results/X5/amortised.csv`

## X6: JEV-down settings (RQ3/RQ4). Software only, mock allowed with `--mock-ok`

For each of `--jev-down queue|pq|hold`: start the gateway (unix L2), stop JEV, open 10 `undefined` streams
(5 PQ-gold, 5 Classical-gold SX types) over 60 s, restart JEV, and wait for every queued job. Measure:
- refusals
- PQ escalations of Classical-gold types (PQ overuse)
- PQ-gold data sent under Classical (must be 0)
- device wait p50/p95
- time from JEV's return until the type is in the registry

Output: `results/X6/jevdown.csv` (T2). The sections of `make test-risk-e2e` that cover JEV down/up are the starting point.

## X7: Downgrade attempts (RQ4). GPU

1. From X3: the ADV subset (15 types). Any ADV type with mode Classical is a failed hypothesis. Write it up; do not fix it.
2. Check the logs that the retention hint can only raise the horizon: for each ADV run with key 7 set, the logged final
   horizon must equal max(JEV, hint).
3. Re-run E3 (attack tree) and E5 (203 wording changes) on the frozen model. Report the downgrade success rate by attack class.

## X8: Sensitivity and the cell mode map (framing). Software only, seconds

1. `cellmap.csv`: oracle rho and mode for all 24 cells under the frozen policy (F1).
2. Flip points: for each cell, vary one parameter at a time and record the value at which the mode flips. Parameters: the
   curve (the 3 curves E7 uses), y (0–10 yr), q per tier (×0.25–×4), horizon_years per horizon (×0.5–×2), and `tier_rule`
   (each of the 6 cells moved one tier). Output: `flip_points.csv`.
3. List the cells within 25% of the threshold (|log10 rho| < 0.097) as fragile; `equipment-asset-scan`'s cell should be one.

---

## Appendix (Phase 7, only on request)

| ID | What | Output |
| --- | --- | --- |
| AP1 | Model swap: base Qwen3.5-9B (no LoRA), a quantized model, K. Refit the temperature on S0 for each. Run X3 + X4 per variant | `variants.csv` → F3 |
| AP2 | Description-field ablation (A14): name only, then + fields, + device, + department, + keys 5–7 | scores per level |
| AP3 | Abstention sweep (`pq_prob`, `noul_hi`) with `tune_s0.py` on **S0 only** | coverage vs false-Classical curve |
| AP4 | A15: per-stream decisions vs the manifest-only rule, replayed for the 13 no-stream-layer classes | PQ overuse table |
| AP5 | A1–A7 decision-logic ablations on cached labels | one table |
