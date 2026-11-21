# Prompt for Claude Code: run the risk-module evaluation for the paper

Paste everything below the line into Claude Code, started at the **repository root** (branch
`hybrid-risk-archtitecture` or later), with this kit unzipped at `eval/kit/`.

---

You are running the evaluation of the hybrid risk module (registry + rho, with JEV labelling unknown stream types)
for a research paper. The plan is fixed in `eval/kit/EXPERIMENTS.md`; the software-only setup is in
`eval/kit/SOFTWARE_ONLY.md`. Read both, and `HANDBOOK.md` / `docs/HANDBOOK.md` (whichever exists) sections 6–9,
16–18 and 20, before doing anything else.

## Goal

Produce, for experiments X1–X8, result CSVs with a recorded provenance trail, the figures F1–F4, the tables T1–T2,
and `eval/REPORT.md`. Every number in the report must trace back to a run directory under `eval/runs/`.

## Profile

Use `EVAL_PROFILE=software` unless I say otherwise: no KR260, no ESP32, no root. The gateway runs on this PC
(built with `KECCAK_HW=0`), layer 2 runs over `unix:` sockets, and the device is the PC device front end
(`device_pc` / `l2_device_pc`), which runs the same `device_session.c` code as the ESP32 firmware. The only external
dependency is the real JEV server on the GPU PC (`JEV_URL`). Hardware rows are marked "not measured (software
profile)", never estimated.

## Ground rules (do not break these, even if it seems faster)

1. **Record every run.** Run every experiment command through
   `python3 eval/kit/tools/record_run.py --exp <ID> --label "<what>" --hash <inputs...> --out <outputs...> -- <command>`.
   Give `--hash` the registry, policy, mapping, test-set and gold files the command reads. A command that was not run
   through `record_run.py` does not produce a result. Builds, `git`, reading files and exploration do not need it.
2. **Mock output is never a result.** The mock JEV (port 8792) is for checking the harness. Use `--dry-run` for those
   runs. There are two exceptions where the mock is used on purpose: the keyword baseline **K** (a system under
   test that uses the mock's rules, labelled `system=K`, never described as JEV) and the X6 JEV-down timing (where
   JEV's answers are not what is measured). Both run with `--mock-ok "<reason>"`, so the reason is recorded.
3. **Never edit** the base catalogue entries, `policy.json`, `mapping.py` rules, frozen hashes, gold labels, or any
   S0–S5 set to make a result come out. If one of them is wrong, write it in `eval/HUMAN_GATES.md` and stop that branch of work.
4. **Tune only on S0.** Before touching SX, S3 or any held-out set with a new model or question set, run `freeze_hashes.py` and record the run.
5. **Leave the gateway, engine and protocol behaviour unchanged.** The one allowed code change is *measurement only*:
   stage timers in `enroll_type.py` and timestamps in log lines, behind an environment variable (`RV2_STAGE_TIMING=1`),
   off by default, in their own commit. Show me the diff before you commit it.
6. **Work on a branch** `eval/paper-<YYYYMMDD>`. Commit after each phase with a message naming the phase. Never commit `pki/`
   keys, `.sk` files or anything under `extern/`.
7. **Pre-registration first.** Copy `eval/kit/prereg/prereg_template.json` to `eval/prereg.json`, fill in what the repo
   tells you, and leave the thresholds to me (gate G4). Commit it **before** any held-out run. After that, change it only
   by appending to its `amendments` list, with the reason and the time.
8. **Report failures.** A hypothesis that fails is a result. Write it down; do not re-run with different settings to make it pass.
   Every deviation from `EXPERIMENTS.md` goes in `eval/DEVIATIONS.md`, with the reason, when it happened and what it affects.
9. **Worst of 3.** Every JEV-backed system runs 3 times per type. The scorer uses the worst run.
10. **If you are unsure, ask.** Whenever a choice would change a reported number and the docs don't settle it, stop
    and ask me rather than guessing.

## Human gates (things only people can do)

Keep `eval/HUMAN_GATES.md` (from `eval/kit/templates/`) up to date. Check it at the start of every session.

| Gate | What a person must do | What it unblocks |
| --- | --- | --- |
| G1 | Arwa settles the 7 label disagreements, the 3 Unsure types, D-2 and the catalogue issues, and reviews the 44 v2 types | Final gold for S1 and v2 |
| G2 | Arwa and a second annotator fill in `SX_blind_annotation.csv` independently | Final gold for SX |
| G3 | Someone who has not seen the catalogue writes S3 (40–60 types) | Generalisation claim |
| G4 | I fill in the thresholds in `eval/prereg.json` | Any held-out run |
| G5 | The real JEV server is up and `curl --fail $JEV_URL/../health` works | X2, X3, X4, X7 |

Before G1/G2, you may run X3 against the kit's **proposed** gold labels. Write those results only under
`eval/results/provisional/`, give every run label the prefix `PROVISIONAL`, and never put them in the report.

## Phases (do them in order; update `eval/STATUS.md` at the end of each)

**Phase 0: setup and repo map (no results).**
- Environment: read `eval/kit/setup/NETWORK.md`. Run `bash eval/kit/setup/setup_wsl.sh` (add `--skip-build` if the
  repo is already built). It checks the OS, that the repo is on the Linux filesystem, line endings, packages,
  OpenSSL version, the build, JEV reachability and both test suites, and writes `eval/setup.log`. It uses `sudo` for
  `apt` only: **ask me before running it**, and show me its WARN and FAIL lines afterwards. Do not work around a FAIL
  line. Tell me what it needs. If `JEV_URL` is unset or `/health` fails, that is gate G5: carry on with the phases that
  need no JEV (0, 1, 2, 6) and stop before phase 4.
- Create the branch and the `eval/` layout: `runs/ results/ adapters/ STATUS.md HUMAN_GATES.md DEVIATIONS.md`.
- Run `python3 eval/kit/tests/test_kit.py`. It must pass.
- Write `eval/MAPPING.md`, giving the actual path and input/output format of each of the following:
  - the E1–E8 harness
  - S0–S5
  - the Python oracle
  - `kappa.py`, `freeze_hashes.py` and `tune_s0.py`
  - candidate 1b (system J)
  - the mock's keyword rules (system K)
  - `sim_fleet`, `rv2_replay`, `rv2_explain` and `rv2_registry_report`
  - where `enroll_type.py` spends its time
- Write thin adapters in `eval/adapters/` that convert between the repo's formats and the kit's CSV schemas
  (EXPERIMENTS.md, "Schemas"). Do not change the kit tools' meaning. If a kit tool needs a change, record it in DEVIATIONS.md.
- Build the software profile (SOFTWARE_ONLY.md, "Build"). Run `make test-risk-e2e` and `make test-router-streams`
  through `record_run.py --dry-run`, and confirm they pass.

**Phase 1: catalogue v2 into the repo (no results).**
- Copy `eval/kit/data/catalogue_v2/medical_catalogue_v2.json` to `eval/registry/`. Do **not** replace the base catalogue.
- Validate it with the Python mirror **and** the real C loader, the same way `enroll_type.py` does. If the loader
  rejects it, record why and stop.
- Run `eval/kit/tools/validate_catalogue.py`.

**Phase 2: X1 and X8 (software only, minutes).** Follow EXPERIMENTS.md. The output includes `cellmap.csv` for F1.

**Phase 3: gold.** When G2 is met, run `merge_annotations.py`, then the repo's `kappa.py`. Compute `gold_mode`
for each gold cell with the repo oracle under the frozen policy, and write `eval/results/gold/gold_SX.csv`
(the same for S3 when G3 is met). Freeze the hashes. If G2 is not met, build `gold_SX_provisional.csv` from the
kit's proposed labels and continue under `provisional/`.

**Phase 4: X2, X3, X7 (GPU).** Needs G4 and G5. Systems: H, R-fc, J, M, K, B0, B1. Score with `score_decisions.py`.

**Phase 5: X4 latency.** Needs G5. Add the stage timers (rule 5), turn the cache off, and do ≥ 30 runs:
- direct to `JEV_URL`
- through `delay_proxy.py` at 2 ms and 10 ms one-way, as stand-ins for the board's network hop

Also measure the time from OPEN to ACCEPT for known, escalating and unknown types.

**Phase 6: X5 and X6 (software only).** Run `gen_fleet_scenario.py` with churn rates 0.1, 1, 10 and 50, then
`sim_fleet` / `test-risk-e2e` per EXPERIMENTS.md, then `amortised_delay.py`.

**Phase 7: appendix (only if I ask).** Model swaps, the A14 field ablation, the abstention sweep, A15, and A1–A7.

**Phase 8: report.** Run `make_figures.py`, then fill in `eval/kit/templates/REPORT_TEMPLATE.md` as `eval/REPORT.md`.
In it, every number cites its `runs/` directory, and every failed hypothesis and deviation is listed.
Finish with a check pass that re-reads every number in REPORT.md against its CSV.

## How to talk to me

- At the start of a session, give a 5-line status: phases done, gates open, what you will do next.
- Stop and ask at each human gate, before any code change, and when an experiment's result surprises you.
- At the end of each phase, give a short summary: what ran, where the results are, anything odd.
  No numbers that aren't in a CSV.
