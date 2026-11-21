# PQ risk-module evaluation kit

This kit runs the paper's evaluation of the hybrid risk module (registry + rho, with JEV labelling unknown types)
with Claude Code, recording every run.

## Quick start

1. Unzip into the repository as `eval/kit/` (so this file is `eval/kit/README.md`). On WSL, keep the repo under `~/`, not `/mnt/c`.
2. Set up the machine: `bash eval/kit/setup/setup_wsl.sh` (Ubuntu / WSL2 Ubuntu; about 30-60 min, mostly compiling).
   Read `setup/NETWORK.md` to connect it to the JEV server on the Windows PC.
3. Check the kit: `python3 eval/kit/tests/test_kit.py` (10 tests on synthetic data; no repo needed).
4. Start Claude Code at the repository root and paste the part of `PROMPT.md` below its line.
5. Do the human gates when Claude Code asks (`templates/HUMAN_GATES.md`): settle the answer key with Arwa,
   get SX blind-labelled by two people, get S3 written, fill in the pre-registration thresholds, and start JEV.

## What is inside

| Path | What |
| --- | --- |
| `PROMPT.md` | The master prompt: ground rules, human gates, phases 0–8 |
| `EXPERIMENTS.md` | X1–X8 step by step, schemas, outputs, done-criteria; appendix AP1–AP5 |
| `setup/setup_wsl.sh` | One-shot, idempotent setup check and build for Ubuntu / WSL2: OS, repo location, CRLF, apt packages, OpenSSL, build, JEV `/health`, tests; log in `eval/setup.log` |
| `setup/NETWORK.md` | Connecting the gateway machine to the Windows JEV server: WSL mirrored networking, NAT, same LAN, SSH tunnel, cloud |
| `SOFTWARE_ONLY.md` | How to run everything without the KR260 or an ESP32, and what that cannot claim |
| `data/medical_catalogue_base32.json` | The original 32-type catalogue (reference copy) |
| `data/catalogue_v2/` | Expanded registry (76 types, all 24 cells), test metadata, device catalogue, SX unknown set (138), blind annotation sheet |
| `prereg/prereg_template.json` | Pre-registration sheet (hypotheses, systems, scoring) |
| `templates/` | `HUMAN_GATES.md`, `DEVIATIONS.md`, `STATUS.md`, `REPORT_TEMPLATE.md` |
| `tools/record_run.py` | Runs a command and records argv, git state + diff, input/output hashes, environment, logs, timing, mock status → `runs/` + `RUNLOG.md` |
| `tools/score_decisions.py` | False-Classical / PQ overuse with Wilson CIs, zero-error upper bounds, worst-of-3, per category, McNemar + Holm, error list |
| `tools/merge_annotations.py` | Two annotators → kappa per axis, weighted kappa, contested flags, gold cells |
| `tools/gen_fleet_scenario.py` | Fleet scenarios from the device catalogue at several churn rates, plus manifest commands |
| `tools/amortised_delay.py` | Enrolment latency × arrival rate → added delay per stream open, with bootstrap CI |
| `tools/delay_proxy.py` | TCP proxy that adds network delay (software stand-in for the board → GPU hop) |
| `tools/make_figures.py` | F1 cell mode map, F2 safety vs cost, F3 accuracy vs latency, F4 amortised delay |
| `tools/stats_lib.py` | Wilson, Clopper–Pearson, exact McNemar, Holm, Cohen's and weighted kappa, cluster bootstrap (no scipy) |
| `tools/build_catalogue.py`, `validate_catalogue.py` | Rebuild and check catalogue v2 |

Requirements: Python 3.9+, and matplotlib for figures only. The kit's tools use only the standard library.

## Caveats

- Labels in catalogue v2 and SX are **proposed**, not reviewed by the data owner. Results scored against them are
  provisional and are kept under `results/provisional/`.
- SX was written with knowledge of the catalogue. It measures coverage and robustness; S3 measures generalisation.
- Gold modes are never stored in the kit. They come from the repo's oracle under the frozen policy.
