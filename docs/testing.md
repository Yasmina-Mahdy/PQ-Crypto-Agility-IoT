# Testing and evaluation

## Testing: what exists, what was run

| Suite | Command | Last result |
|---|---|---|
| Risk library: unit + crypto-backed | `tools/risk/run_all_tests.sh` / `wsl_run_all.sh` | the only failures are the known `equipment-asset-scan` case (decision D-2, [architecture.md](architecture.md)); everything else passes |
| Phase 7 module e2e (real `enroll_type.py`, mock JEV) | part of the above | 10/10 |
| JEV tooling (Python) | `python3 -m unittest discover -s tools/risk/jev/tests` | 43 OK (1 skipped) |
| Tracker consistency | `tools/risk/status_check.sh` | PASS (111 IDs) |
| **Whole system, real binaries** | `make test-risk-e2e` (sections A–J: streams, JEV down/up, restart keeps enrolled types, named open of an enrolled type, wear both directions, `--now` + SIGHUP reload) | all passed (2026-11-19, WSL) |
| **Router, per-stream decisions** | `make test-router-streams` (4 devices on one router: Classical-only, known PQ, JEV-labelled PQ, and the firmware session code with the stream layer) | all passed (2026-11-19, WSL) |
| **Fleet simulation** | `make test-fleet` (8 devices, 2 servers, 60 s: no drop, every decision equals the Python oracle, PQ only on PQ hops); `make sim-fleet FLEET_ARGS="12 3 --duration 90 --seed 7 --jev mock"` writes `build/sim-fleet/decisions.csv` + `summary.txt` | passed (2026-11-19, WSL) |
| Synthetic demo data | `make test-synth` | passed |
| Label space grid (24 types x 3 curves x y x dates, vs oracle) | part of the risk library unit suite (`test_grid`); writes `risk/build/grid_sensitivity.csv` | 648/648 agree |
| Handshake + rogue peers | `make test-e2e` | all passed |
| Negotiation policy | `make test-gateway-negotiate` | all passed |
| Device over L2, PQ cases, router, load | `make test-l2-e2e test-l2-e2e-pq test-router-e2e test-router-load` | updated, **not run** (need wolfSSL) |
| Trust, enrolment, ESP32 port, HAL, Keccak | `make test-trust test-enroll test-esp32-port`, `hal/`, `hal/keccak/` | not re-run in this pass |
| On the board | `tools/run_hw_checks.sh`, `hal/keccak` board tests | see `docs/hw_runs/` |
| Layer-2 statistics and end-to-end E1-E8 (measurements, not pass/fail) | `make stats-l2 STATS=...` (`tools/l2stats/`, runbook `docs/L2_EVAL_RUNBOOK.md`) | KR260 23-24 Nov: `docs/hw_runs/2026-11-2*_e2e_*`, `docs/paper/l2_test_report.tex` |
| Fleet on the real gateway (E4, E8, scale; devices on a PC) | `tools/pc-fleet/fleet.py` | `docs/paper/l2_test_report.tex`, `docs/paper/l2_results_summary.tex` |
| Demo control panel | `python3 -m unittest discover tests` in `demo-ui/` | not re-run in this pass |

## Evaluation: what is measured, where results live

| Question | Experiment / tool | Result location |
|---|---|---|
| Does JEV + rho give the right mode for known types? | E1 (S1, 32 types), McNemar against registry v0 | `docs/risk/RESULTS.md`, `tools/risk/jev/results/E1_*` |
| Are JEV's labels close to the registry's? | E2 | `E2_*` |
| Can a device downgrade by lying in its declaration? | E3 (attack analysis) | `E3_attacks.csv`, `S4_ATTACK_TREE.md` |
| Stability under new types (churn) | E4 (S2; S3 still to be written by an independent person) | `E4_*` |
| Wording robustness | E5 (S5, 203 perturbations) | `E5_*` |
| Determinism | E6 | `E6_*` |
| Sensitivity to policy values | E7 | `E7_*` |
| Cost: CPU, bytes, latency | E8; `rv2_replay` (hospital trace); handshake `[TIMING]` lines | `E8_cost.csv`, `make -C risk tool-replay` |
| Hardware speed-up | `bench/`, `tools/bench_fpga_swap.c`, `hal/keccak/keccak_oqs_bench.c` | `docs/hw_runs/`, `docs/aes_gcm_*results*.txt` |
| End-to-end behaviour | `make test-risk-e2e` logs | `build/test-risk-e2e/*.log` |

Hygiene: tune only on S0; `freeze_hashes.py` before S1–S5; every CSV has a `.meta.json` with versions; mock output
is never a result.
