# docs/

**Start with `HANDBOOK.md`**: the whole system end to end (negotiation, sessions, streams, risk, JEV, hardware, running, testing, evaluation) with links to everything below.

## Risk (the hybrid model: the registry and rho decide, JEV labels "undefined" streams)
| Start here | |
|---|---|
| `risk_v2/STATE.md` | current state, last test run, what is waiting for whom |
| `risk_v2/GATEWAY_INTEGRATION.md` | how the gateway / server use the engine end to end, CLI, the "undefined" signal, tests |
| `risk_v2/ONBOARDING_RISK_MODEL.md` | the model explained from zero (rho, tiers, registry, manifests, wire) |
| `risk_v2/RESULTS.md` | real Open-Jev-9B evaluation (E1-E8) |

| Reference | |
|---|---|
| `risk_v2/REQUIREMENTS.md`, `risk_v2/STATUS.md` | requirement IDs and the tracker (`tools/risk_v2/status_check.sh` keeps them in step with the tests) |
| `risk_v2/DECISIONS.md` | every decision, who made it, what is still open |
| `risk_v2/PROTOCOL_5A.md`, `PROTOCOL_PROPOSAL.md`, `NEGOTIATION_PROTOCOL_OVERVIEW.md` | wire format and handshake |
| `risk_v2/PHASE_7_PROPOSAL.md` | unknown types and JEV enrolment (with the 2026-11-02 changes noted at the top) |
| `risk_v2/S4_ATTACK_TREE.md`, `CONFORMANCE_REPORT.md` | threat analysis, conformance |
| `risk_v2/phase-reports/` | phase-by-phase record (historical), WP1 baseline, WP2 label disagreements |
| `risk_v2/design/` | the JEV onboarding (how the labeller works and was evaluated) |
| `risk_v2/archive/` | the first JEV prototype (`jev-risk-v2-prototype/`) and the blank labelling template |
| `risk_v1_archive/` | the retired v1 engine, its docs, demos and calibration study (not built) |

JEV tooling and its data (answer key, test sets, results CSVs) live with the code in `tools/risk_v2/jev/`.

## Hardware, crypto and protocol
`BOARD_BRINGUP.md`, `board_reload.md`, `stage2_bringup_plan.md`, `esp32_pq_bringup.md` (bring-up);
`aes_gcm_*.md`, `hal_audit.md`, `kdf_pk_binding.md`, `gateway_mode_negotiation.md` (design notes);
`aes_gcm_*results*.txt`, `libsodium_hw_aes_check.txt`, `vectors.txt`, `hw_runs/` (measured runs, kept as evidence).

## Other
`archive/CHANGES_PLAN.md`: the August certificate / protocol planning notes (done; kept for history).
