# docs/

One document per part of the system. Start with `architecture.md`.

| Document | What it explains |
|---|---|
| [architecture.md](architecture.md) | The system in one page, known limits, glossary |
| [protocol.md](protocol.md) | Handshake, mode negotiation, sessions, rekey, data streams, TCP and layer 2 |
| [gateway.md](gateway.md) | The gateway and server programs, and many devices and servers at once |
| [risk.md](risk.md) | The risk engine, JEV labelling, and how risk drives negotiation |
| [trust.md](trust.md) | Certificates, the CA, enrolment |
| [crypto.md](crypto.md) | The crypto API, key derivation, and backend conformance |
| [hardware.md](hardware.md) | The FPGA accelerators, the HAL, the boards |
| [esp32.md](esp32.md) | Bringing up the ESP32 device |
| [build-and-run.md](build-and-run.md) | Building, running the demo, full setup guide, troubleshooting |
| [testing.md](testing.md) | The tests and the evaluation |
| [L2_EVAL_RUNBOOK.md](L2_EVAL_RUNBOOK.md) | Running the layer-2 / end-to-end evaluation on the KR260 (as run) and the PYNQ-Z2 port notes |
| [decisions.md](decisions.md) | Why each design decision was made, the evidence, and where it is in the code |

## More detail

- `risk/`: gateway integration, negotiation overview, requirements and status, real-model results, attack tree.
- `hardware/`: board bring-up and reload, DMA and interrupts, the poll window, per-call overhead, the hardware queue, the software baseline, board comparison.
- `data/`: raw result files and test vectors.
- `hw_runs/`: measured board runs, kept as evidence.
- `paper/`: LaTeX sources for the paper (evaluation, test report, results summary).

## Commit hashes in these documents

`main`'s history was rewritten on 2026-12-11 (cleanup and folder restructure), so the commit hashes quoted in these
documents and in `hw_runs/` (and the paths they name, such as `gateway.c` or `hal_keccak/`) are from the earlier
history. That history is kept at the tag `history-pre-rewrite` (and on `staging` and the older feature branches); `git show <hash>` works in a clone
that has fetched them.
