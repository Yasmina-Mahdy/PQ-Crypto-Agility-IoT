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

## More detail

- `risk/`: gateway integration, negotiation overview, requirements and status, real-model results, attack tree.
- `hardware/`: board bring-up and reload, DMA and interrupts, the poll window, per-call overhead, the hardware queue, the software baseline, board comparison.
- `data/`: raw result files and test vectors.
- `hw_runs/`: measured board runs, kept as evidence.
- `paper/`: LaTeX sources for the paper.
