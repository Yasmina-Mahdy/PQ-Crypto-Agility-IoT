# docs/

Start with `HANDBOOK.md`: the whole system from negotiation to testing, with pointers to the rest.

## Risk
| File | What it covers |
|---|---|
| `risk/GATEWAY_INTEGRATION.md` | How the gateway and server use the risk engine, command line, tests |
| `risk/NEGOTIATION_PROTOCOL_OVERVIEW.md` | The handshake messages and what risk may and may not do |
| `risk/RESULTS.md` | The real-model (Open-Jev-9B) evaluation |
| `risk/REQUIREMENTS.md`, `risk/STATUS.md` | Requirement IDs and their status; `tools/risk/status_check.sh` checks them against the tests |
| `risk/S4_ATTACK_TREE.md` | Attacks on stream declaration |

## Hardware, crypto and protocol
- Bring-up: `BOARD_BRINGUP.md`, `board_reload.md`, `PYNQ_BUILD.md`, `esp32_pq_bringup.md`
- Design: `aes_gcm_dma_design.md`, `aes_gcm_rtl_investigation.md`, `DMA_IRQ.md`, `hw_queue.md`, `KECCAK_FASTPATH.md`, `PERCALL_OVERHEAD.md`, `POLL_WINDOW.md`, `kdf_pk_binding.md`, `gateway_mode_negotiation.md`
- Comparison and baseline: `pynq_z2_vs_kr260_datasheet.md`, `SW_BASELINE.md`, `CRYPTO_API_CONFORMANCE.md`
- Results: `aes_gcm_*results*.txt`, `libsodium_hw_aes_check.txt`, `vectors.txt`, and `hw_runs/` (measured board runs, kept as evidence)
- Paper sources: `paper/`
