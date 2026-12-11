# docs/

Start with `HANDBOOK.md`: the whole system from negotiation to testing, with pointers to the rest.

## Risk
| File | What it covers |
|---|---|
| `risk_v2/GATEWAY_INTEGRATION.md` | How the gateway and server use the risk engine, command line, tests |
| `risk_v2/NEGOTIATION_PROTOCOL_OVERVIEW.md` | The handshake messages and what risk may and may not do |
| `risk_v2/RESULTS.md` | The real-model (Open-Jev-9B) evaluation |
| `risk_v2/REQUIREMENTS.md`, `risk_v2/STATUS.md` | Requirement IDs and their status; `tools/risk_v2/status_check.sh` checks them against the tests |
| `risk_v2/S4_ATTACK_TREE.md` | Attacks on stream declaration |

## Hardware, crypto and protocol
- Bring-up: `BOARD_BRINGUP.md`, `board_reload.md`, `PYNQ_BUILD.md`, `esp32_pq_bringup.md`
- Design: `aes_gcm_dma_design.md`, `aes_gcm_rtl_investigation.md`, `DMA_IRQ.md`, `hw_queue.md`, `KECCAK_FASTPATH.md`, `PERCALL_OVERHEAD.md`, `POLL_WINDOW.md`, `kdf_pk_binding.md`, `gateway_mode_negotiation.md`
- Comparison and baseline: `pynq_z2_vs_kr260_datasheet.md`, `SW_BASELINE.md`, `CRYPTO_API_CONFORMANCE.md`
- Results: `aes_gcm_*results*.txt`, `libsodium_hw_aes_check.txt`, `vectors.txt`, and `hw_runs/` (measured board runs, kept as evidence)
- Paper sources: `paper/`
