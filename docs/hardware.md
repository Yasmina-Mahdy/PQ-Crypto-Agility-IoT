# Hardware: FPGA accelerators and boards

## Hardware: KR260 FPGA (AES-GCM, Keccak) and ESP32 devices

**AES-GCM accelerator** (`hal/`): three backends behind one HAL: software (OpenSSL EVP in the baseline builds, libsodium
only without OpenSSL), FPGA **AXI-Lite**, and FPGA
**DMA** (for larger records; the measured threshold is in `hal.c`). Every call falls back to software if the
hardware is missing, fails, or is detached. The hardware is attached only after a known-answer self-test against
the software result (`hal_aes_gcm_hw_probe`).

**Keccak accelerator** (`hal/keccak/`): SHA-3/SHAKE for ML-KEM and ML-DSA, installed into liboqs at gateway start
(`USE_KECCAK_HW`, on by default; `make KECCAK_HW=0` builds software only). Software fallback with automatic retry.
The handshake timing line reports the backend used (`keccak backend=FPGA|software`).

**One FPGA, two designs** (`hal/fpga_personality.h`): the AES-GCM and Keccak bitstreams cannot be loaded at the
same time. Policy: AES-GCM is the default; while PQ handshakes or rekeys are pending (`fpga_pq_begin`), switch to
Keccak; switch back after a `grace` period; keep at least a `dwell` time between switches. Loader:
`scripts/fpga_swap.sh aes|keccak`; state file `hal/fpga_state.h`.

**Combined bitstream** (`PQ_BOARD=pynqz2` or `kr260_combined`, state `combined`): both engines are in the PL at once, so the gateway attaches both and does not switch;
`--fpga-swap` is refused on a combined board.
AES-GCM records go to the hardware **by default** here (Keccak always did); `--aes-sw` keeps them in software for "FPGA off" runs, `--aes-hw`
still forces the hardware on (any design). No state file, a single design or a non-combined preset: software unless `--aes-hw`, as before.
The gateway prints one start-up line with the choice and why, e.g.
`AES-GCM backend: hardware (default with the combined design: state file "combined", preset kr260_combined; --aes-sw turns it off)`.
At exit (also on SIGTERM / Ctrl-C) it prints the crypto-path statistics, the same box as the console's `/stats`: AES FPGA vs software
calls and why software (below cut-off, busy, lock held elsewhere, failed), the same for Keccak, both queues, `mp_fallbacks` and the
lifetime-lock owner line.

**Board bring-up:** `docs/hardware/BOARD_BRINGUP.md` (AES-GCM, two stages: AXI-Lite then DMA), `hal/keccak/QUICKSTART.md`
and `KECCAK_BRINGUP.md`, `docs/hardware/board_reload.md`. Evidence: `docs/hw_runs/` (raw logs, see its `README.md` and
`MANIFEST.txt`), `docs/aes_gcm_*results*.txt`.

**ESP32 devices:** `esp32/` (ESP-IDF; `device_session.c` + `crypto_api_wolf.c` + minimal wolfCrypt; secure boot
profiles); PQ KEM/SIG builds with `DEVICE_PQ_KEM` / `DEVICE_PQ_SIG`. Bring-up and gateway commands:
[esp32.md](esp32.md). PC stand-in for a device: `tools/l2_device_pc.c`. The firmware's stream layer (WIRE-6) is
off by default (menuconfig `L2_STREAMS`): without it a device is decided from its manifest ([risk.md](risk.md)), with it each stream is
decided when it opens ([protocol.md](protocol.md)). Verified on a PC, not yet on an ESP32 ([architecture.md](architecture.md)).
