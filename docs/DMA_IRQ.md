# Interrupt-driven DMA completion (W7) - what it is, how to enable it, what Sunday's board session needs

Status: implemented and tested on the PC against FAKE hardware only (`test_dma_irq`, `test_aes_dma_irq`, `test_keccak_irq`).
**Nothing here has run on a board.** It is OFF by default; polling is unchanged.

## How it works (hal/dma_irq.h, header only)
1. Before a job: drain a stale event from the UIO fd, write the 4-byte `1` (re-enable the interrupt in the kernel).
2. The engine sets **IOC_IrqEn** (DMACR bit 12) on the S2MM channel when it arms the DMA, then starts the job.
3. Wait: poll the status register for `DMA_IRQ_POLL_US_DEFAULT` = 50 us (named constant, `PQ_IRQ_POLL_US` overrides). Still not done:
   read the status once more, **then** `poll()` the UIO fd (no lost wakeup: a job that finished in between is seen by that read, or its
   pending interrupt wakes the `poll()` at once).
4. After an interrupt: `read()` the 4-byte count, write the 4-byte `1` again (**re-arm**; forgetting it loses the next interrupt),
   look at the status; the engine clears IOC in DMASR (write 1 to clear).
5. Timeout = 20 ms floor + 1 ms per KB of job (`PQ_IRQ_TIMEOUT_FLOOR_MS`; 1 MB/s assumed worst case, the engines do 100+ MB/s). On timeout the
   status is read once: done = a **missed interrupt** (counted, result correct); not done = hardware failure: AES returns
   `CRYPTO_ERR_BACKEND` (hal.c: software fallback + the re-probe backoff of commit 5612876), Keccak returns `KECCAK_E_TIMEOUT` (hal_keccak
   `hw_failed`: software fallback, consecutive-failure counter, `maybe_reenable`).

## Enabling (runtime environment options, like AES_GCM_DMA_CACHED / AES_GCM_REPROBE)
| option | effect |
|---|---|
| `AES_GCM_DMA_IRQ=1` | hal.c uses `hal_aes_gcm_dma_irq_encrypt/decrypt` for the DMA path if the AES UIO device exists (else it says so once and keeps polling) |
| `KECCAK_IRQ=1` | `keccak_hw_run/start` wait for the interrupt by default (no UIO device: polling, one line on stderr). `keccak_hw_run_irq/start_irq` force it per call |
| `AES_GCM_UIO=<name>`, `KECCAK_UIO=<name>` | UIO device name per engine (default: the board config's `aes_uio` / `keccak_uio`, both `"aes_dma"` / `"keccak_dma"`) |
| `PQ_IRQ_POLL_US`, `PQ_IRQ_TIMEOUT_FLOOR_MS` | poll window / timeout floor |
The benchmark's `dma_irq` row calls `hal_aes_gcm_dma_irq_*` directly, so it needs no option.

## Config entries (hal/board_config.h)
Per engine: UIO name (`aes_uio`, `keccak_uio`), DMA base (`dma_base`, `keccak_dma_base`), DMA channel whose interrupt the UIO device carries
(`aes_irq_chan`, `keccak_irq_chan`; 0 = S2MM / output complete). Devices are found by NAME in `/sys/class/uio/uioN/name`, never by number; each
engine has its own fd, so a combined AES+Keccak bitstream with two UIO devices works, and both can wait at the same time. The names
`aes_dma` / `keccak_dma` are OUR proposal: the .dtbo must give the DMA interrupt nodes `linux,uio-name = "aes_dma"` / `"keccak_dma"` (and
`compatible = "generic-uio"` or equivalent with the S2MM interrupt), or the names must be passed with `AES_GCM_UIO` / `KECCAK_UIO`.

## Sunday, PYNQ-Z2 (once B's .dtbo exists) - NOT yet run
Rules: overlay only with `tools/load_overlay.py` (checks BOTH PL clocks, then exits); nothing else PYNQ afterwards; `PQ_BOARD=pynqz2`.
The `pynqz2` preset is B's COMBINED bitstream (AES core 0x43C00000, Keccak core 0x43C10000, AES DMA 0x40400000, Keccak DMA 0x40410000). The old AES-only
`aes_gcm_pynq_wrapper.bit` (core 0x40000000) is retired and would hit the wrong addresses. `<combined .bit from B>` / `<combined .dtbo from B>` are
placeholders: fill in B's file names.
```
sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py --board pynqz2 --bit <combined .bit from B> --dtbo <combined .dtbo from B> | tee ~/results/overlay.log
# load B's .dtbo the way B documents it, then check the UIO device and its name:
for f in /sys/class/uio/uio*/name; do echo "$f: $(cat $f)"; done          # expect aes_dma (and keccak_dma on a combined design)
ls -l /dev/uio*
cd ~/pq
PQ_BOARD=pynqz2 ./build/pynq_smoke                                        # functional check first (polling), as on 19 Nov
# AES: polling vs interrupt, same command as the normal benchmark (rows dma_poll and dma_irq):
sudo python3 tools/pq_benchmark.py --board pynqz2 --overlay-log ~/results/overlay.log --bitstream <combined .bit from B> --only aes_grid
# pure sleep path (no poll window), for the latency comparison:
sudo env PQ_IRQ_POLL_US=0 python3 tools/pq_benchmark.py --board pynqz2 --overlay-log ~/results/overlay.log --bitstream <combined .bit from B> --only aes_grid --out docs/hw_runs/<date>_pynqz2_irq_poll0
# through the HAL (what the gateway would use):
sudo env PQ_BOARD=pynqz2 AES_GCM_DMA_IRQ=1 ./build/pynq_smoke
```
If the device has another name: add `AES_GCM_UIO=<name>` to the command.
Read off the board:
- **missed-interrupt count**: `run.log` of the benchmark has `dma_irq stats (cumulative): jobs= fast= slept= irq= missed_irq= timeouts= ...` lines;
  `missed_irq` must be 0, `timeouts` must be 0; `spurious` should be 0 or tiny.
- **CPU use, polling vs interrupt**: `cpu_fraction` column of `summary.csv`, rows `dma_poll` vs `dma_irq` at the large sizes (4096 B ... 64 KiB); the
  interrupt row should be well below the polling row once jobs exceed the 50 us window.
- **latency at small and large sizes**: `lat_p50_us` / `lat_p99_us` for 16 B and 64 B (where polling should win or tie: the 50 us poll window should
  keep the interrupt row close) and 4096 B / 65536 B; compare `PQ_IRQ_POLL_US=0` (pure interrupt latency) with the default 50.
- `fast` vs `slept` in the stats line shows how many jobs the poll window absorbed.
Things that can go wrong on a first run: UIO name differs (message lists what exists), `/dev/uioN` permissions (run as root), the interrupt
line is level-sensitive and stays high until IOC is cleared (the code clears it after each job), the DMA interrupt is MM2S not S2MM
(set `aes_irq_chan`; not implemented as a runtime switch yet - the code waits on S2MM).
