# tools/

Board bring-up helpers for the AES-GCM accelerator. They talk to the hardware
through `/dev/mem`, so they need root and a loaded bitstream. Nothing here is
built by CMake.

| File | What it does |
|---|---|
| `test_standalone.c` | Direct register test, no HAL/libsodium: NIST SP 800-38D AES-256-GCM TC14 (zero key, zero IV, one zero block). Checks CT and tag separately, so it tells byte-order/counter problems from GHASH problems. Build: `gcc -O0 -g -o test_standalone test_standalone.c`. |
| `diag_nonzero.c` | Same flow as `test_standalone` with a non-zero key and IV (the key/IV `hal_hw_test` used originally), meant to be run three times in a row with no reset to expose state carried over between operations. Build: `gcc -O0 -g -o diag_nonzero diag_nonzero.c`. |
| `run_hw_checks.sh` | Run after the bitstream is loaded: `test_standalone` x3, then `hal_hw_test` in a loop. Writes `docs/hw_check_<timestamp>.txt`. Stage 1 (AXI-Lite): `--no-dma` is the default, set `HW_TEST_ARGS=""` to include the DMA backend (stage 2 + u-dma-buf). Re-runs itself under sudo when not root. |

Both C files were copied unchanged from the board (`~/test_standalone.c`,
`~/diag_nonzero.c`) and hard-code the register indices and `AES_GCM_BASE`
(0xA0000000) of the earlier bitstream. Check them against `hal/aes_gcm_regs.h`
before trusting a result from a new bitstream.

## Unaccelerated software baseline

See `docs/SW_BASELINE.md`. `build_openssl.sh` / `build_liboqs.sh` build the pinned OpenSSL (static, normal build) and liboqs (NEON on,
ARM AES/SHA2/SHA3 off) into `$PQ_DEPS/<arch>/{openssl,liboqs}`; `check_no_cpu_crypto.sh` lists the objects/functions of a library or
binary that contain dedicated crypto instructions.

## W10 benchmark

`pq_benchmark.py` (orchestrator, **usage note for the board runs at the top of the file**) + `pqbench/pqbench.c` (measurement engine,
built on first use into `build/pqbench/`). `--board pc|kr260|kr260_combined|pynqz2` is required; results go to `docs/hw_runs/<date>_<board>/`
(`pc` = `<date>_pc_dryrun`, a dry run, not a result). `--list-backends` shows what is available and why not; `--validate DIR` checks a folder.
