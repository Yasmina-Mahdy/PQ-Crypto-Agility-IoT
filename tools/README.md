# tools/

Helpers that are not part of the main build.

- Board bring-up (need root and a loaded bitstream): `test_standalone.c`, `diag_nonzero.c`, `run_hw_checks.sh`, `load_overlay.py`, `hw_*` and `pynq_smoke.c`.
- Benchmarks and calibration: `pq_benchmark.py`, `percall_bench.c`, `pollmodel.c`, `calibrate_thresholds.py`, `analyze_kr260_tuning.py`.
- Layer-2 test rig: `l2_echo.c`, `l2_mitm.py`, `l2_device_pc*.c`, and `l2stats/` (layer-2 statistics and the E1-E8 end-to-end suite, see its README).
- `pc-fleet/`: fleet tests (E4 session ramp, E8 hold load, scale churn) with the simulated devices on a PC and only the gateway on the board, see its README.
- Builds and checks: `build_liboqs.sh`, `build_openssl.sh`, `build_deps_armv7.sh`, `run_all_checks.sh`, `run_conformance.sh`.
- `risk/`: risk engine test and labelling tools.
- Lock: `test_standalone`, `diag_nonzero`, `hw_error_paths`, `hw_concurrent_test` and `hal/hal_hw_test` take the HAL's cross-process flock (`hal/hal_flock.h`; `/run/aes_gcm_hw.lock` or `$AES_GCM_LOCKFILE`) and exit with status 2 if another process is using the accelerator. Do not run two of them at once.
