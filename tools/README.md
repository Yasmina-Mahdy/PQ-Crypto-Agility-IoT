# tools/

Helpers that are not part of the main build.

- Board bring-up (need root and a loaded bitstream): `test_standalone.c`, `diag_nonzero.c`, `run_hw_checks.sh`, `load_overlay.py`, `hw_*` and `pynq_smoke.c`.
- Benchmarks and calibration: `pq_benchmark.py`, `percall_bench.c`, `pollmodel.c`, `calibrate_thresholds.py`, `analyze_kr260_tuning.py`.
- Layer-2 test rig: `l2_echo.c`, `l2_mitm.py`, `l2_device_pc*.c`, and `l2stats/` (the E1-E8 suite, see its README).
- Builds and checks: `build_liboqs.sh`, `build_openssl.sh`, `build_deps_armv7.sh`, `run_all_checks.sh`, `run_conformance.sh`.
- `risk_v2/`: risk engine test and labelling tools.
