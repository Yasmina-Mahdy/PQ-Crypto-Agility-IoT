# scripts/

Shell and Python scripts behind the `make test-*` targets: end-to-end runs (`test_e2e.sh`, `test_l2_e2e*.sh`, `test_router_*.sh`), enrollment and trust checks, the simulated device fleet (`sim_fleet.sh`), ESP32 helpers (`esp32_client.py`, `esp32_secure_boot.sh`) and the FPGA swap script. Run them through `make` from the repo root; they expect to start there.
