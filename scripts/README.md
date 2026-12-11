# scripts/

Shell and Python scripts behind the `make test-*` targets: end-to-end runs (`test_e2e.sh`, `test_l2_e2e*.sh`, `test_router_*.sh`), enrollment and trust checks, the simulated device fleet (`sim_fleet.sh`), ESP32 helpers (`esp32_client.py`, `esp32_secure_boot.sh`), the FPGA swap script, and the demo rigs `demo_full.sh` (`make demo-full`, the whole scenario on one machine) and `demo_live.sh` (`make demo-live`, the rig behind the `demo-ui/` control panel). Run them through `make` from the repo root; they expect to start there.
