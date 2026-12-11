# tests/

Unit, integration and board tests. Most are built and run by `make test-*` targets from the repo root (see the `Makefile`). Subfolders: `conformance/` (crypto API vectors), `pq_interop/` (liboqs against wolfCrypt), `risk_v2/` (risk engine tests), `shims/` (stand-ins for hardware). Tests that name a board (`test_fpga_*`, `test_pollwin`, `hw_*`) need the hardware.
