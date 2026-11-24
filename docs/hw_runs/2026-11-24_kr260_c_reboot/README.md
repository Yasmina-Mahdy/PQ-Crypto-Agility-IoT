# KR260 reboot test of the boot-time bitstream load, 2026-11-24 (add-on session, our board slot)

Okayed by the user. `sudo systemctl reboot` at 10:41:21 UTC; SSH back after 89 s (booted 10:41:49). The boot unit pq-fpga-combined.service
(installed 2026-11-24 morning; runs scripts/fpga_swap.sh combined after dfx-mgr, dfx-mgr default app `combined`) ran and loaded the combined
bitstream in 2372 ms; state file `combined`; pl_clk0 99,999,999 Hz, pl_clk1 249,999,998 Hz; fpga0 `operating`; udmabuf0 1 MiB sync_mode 2,
udmabuf1 4 MiB (reboot_check.txt).
AES known-answer test after the reboot (hal_hw_test 200 1, staging 284243e): first attempt refused ("accelerator in use by another process"):
another session's demo gateway (demo_board.sh, started 10:44, after the reboot) held both lifetime locks. After that session stopped it
(on request, the user approved), the re-run passed: hal_hw_test_200_seed1_after_reboot.txt: AXI-Lite 808 pass / 0 fail, DMA 808 pass / 0 fail;
state combined, clocks 99,999,999 / 249,999,998 Hz.
