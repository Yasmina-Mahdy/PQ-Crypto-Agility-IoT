# KR260 end-to-end through the gateway, ONE device, LOCAL RIG, new cut-offs, 2026-11-24 add-on (Part C3)

LOCAL RIG: gateway + 3 echo servers + 1 simulated device (tools/l2_device_pc.c, libsodium flavour), all on the KR260, AF_UNIX link.
Tree: origin/staging 284243e (HAL, the 64 B AES / 288 B Keccak cut-offs, the Keccak lock fix #25) + a LOCAL, UNPUSHED cherry-pick of d25067a
(the E1-E8 tool t_e2e.py, the gateway's exit statistics and [TIMING] line, the device's --size option; from merge/staging-demo-ui, not on
staging) + a local switch L2STATS_E_DEVS=1 (single device). run_c3.sh = the exact command (baseline prefixes, PQ_BOARD=kr260_combined,
--only preflight,e1,e3). preflight.txt: verified=yes, software AES OpenSSL, the rig gateway owns both engines.
FPGA on = gateway --aes-hw (records >= 64 B on the AES core) and Keccak on the FPGA (>= 288 B); FPGA off = no --aes-hw, private state file
`none`, KECCAK_MIN_HW_BYTES=1e9. HAL counters (aes_fpga / aes_sw ...) from the gateway's exit statistics (SIGTERM).
E1: record plaintext 256 / 512 / 750 / 1000 / 1351 / 1500 B (payload = record - 14, max 1478); "latency" pass = 200 records at 20 ms,
"goodput" pass = 300 back to back. e1_records.csv (rtt_p50/p99_ms, echo_per_s, goodput_MBps, gw_cpu_avg_pct, aes_fpga, aes_sw ...),
e1_bulk*.csv (16 / 64 KB as back-to-back maximum records). E3: 100 handshakes, 1 device, classical / PQ, FPGA on / off (e3_handshake.csv),
plus records at 64 / 1478 B (e3_records.csv). cpu_*.csv: per-core CPU samples. logs.tar.xz: per-process logs. console_attempt1.txt: the first
attempt stopped at the device build (the worktree had no extern/libsodium; linked to the main checkout's for the second attempt).
local_patches/: the two local, unpushed commits on top of staging 284243e that this run used (git format-patch): 0001 = d25067a cherry-picked
(one conflict in gateway.c resolved keeping staging's semantics: a handshake fails only on a negative return), 0002 = the L2STATS_E_DEVS switch.
`git am` them on 284243e to rebuild the exact tree.
