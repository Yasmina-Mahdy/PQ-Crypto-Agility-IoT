# KR260 per-call overhead and Keccak hardware-path breakdown, 2026-11-24 (step 3)

Existing script, unchanged: `sudo env OUT=<this folder> SODIUM_A=~/PQ-Crypto-Agility-IoT/extern/libsodium/install/lib/libsodium.a tools/percall_board.sh 2000`
(COMMAND.txt; commit 252177f, worktree ~/w/stg1124, PQ_BOARD=kr260_combined). One CSV per variant (median/mean/p99 us per call, register/sync
counts, mismatches = 0 everywhere), summary.txt, vs_software.txt (FPGA vs the HAL software Keccak). 08_owner_user_mempoll = the current
kr260_combined defaults; 13/14 = the same with KECCAK_PROFILE=1 (per-phase averages in the .err files). The percall_bench binary is not committed.
