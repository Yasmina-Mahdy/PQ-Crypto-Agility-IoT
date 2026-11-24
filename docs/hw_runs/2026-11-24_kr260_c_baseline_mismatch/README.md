# Why the morning's baseline OpenSSL numbers were lower than the afternoon's (item 4), 2026-11-24 add-on

Question: the morning harness run (2026-11-24_kr260_bench, tools/pq_benchmark.py, root, unpinned, 252177f) gave baseline OpenSSL encrypt
13-33 % lower than the afternoon direct pqbench run (2026-11-24_kr260_aes_sw_decrypt, normal user, taskset -c 2, eb201d6): 16 B 5.12 vs
7.37 MB/s, 1024 B 23.96 vs 29.04, 65536 B 23.88 vs 28.45. (The earlier "13-44 %" mixed in other sizes; these are the like-for-like cells.)

What was run (item4.sh, back to back, two interleaved rounds, the SAME pqbench binary, staging 284243e, sizes 16 / 1024 / 65536 B, encrypt,
1 session, 5 x 0.3 s): H_root = the harness exactly as in the morning (sudo python3 tools/pq_benchmark.py --only aes_grid, unpinned);
D_root = pqbench direct under sudo, unpinned; D_root_c2 = the same pinned to core 2; D_user / D_user_c2 = as the normal user. Every direct
variant under `perf stat -e cycles,instructions,task-clock`. comparison.csv, raw/, environment.txt.

Result (median MB/s): 16 B: H_root 7.62 / 7.62, D_root 7.60 / 7.60, D_root_c2 7.63 / 7.56; 1024 B: all 29.01-29.07; 65536 B: all 28.42-28.45.
The harness and the direct tool agree within 0.5 %, pinned or not. perf stat: the same instruction count in every variant (7.44-7.46 G per
process) and the same effective clock, 1.333 GHz (= the A53 clock read from debugfs acpu, 1,333,333,320 Hz; no cpufreq on this board).
The two user variants did not run here (perf stat needs root on this board: perf_event_paranoid 4); the afternoon user run (before the
reboot) already gave the same fast numbers (7.37 / 29.04 / 28.45), and the C2 run (root, pinned, after the reboot) gives 7.62 / 28.97 / 28.44.
Code: no difference between 252177f and 284243e in tools/pqbench, tools/pq_benchmark.py, hal/aes_gcm_sw*.c, hal/sw_baseline.* (git diff
empty). Environment differences sudo vs user: HOME/USER only (environment.txt); OPENSSL_armcap is set by the program itself (0x1, verified=yes
in every run); OPENSSL_CONF unset in both; buffers 64-byte aligned in both (same pqbench code); timing method identical (pqbench's timed loop;
the harness only launches pqbench and aggregates).

Answer: the tool, sudo vs user, pinning, env vars, OPENSSL_armcap, alignment and timing method do NOT explain it: all of them give the fast
numbers today. Which number is right: the faster ones (about 7.6 MB/s at 16 B, 29.0 at 1 KiB, 28.4 at 64 KiB), reproduced in 6 independent
runs across both tools, root and user, pinned and unpinned, before and after the reboot, all within 1 %. The morning's baseline cells were low;
the morning's pinned 64 KiB CPU/power run (25.3 MB/s, 2026-11-24_kr260_aes_cpu_power) was low too, so it was the board's condition during
that hour, not the tool. The slowdown is not a single clock factor (0.67 at 16 B, 0.84 at 64 KiB), which points to contention (another load on
the CPU or memory) rather than a lower clock; what it was cannot be determined now (nothing about it was recorded). Not established.
Consequence: the morning's AES cut-off (PR #23: 64 B) was calibrated against that low baseline. In the single-run C2 table
(2026-11-24_kr260_c_aes_decrypt) the DMA path loses at 64 B (13.06 vs 16.20 MB/s) and wins at 256 B (46.5 vs 24.8); a linear fit of the two
puts the crossover near 110 B. Recommendation: recalibrate the AES cut-off from a run like C2 (not done here: not part of this task).
