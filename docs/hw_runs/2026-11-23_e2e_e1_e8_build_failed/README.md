# 2026-11-23_e2e_e1_e8_build_failed

First quick-mode attempt, 19:34 UTC: stopped at the device build (wolfssl/wolfcrypt/sha256.h not found because sudo set HOME=/root, so the wolfSSL source cache path was wrong; fixed by passing WOLFSSL_SRC_CACHE). It produced no result files; the folder is kept so the attempt is on record.

Provenance (copied as-is on 2026-11-24; numbers not changed, re-run or cleaned up):
- Ran on the KR260 board (192.168.0.145) from its main checkout ~/PQ-Crypto-Agility-IoT on branch merge/staging-demo-ui at commit 830de06
  (the suite code is d25067a "feat(l2stats): e2e E1-E8 suite; router exit stats, per-handshake timing; device --size"; 830de06 only adds an
  ESP-IDF build switch). Neither commit is on staging; only these result files are copied here, the branch was not merged.
- Original location on the board: ~/PQ-Crypto-Agility-IoT/build/l2stats/e2e-20261123-193446/ (build/ is gitignored).
- Build: unaccelerated software baseline, `make ... PQ_OPENSSL_PREFIX=~/pq-deps/aarch64/openssl PQ_LIBOQS_PREFIX=~/pq-deps/aarch64/liboqs
  WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src`; gateway start-up: verified=yes (armcap_P=0x0), liboqs 0.15.0 ARM
  AES/SHA2/SHA3 off; software AES backend OpenSSL 3.5.5 (static).
- Env: PQ_BOARD=kr260_combined, combined bitstream (state file `combined`, pl_clk0 99,999,999 Hz, pl_clk1 249,999,998 Hz), every other PQ_*
  variable at its default (lifetime lock on, hardware queue on, cut-offs AES 1360 B / Keccak 256 B of that commit). Run as root, unattended.
- Device side: LOCAL RIG on the board (gateway, 3 echo servers and the simulated devices tools/l2_device_pc.c, all on the KR260, connected by
  AF_UNIX sockets). The simulated devices and servers share the 4 Cortex-A53 cores with the gateway, so device-count limits are the whole
  board's, not the gateway's alone.
- Runbook: docs/hw_runs/2026-11-24_e2e_runner/full_suite.sh (one test at a time; console log full_suite.log there) and docs/L2_EVAL_RUNBOOK.md
  on merge/staging-demo-ui. Command for this test: `~/runs/e2e_quick.sh`.


