# PYNQ-Z2 Y3: staging commit built on the board against the new libraries, 2026-11-24

Code `198cb09d89a73a0d2e0ba70d2610d740ac3f6264`. Make variables (mkvars.sh): PQ_OPENSSL_PREFIX=~/pq-deps/armv7/openssl, PQ_LIBOQS_PREFIX=~/pq-deps/armv7/liboqs,
SODIUM_INC/LIB=~/pq-deps/armv7/libsodium, WOLFSSL_SRC_CACHE=~/.cache/pq-crypto-agility-iot/wolfssl-src (wolfSSL v5.9.2-stable source, cloned for the rig).
`~/pq/extern/libsodium/install` is a symlink to ~/pq-deps/armv7/libsodium (the l2 rig hard-codes that path).

Built (exit 0, `build.log`): ca_tool + pki-demo (a THROWAWAY CA on the board, not the repo/KR260 CA), gateway, server, device_pc, server_store;
HAL tests (`hal_build.sh`: hal_hw_test, pynq_smoke, keccak_board_test, percall_bench, static OpenSSL, -DPQ_BASELINE_STRICT=1);
pqbench via `pq_benchmark.py --list-backends` (explicit SODIUM/OPENSSL_BASELINE_DIR env, see the cmd line in the log: under sudo `~` is /root);
the l2 rig via `make stats-l2 STATS=overhead --quick` (run as the normal user, no /dev/mem: build check, exit 0, `overhead_quick_results.tgz`).

## Checks
- Start-up (`gateway_startup.log`, also hal_hw_test, pynq_smoke, rig gateway logs):
  `[pq-baseline] mode=baseline arch=arm OPENSSL_armcap=0x1 armcap_P=0x0 verified=yes openssl="OpenSSL 3.5.5 27 Jan 2026"`
  `[pq-baseline] liboqs 0.15.0 OQS_DIST_BUILD=off OQS_USE_OPENSSL=off OQS_USE_ARM_NEON_INSTRUCTIONS=off OQS_USE_ARM_AES_INSTRUCTIONS=off ...SHA2=off ...SHA3=off`
  (gateway exit 2 there = no --manifest given, expected).
- `ldd` (`ldd.txt`): gateway/server/device_pc depend only on libc, libm, ld.so; libcrypto, liboqs and libsodium are linked STATIC from ~/pq-deps/armv7.
- tools/check_no_cpu_crypto.sh: "none" on gateway, server, the rig gateway, libcrypto.a and liboqs.a. LIMIT: on armv7 the scan is blind to OpenSSL's
  ARMv8 AES/PMULL/SHA routines (aes_v8_*, _armv8_*_probe are in the binary, `binaries_and_armv8_symbols.txt`) because they are emitted as raw
  `.word` encodings that objdump does not decode (see aes_v8_encrypt, 0x395f20). They are not reachable: armcap_P=0x0 is verified at start-up,
  and the A9 has no such instructions.
- KATs with the static build: hal_hw_test 20 1 -> AXI-Lite 88/88, DMA 88/88; pynq_smoke ALL PASSED; fpga0 operating, state `combined` unchanged.
- perf: not installed (no /usr/bin/perf, no linux-tools dir); kernel 6.6.10 has CONFIG_PERF_EVENTS + HW_PERF_EVENTS and a PMU (armv7_cortex_a9);
  apt only offers linux-tools-common 5.15 (kernel mismatch). Nothing installed.
Observations: HW DMA at 64 KiB reads 24 MB/s on an idle board (131 MB/s in the 2026-11-19 smoke run, older HAL); results are correct. Not a stop condition,
look at it in the next prompt (the HAL now says "DMA buffer mode uncached write-combine (32-bit copies)"). OpenSSL software AES: 10.9 MB/s at 64 KiB (armcap 0x1 = NEON only).
