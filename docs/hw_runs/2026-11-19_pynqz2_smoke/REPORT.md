# Unattended run report, 2026-11-19 (branch pynqz2-w5-board-config)

BOARD_DOWN did not happen. The board stayed up and answered all the time (uptime 1:18 at the start, no reboot).

Start state: only the pre-existing untracked files (docs/HW_PLAN_2026-11.md, test_risk, extern/ submodule dirs); no foreign uncommitted changes, so every part ran.
Suite: 31 tests before the W5 chooser, 32 after it, **34 now** (+ test_sw_aes_noinit, test_hal_probe_log); REQUIRED_TESTS 17 -> 19.

## Part A - PYNQ smoke test: DONE
- Code copied from `git archive HEAD` into ~/pq (hal, hal_keccak, session-management, Makefile, CMakeLists.txt, tools/pynq_smoke.c); the .bit/.hwh untouched; the old tree is in ~/pq_code_backup_tuesday.tgz on the board (my own scratch). `hal/hal_test` (an x86 binary tracked in git) was not copied.
- Built natively with direct gcc (the repo Makefile targets need the PKI setup): HAL + `-DHAL_SW_AES_OPENSSL` + libsodium static from ~/pq-deps + `-lcrypto`. No sed address patches. Hardware only through ~/run_hw.sh (sets PQ_BOARD=pynqz2 itself, timeout).
- Before hardware: fpga0 `operating`, fclk0 read back 100.0 MHz (via PYNQ Clocks); setup.sh run.
- Results: libsodium `crypto_aead_aes256gcm_is_available()` = 0; `hal_sw_aes_backend_name()` = **openssl**; `hal_aes_gcm_hw_probe()` = **0 (passed, AXI-Lite and DMA)**.
- pynq_smoke (new tool, tools/pynq_smoke.c): 6 sizes 1..4096 B through hal_aes_gcm_encrypt/decrypt, HW == OpenSSL byte for byte, tampered tag rejected, stats axi_enc=1 axi_dec=2 dma_enc=5 dma_dec=10, 0 SW fallbacks.
- hal_hw_test: `20 1` AXI-Lite only 88/88; DMA only 88/88; both 88/88 each; `200 1` **808/808 per path**.
- 64 KiB throughput, 3 runs (MB/s): OpenSSL 15.73 / 15.54 / 15.70, AXI-Lite 3.99 / 3.98 / 4.05, DMA 130.68 / 131.04 / 132.68 (reference 15.80 / 4.03 / 133.35). 1 KiB DMA 56.23, 16 B ~1.35.
- PQ_ID_CHECK=warn: prints once `hal: AES core ID register reads 0x00000000 (expected "AGCM" 0x4147434d): no ID register in this bitstream? - continuing (warn-only)`; 88/88 both paths, exit 0.
- PQ_BOARD=zybo: `hal: PQ_BOARD="zybo" is not a known board (kr260, pynqz2): hardware backends refused`, probe -4 (backend error). It refuses before any mapping, so no register access (the zero-writes property is also covered by test_board_config in the simulator; on the board I can only show the refusal, not count writes).
- Commits: 2a282c5 (tools/pynq_smoke.c, code), cc5a828 (docs).
- Unexpected: hal_hw_test still prints "SW backend (aes_gcm_sw.c) cannot work on this CPU" when libsodium AES is 0; the text is stale now (cosmetic, left alone).
- Reading taken: the plan said probe via the HAL; hal_hw_test does not link hal.c, so I added the small tools/pynq_smoke.c to run the real hal_aes_gcm_hw_probe and the BACKEND_HW path.

## Part B1 - sodium_init in the chooser: DONE (751845d)
aes_gcm_sw.c now initialises libsodium once (idempotent) before asking for AES availability, in every SW encrypt/decrypt and in hal_sw_aes_backend_name(). New test_sw_aes_noinit never calls sodium_init; I confirmed it FAILS on the previous code (backend "openssl") and passes now ("libsodium", TC14 correct). Reading taken: the init also applies to builds without OpenSSL (there it turns "error before init" into "works"; that is the point of the fix, but it is a behaviour change in that corner). Added to REQUIRED_TESTS. Suite 33/33 at that commit.

## Part B2 - W6 probe logging: DONE (25cbaac)
What the probe covers today: ONE encrypt vector per path, compared with the software backend: AXI-Lite 16-byte PT, DMA 200-byte PT, both with 13-byte AAD, seq 41. Encrypt only; decrypt and NIST vectors are not probed. Nothing was added to the probing.
On failure it logs to stderr (the HAL's existing convention) path, operation and vector, e.g.
`hal: AES-GCM probe failed: path=AXI-Lite op=ciphertext mismatch (first difference at ciphertext byte 5 of 16) vector=probe vector (16-byte plaintext, 13-byte AAD, seq 41)`.
Operations named: hardware encrypt returned <code> (backend error: timeout/STATUS.ERR/DMA error, etc.), software reference failed, output length mismatch, ciphertext mismatch (byte index), tag mismatch (byte index). Passing probe is silent; return codes unchanged.
test_hal_probe_log injects hardware error / ciphertext / tag / length faults on each path (8 cases), captures stderr and asserts path + operation + vector, and that the other path is not blamed, return CRYPTO_ERR_BACKEND and detached. The software-reference-failure branch cannot be injected from outside and is not covered by a test. Suite 34/34.

## Part C - board re-check with final code: DONE
HEAD 25cbaac redeployed and rebuilt: pynq_smoke ALL PASSED (probe 0, openssl, 0 fallbacks); hal_hw_test 20 1: AXI-Lite 88/88, DMA 88/88; 64 KiB DMA 131.28 MB/s; zero "probe failed" lines in either log. Logs in partC/.

## Push
DONE. `bash tools/run_all_checks.sh` green on HEAD 2b97b48 (34/34). 15 commits (everything since origin/hybrid-risk-architecture, incl. the earlier W5 board-config work) checked first: no credentials (only the words "password auth" in a comment and `secret_key` in a liboqs test), no binaries, no file over 500 KB; nothing from the board's ~/REVISION. `git push -u origin pynqz2-w5-board-config` (no force, only this branch): new branch created on origin, exit 0. This report was committed after that push and pushed as a second plain push.

## Left alone / not done
wolfCrypt backend (optional, not needed). Saturday's W6 items (Keccak suspend, AES re-probe, aligned copies, soft reset). The board is left booted, setup.sh run, overlay loaded (fpga0 operating), idle, SSH working.
