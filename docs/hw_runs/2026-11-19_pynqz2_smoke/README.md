# PYNQ-Z2 smoke test, 2026-11-19 (Part A)

Code run on the board: git `cc75a49` (HAL + OpenSSL software fallback) plus `tools/pynq_smoke.c` (added afterwards
as `2a282c5`; the board binary was built from the same file before one warning fix). Code copied to `~/pq` from
`git archive HEAD` (hal, hal_keccak, session-management, Makefile, CMakeLists.txt; `hal/hal_test`, an x86 binary
tracked in git, left out). The bitstream `aes_gcm_pynq_wrapper.bit/.hwh` in `~/pq` was not touched.
Board: PYNQ-Z2, kernel 6.6.10, gcc 11.2, OpenSSL 3.0.2 (dynamic), overlay loaded earlier through PYNQ, fpga0 `operating`,
fclk0 read back 100.0 MHz before any hardware run.

## Build (native on the board, direct gcc; the repo Makefile targets need the trust/PKI setup and are not used)
    P=~/pq-deps/armv7
    gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -Ihal -I$P/libsodium/include tools/pynq_smoke.c hal/hal.c \
        hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c $P/libsodium/lib/libsodium.a -lcrypto -lpthread -o build/pynq_smoke
    gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAVE_SODIUM -Ihal -I$P/libsodium/include hal/hal_hw_test.c hal/aes_gcm_hw.c \
        hal/aes_gcm_dma.c $P/libsodium/lib/libsodium.a -lcrypto -lpthread -o build/hal_hw_test
No address patching: the board comes from `PQ_BOARD=pynqz2`. Every hardware run went through `~/run_hw.sh <timeout> <prog>`,
which sets `PQ_BOARD=pynqz2` itself (`sudo env PQ_BOARD=pynqz2 ... timeout`).

## Results
| Check | Result |
|---|---|
| `crypto_aead_aes256gcm_is_available()` | **0** (libsodium 1.0.22, static) |
| `hal_sw_aes_backend_name()` | **openssl** |
| `hal_aes_gcm_hw_probe()` | **0 (passed, AXI-Lite and DMA)**; previously impossible: its SW reference needed libsodium AES |
| `pynq_smoke`: 6 message sizes (1..4096 B) through `hal_aes_gcm_encrypt/decrypt` BACKEND_HW | HW == SW(OpenSSL) byte for byte, round trip, tampered tag rejected; stats: axi_enc=1 axi_dec=2 dma_enc=5 dma_dec=10, **0 SW fallbacks** |
| `hal_hw_test 20 1 --no-dma` | AXI-Lite 88 pass, 0 fail |
| `hal_hw_test 20 1 --no-lite` | DMA 88 pass, 0 fail |
| `hal_hw_test 20 1` (both) | AXI-Lite 88/88, DMA 88/88 |
| `hal_hw_test 200 1` (both) | AXI-Lite **808/808**, DMA **808/808** (same as the 2026-10 reference) |
| `PQ_ID_CHECK=warn`, `hal_hw_test 20 1` | one line: `hal: AES core ID register reads 0x00000000 (expected "AGCM" 0x4147434d): no ID register in this bitstream? - continuing (warn-only)`; 88/88 both paths, exit 0 |
| `PQ_BOARD=zybo` (unknown), `pynq_smoke` | `hal: PQ_BOARD="zybo" is not a known board (kr260, pynqz2): hardware backends refused`; probe returns -4 (CRYPTO_ERR_BACKEND), "known-answer test FAILED - using the software backend"; refused before any mapping, so no register access (the FAIL line in that log is the smoke program's own "probe must pass" check, expected here) |

### Throughput, encrypt, no AAD (MB/s), three runs of the 64 KiB case
| size | OpenSSL (sw) | HW AXI-Lite | HW DMA |
|---|---|---|---|
| 16 B (200-vector run) | 0.78 | 1.35 | 1.36 |
| 1 KiB (200-vector run) | 12.21 | 3.91 | 56.23 |
| 64 KiB, run 1 (`200 1`) | 15.73 | 3.99 | 130.68 |
| 64 KiB, run 2 (`20 2`) | 15.54 | 3.98 | 131.04 |
| 64 KiB, run 3 (`20 3`) | 15.70 | 4.05 | 132.68 |
Reference (previous run, commit 348afcf): 64 KiB OpenSSL 15.80, AXI-Lite 4.03, DMA 133.35. DMA varied about 1.5% between these runs.

## Notes
- `hal_hw_test` still prints "SW backend (aes_gcm_sw.c) cannot work on this CPU" when libsodium AES is 0; that text is
  stale now that the OpenSSL fallback exists (the SW backend works). Cosmetic, not changed here.
- Raw logs: `partA/`.
