# PYNQ-Z2: the AES DMA copy question (word-wise F2 copy vs memcpy), 2026-11-24

Code: branch `feat/dma-copy-mode-pynqz2` (PR #33 into staging), commits 62e4e5d, 71c6d5a (the board ran 71c6d5a) and 8ac8e4c (comments/docs only), on top of staging 198cb09.
Board: PYNQ combined bitstream (sha256 058509b7…), `sudo env PQ_BOARD=pynqz2`, one process at a time, no other PYNQ process. Code went to the board with `git archive`.

## Decision
**Switch added; pynqz2 defaults to the fast (memcpy) copy; KR260 presets keep the word-wise F2 copy unchanged; both stay selectable** (`AES_GCM_DMA_COPY=fast|word`,
compile-time flag `PQ_DMA_FAST_COPY_PYNQZ2` / `pq_board_t.dma_fast_copy_default`). Reason: F2 does not apply to the PYNQ-Z2's mapping (below), and 700k checks on the real
buffer showed no mismatch and no bus error. 64 KiB DMA encrypt: 24.3 -> 134.8 MB/s.

## 1. What F2 was (quoted)
Commit 5a2bfff (Kareem, 19 Nov): *"aes_gcm_dma.c used memset/memcpy and a byte loop on the u-dma-buf mapping (O_SYNC, uncached). All accesses now go through
pq_dmabuf_write/read/zero: one aligned 32-bit volatile load or store each ..."* (`commit_5a2bfff_message.txt`).
docs/hal_audit.md, F2, High: *"`memset`/`memcpy` on the u-dma-buf mapping opened with `O_SYNC`. With u-dma-buf `sync_mode` = 1 (board default, `dma_coherent` = 0) that mapping
is uncached Device memory on **arm64**, where glibc's `memset` (DC ZVA, unaligned overlapping stores) and `memcpy` (overlapping unaligned loads/stores for sizes that are not a
multiple of 8/16) raise an alignment fault = **SIGBUS**. This matches the observed crash of `hal_hw_test 5 1 --no-lite` (SIGBUS, no output)"* ... *"**Confirmed by gdb**
(`__memset_zva64`, `dc zva`, address inside the `/dev/udmabuf0` mapping). **Mitigated**: `echo 2 > .../sync_mode` (write-combine), and the HAL now refuses to initialise the DMA
backend unless `sync_mode` is 2."* The word-wise helper was added on top as a defence.
So: memory attribute = Device memory (sync_mode 1), CPU = the KR260's Cortex-A53 (aarch64), access pattern = `dc zva` and unaligned/overlapping ldp/stp from glibc's memset/memcpy.
The mitigation that actually fixed it was sync_mode 2; the helper is belt and braces. Neither is about armv7.

## 2. How the buffer is mapped on the PYNQ-Z2
- Board: Cortex-A9 (CPU part 0xc09), armv7l, kernel 6.6.10-xilinx, u-dma-buf 5.8.0, `CONFIG_ARM_DMA_MEM_BUFFERABLE=y`, `CONFIG_ALIGNMENT_TRAP=y`, no LPAE.
- u-dma-buf (source in ~/udmabuf/u-dma-buf.c): with O_SYNC the mapping follows `sync_mode`: 1 = `pgprot_noncached`, 2 = `pgprot_writecombine`, 3 = `pgprot_dmacoherent` (writecombine here).
- Kernel header on the board (`mapping_evidence.txt`): on arm32 `pgprot_noncached` = `L_PTE_MT_UNCACHED` (= `pgprot_stronglyordered`) and `pgprot_writecombine` = `L_PTE_MT_BUFFERABLE`,
  the same attribute `pgprot_dmacoherent` uses with `CONFIG_ARM_DMA_MEM_BUFFERABLE=y`. On ARMv6/v7 `L_PTE_MT_BUFFERABLE` is Normal, non-cacheable memory (standard ARM Linux
  convention; the page-table setup file proc-v7*.S is not on the board, so this step is from the convention, not read here).
- udmabuf0 is at sync_mode 2 (setup.sh), and the HAL refuses the uncached backend in any other mode. So the Device-memory case of F2 (the armv7 equivalent would be sync_mode 1 =
  strongly ordered) cannot be reached through the HAL; and there is no `dc zva` on armv7.
- Empirical: `/proc/cpu/alignment` shows 0 Word/Half/DWord/Multi traps after all runs below (an unaligned access on strongly-ordered/Device memory would trap; Normal memory handles it in hardware).
**Conclusion: F2's failure (Device memory + aarch64 glibc) is not present on this mapping.** What is NOT verified: the page-table bits themselves (no pagemap/debugfs view of TEX/C/B); no other armv7 board or u-dma-buf mode (1, 3) was tried, and mode 1 is what would be unsafe, which is why the sync_mode 2 check stays.

## 3. Copy correctness on the PYNQ (`dma_copy_test.c`, `raw_copytest/`, `raw_step5/dma_copy_test_final_200.log`)
Part A, the helpers on the real /dev/udmabuf0 mapping (O_SYNC, sync_mode 2): fast write/read/zero cross-checked against the word-wise helpers in both directions, sizes 1..256, 1500, 4096, 65536,
buffer offsets 0..7 (every one swept in seeds 1-8) and 16-byte aligned ones, CPU-side pointer offsets 0..3, guard bytes before and after each copy. Part B, end to end through
`hal_aes_gcm_dma_encrypt/decrypt`: same sizes, random key/IV/AAD 0..70 B, unaligned CPU pointers, ciphertext||tag vs OpenSSL, decrypt of OpenSSL's output vs plaintext, and every 20th seed a flipped tag
bit and a flipped ciphertext bit (must give CRYPTO_ERR_AUTH, seq unchanged). A SIGBUS/SIGSEGV handler would report and exit 3.
| run | seeds | A copies / bytes | B HAL ops (tampered) | checks | mismatches | faults |
|---|---|---|---|---|---|---|
| AES_GCM_DMA_COPY=fast | 300 | 466,200 / 187 MB | 163,170 (7,770) | 707,070 | 0 | none |
| board default (= fast) | 200 | 310,800 / 125 MB | 108,780 (5,180) | 471,380 | 0 | none |
| AES_GCM_DMA_COPY=word (control) | 200 | 310,800 / 125 MB | 108,780 (5,180) | 471,380 | 0 | none |
| final binary (71c6d5a), default | 200 | same | same | 471,380 | 0 | none |
Not covered: 0-byte messages (the HAL handles them before the copy; covered by hal_hw_test's edge lengths) and sizes between 257 and 65536 other than 1500/4096 (hal_hw_test's random lengths up to 4096 cover many).

## 4. The change
- hal/dma_buf.h: `pq_dmabuf_{write,read,zero}_fast` (memcpy/memset + barriers; the zero variant has a compiler barrier so a wipe is never dropped).
- hal/board_config.h: `pq_board_t.dma_fast_copy_default`; `PQ_DMA_FAST_COPY_PYNQZ2` = 1; kr260, kr260_combined and unknown board = 0.
- hal/aes_gcm_dma.c: `fast_copy_decide()`: `AES_GCM_DMA_COPY=fast|word` wins, else the board flag, other values ignored with a note; used only in uncached mode (cached already uses memcpy and ignores it);
  start-up line says "(memcpy copies)" or "(32-bit copies)" and why. The sync_mode 2 check is unchanged and applies to both modes.
- Tests (PC, 70/70 in tools/run_all_checks.sh, `pc_checks_run_all_checks.log`): test_dma_buf (fast helpers identical to memcpy; AES DMA sim in word and fast mode against libsodium; fast mode makes no word-wise access),
  test_dma_cached_mode [a2] (default per board: pynqz2 fast, kr260/kr260_combined/unknown word; env override; cached wins over copy mode). KR260 behaviour: the word-wise paths and their trace test are untouched.

## 5. Rebuild on the board, KATs, throughput (`raw_step5/`, `run_step5.sh`)
- `hal_hw_test 20 1`: AXI-Lite 88/88 and DMA 88/88 in the default (fast), `AES_GCM_DMA_COPY=word` and `AES_GCM_DMA_CACHED=1` modes.
- Keccak forced test (KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0): all stages pass.
HW DMA AES-256-GCM encrypt, MB/s, mean of 3 runs (the 3 values agree within 1 %):
| mode | 1 KiB | 4 KiB | 64 KiB |
|---|---|---|---|
| uncached, word-wise (F2; before this change the pynqz2 default) | 17.99 | 22.66 | 24.30 |
| uncached, fast copy (memcpy; the new pynqz2 default) | **46.81** | **99.23** | **134.79** |
| cached (AES_GCM_DMA_CACHED=1) | 17.51 | 39.96 | 61.69 |
AXI-Lite 3.63 / 3.68 / 3.69 and software OpenSSL 12.1 / 15.0 / 15.8 are identical in all modes. For reference the Nov 19 code on the same bitstream gave 55.0 / 104.5 / 135.4 (dma-diag); at 1 KiB the current code is
15 % lower (per-call HAL overhead added since, not the copy). The fast copy beats cached mode on this board at every size (the cache maintenance through sysfs costs 0.76 ms per 64 KiB call).

## What is unknown / not done
- The page-table attribute bits of the mapping were not read directly (see section 2).
- Only sync_mode 2 was tested; modes 1 and 3 stay refused (uncached) by the existing check.
- The Keccak DMA buffer has its own copy helpers and was not touched or re-measured for copy speed.
- Y10 can select either copy with `AES_GCM_DMA_COPY=word|fast`; the start-up line records which one ran.
