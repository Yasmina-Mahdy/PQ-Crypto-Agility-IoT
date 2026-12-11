# docs/hw_runs

| Run directory | Stage | Mapping | Contents |
|---|---|---|---|
| 20261022_155550 | 1 | **per-call mmap** (open/mmap/close/munmap on every call) | first stage-1 results, all pass; includes the labelled failed first attempt of run_hw_checks.sh |
| 20261022_164644 | 1 | per-call mmap | A1: strace -T and unbiased timing of one 16 B AXI-Lite encrypt (`strace_16B*.txt`, `unbiased_16B.txt`, `one_encrypt_16B.c`) |
| 20261022_164814 | 1 | **cached mapping** (commits f2aacee, 707abb3) | stage-1 rerun after "map once": all pass; `fit_axi_lite_cached_vs_percall.txt` compares both |
| 20261022_165141 | **2** | cached | stage-2 bitstream + u-dma-buf (v5.6.0, c7b41f9f). 6.1-6.3 pass (AXI-Lite 808/808, seeds 1,2). **6.4 DMA smoke test: SIGBUS, Part B stopped** — see `ABORT_report.txt` |
| 20261022_171333 | **2**, sync_mode 2 | cached | D1-D3: gdb of the SIGBUS, sync_mode fix, DMA tests, benchmark, error paths, 113-run soak — **all pass** |
| 20261022_173843 | **2**, sync_mode 2 | cached | E1/E2: `dma_phases.txt` — where the DMA encrypt time goes (wait for IOC is 89-92%) |
| 20261022_200631_stage3b | **3b** (pipelined core), sync_mode 2 | cached | all tests (test_standalone, diag_nonzero x3, hal_hw_test AXI-Lite + DMA, run_hw_checks 20, error paths, 113-run soak) pass; benchmarks x2 and DMA phase profile x2. Summary: `docs/aes_gcm_hw_results_stage3b.txt` |
| 20261022_220638_hd_part2 | **3b**, feat/hal-dispatch @ 0b70930 | cached | Directive B part 2 and 3: hw_crypto_api_crosscheck (3654 checks x 3 thresholds x seeds 1,2, per-path counts, 0 SW fallbacks) and the AXI-Lite vs DMA threshold sweep (`part3_threshold_*.txt`) |

| 20261115_esp32_router_cloud_pq | full chain, software crypto, hybrid-risk-architecture @ ff7a8f5 / 9b09c40 | n/a | real ESP32 (pq_kem_sig) over Wi-Fi -> KR260 router gateway -> two AWS servers; risk engine chose PQ (vitals rho 19.7); ESP32 PQ handshake ~0.63 s, echo round trip median 230 ms. See its README |

`MANIFEST.txt`: bitstream hashes (the .bit/.bin files themselves are not in git).

The dispatch threshold (default 32 B at 0b70930, 17 B since 03bcf50) only exists from feat/hal-dispatch on. Run folders before `20261022_220638_hd_part2` call the backends directly and do not depend on it. `20261022_220638_hd_part2/NOTE.md` says which of its results do.
