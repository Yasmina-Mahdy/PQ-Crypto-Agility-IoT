# docs/hw_runs

| Run directory | Stage | Mapping | Contents |
|---|---|---|---|
| 20261022_155550 | 1 | **per-call mmap** (open/mmap/close/munmap on every call) | first stage-1 results, all pass; includes the labelled failed first attempt of run_hw_checks.sh |
| 20261022_164644 | 1 | per-call mmap | A1: strace -T and unbiased timing of one 16 B AXI-Lite encrypt (`strace_16B*.txt`, `unbiased_16B.txt`, `one_encrypt_16B.c`) |
| 20261022_164814 | 1 | **cached mapping** (commits f2aacee, 707abb3) | stage-1 rerun after "map once": all pass; `fit_axi_lite_cached_vs_percall.txt` compares both |

`MANIFEST.txt`: bitstream hashes (the .bit/.bin files themselves are not in git).
