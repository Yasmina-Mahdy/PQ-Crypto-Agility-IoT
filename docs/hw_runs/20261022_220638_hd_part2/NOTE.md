# Note on this run folder (added afterwards; the logs themselves are unchanged)

These logs were taken with feat/hal-dispatch @ 0b70930, when the BACKEND_HW dispatch threshold default was **32 B**.
The default is now **17 B** (commit 03bcf50, chosen from the sweep in `part3_threshold_*.txt`).

Affected: anything that depends on where the AXI-Lite/DMA boundary falls, i.e. requests with pt_len + aad_len of 17 to 31 B.
- `crosscheck_default_seed1.txt` and `crosscheck_default_seed2.txt` (header says threshold 32): the per-path counts (e.g. AXI-Lite enc 20 dec 94
  for seed 1) put 17..31 B calls on AXI-Lite; with 17 they go to DMA. The PASS result (3654 checks, 0 SW fallbacks) is a result for threshold 32, not for 17.

Not affected:
- `crosscheck_alwayslite_*` (threshold 100000000) and `crosscheck_alwaysdma_*` (threshold 0): the threshold is set explicitly.
- `part3_threshold_*.txt`: each size is measured on both paths directly; this is the data the 17 B default came from.

Rerun on the board: the default-threshold crosscheck (seeds 1 and 2) at 17 B is listed in `docs/stage2_bringup_plan.md`, section 10. Not yet run.
Earlier run folders (before feat/hal-dispatch existed) call the backends directly and never used the threshold; they are not affected.
