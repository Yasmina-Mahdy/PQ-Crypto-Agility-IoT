#!/usr/bin/env bash
# Tonight's board run for the per-call overhead work (docs/PERCALL_OVERHEAD.md section 6). KR260, PQ_BOARD=kr260_combined.
# Per-call time and register / flock / cache-sync counts at 16, 64, 256, 1024 B, both engines, old path vs new path. Needs root and
# the combined bitstream loaded (as for the k12 runs). Output: one CSV per variant and a summary in $OUT. Nothing here is run by the
# tests. Usage:  sudo tools/percall_board.sh [N=2000]
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
N="${1:-2000}"
OUT="${OUT:-$REPO/docs/hw_runs/$(date +%Y%m%d)_percall}"
SODIUM="${SODIUM_A:-$REPO/extern/libsodium/src/libsodium/.libs/libsodium.a}"
mkdir -p "$OUT"
echo "[percall] building into $OUT"
gcc -O2 -Wall -pthread -I"$REPO/hal" -I"$REPO/hal_keccak" -I"$(dirname "$(dirname "$SODIUM")")/include" -o "$OUT/percall_bench" "$REPO/tools/percall_bench.c" \
    "$REPO/hal/hal.c" "$REPO/hal/aes_gcm_sw.c" "$REPO/hal/aes_gcm_hw.c" "$REPO/hal/aes_gcm_dma.c" \
    "$REPO/hal_keccak/keccak_hw.c" "$REPO/hal_keccak/keccak_sw.c" "$SODIUM" -lcrypto > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
{ echo "# $(date -u)  git $(git -C "$REPO" rev-parse --short HEAD)  $(uname -a)";
  for f in /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate /sys/class/u-dma-buf/udmabuf0/sync_mode /sys/class/u-dma-buf/udmabuf1/sync_mode; do
      echo "$f: $(cat $f 2>/dev/null || echo n/a)"; done; } > "$OUT/env.txt"
# variant name | environment (env -i style assignments). All with PQ_BOARD=kr260_combined, pinned to one core.
VARIANTS=(
  "00_old|PQ_PERCALL=old"
  "01_new_sysfs|PQ_CACHE_SYNC=sysfs PQ_SMALL_UNCACHED_BYTES=0"
  "02_new_user|PQ_CACHE_SYNC=user PQ_SMALL_UNCACHED_BYTES=0"
  "03_new_user_alias2048|PQ_CACHE_SYNC=user PQ_SMALL_UNCACHED_BYTES=2048"
  "04_owner_sysfs|PQ_SINGLE_OWNER=1 PQ_CACHE_SYNC=sysfs PQ_SMALL_UNCACHED_BYTES=0"
  "05_owner_user|PQ_SINGLE_OWNER=1 PQ_CACHE_SYNC=user PQ_SMALL_UNCACHED_BYTES=0"
  "06_owner_user_alias2048|PQ_SINGLE_OWNER=1 PQ_CACHE_SYNC=user PQ_SMALL_UNCACHED_BYTES=2048"
  "07_owner_user_alias_wait0|PQ_SINGLE_OWNER=1 PQ_CACHE_SYNC=user PQ_SMALL_UNCACHED_BYTES=2048 PQ_WAIT_US=0"
)
rc=0
for v in "${VARIANTS[@]}"; do
  name="${v%%|*}"; envs="${v#*|}"
  echo "[percall] $name: $envs"
  # shellcheck disable=SC2086
  env PQ_BOARD=kr260_combined $envs taskset -c 2 "$OUT/percall_bench" "$N" > "$OUT/$name.csv" 2> "$OUT/$name.err" || { echo "[percall] $name FAILED (mismatch or error) - see $OUT/$name.err / .csv"; rc=1; }
done
echo "[percall] mismatches column must be 0 in every row:"; grep -h -v '^#\|^engine' "$OUT"/*.csv | awk -F, '$11!=0{print "MISMATCH:",$0; bad=1} END{if(!bad) print "none"}'
echo "[percall] summary (median us):"; for f in "$OUT"/*.csv; do echo "== $(basename "$f" .csv)"; grep -v '^#' "$f" | column -s, -t; done > "$OUT/summary.txt"; cat "$OUT/summary.txt"
echo "[percall] also run:  sudo env PQ_BOARD=kr260_combined $REPO/tools/wakelat ...  (register READ cost: fills the floor formula, docs/PERCALL_OVERHEAD.md section 5)"
exit $rc
