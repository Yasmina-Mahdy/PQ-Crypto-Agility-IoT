#!/bin/bash
# run_hw_checks.sh — hardware regression run for the AES-GCM accelerator.
#
# Use only AFTER the bitstream is loaded. Opens /dev/mem, so it needs root: when started as a
# normal user it re-runs itself once under sudo (keeping HW_TEST_ARGS, HW_TEST_N, BUILD_DIR).
#
#   tools/run_hw_checks.sh [N]          N = number of hal_hw_test runs (default 20)
#
# Steps:
#   1. test_standalone x3 (no reset between runs)
#   2. hal_hw_test, N runs, a different seed each run (seed = run number)
# Every run is logged pass/fail (pass = exit status 0); the final pass counts are
# printed. Everything goes to docs/hw_check_<timestamp>.txt as well as the terminal.
#
# Environment:
#   HW_TEST_ARGS   extra args for hal_hw_test                     (default if UNSET: --no-dma,
#                  i.e. AXI-Lite only; HW_TEST_ARGS="" also exercises the DMA backend)
#   HW_TEST_N      vectors per hal_hw_test run                   (default: 200)
#   BUILD_DIR      where the binaries are built                  (default: /tmp/hw_check_build)
set -u

# Root check: /dev/mem needs root, and sudo inside $(...) cannot prompt without a
# terminal. Re-run the whole script once under sudo, passing the settings through
# (an unset variable stays unset, so the --no-dma default below still applies).
if [ "$(id -u)" -ne 0 ]; then
    envs=()
    for v in HW_TEST_ARGS HW_TEST_N BUILD_DIR; do
        if [ -n "${!v+x}" ]; then envs+=("$v=${!v}"); fi
    done
    exec sudo env ${envs[@]+"${envs[@]}"} bash "$0" "$@"
fi

N=${1:-20}
case "$N" in ''|*[!0-9]*) echo "usage: $0 [N]" >&2; exit 2;; esac
VEC=${HW_TEST_N:-200}
EXTRA=${HW_TEST_ARGS---no-dma}
BUILD_DIR=${BUILD_DIR:-/tmp/hw_check_build}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TS=$(date +%Y%m%d_%H%M%S)
LOG="$ROOT/docs/hw_check_${TS}.txt"
mkdir -p "$BUILD_DIR" "$ROOT/docs"

exec > >(tee "$LOG") 2>&1

echo "# hw_check $TS on $(hostname) ($(uname -m)), git $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null) $(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null)"
echo "# hal_hw_test runs: $N, vectors per run: $VEC, extra args: '${EXTRA}'"
echo

gcc -O0 -g -o "$BUILD_DIR/test_standalone" "$ROOT/tools/test_standalone.c" || { echo "BUILD FAILED: test_standalone"; exit 3; }
gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -o "$BUILD_DIR/hal_hw_test" "$ROOT/hal/hal_hw_test.c" "$ROOT/hal/aes_gcm_hw.c" "$ROOT/hal/aes_gcm_dma.c" \
    -I"$ROOT/hal" -lcrypto -lpthread || { echo "BUILD FAILED: hal_hw_test"; exit 3; }

echo "== test_standalone x3 =="
SA_PASS=0
for i in 1 2 3; do
    out=$(sudo "$BUILD_DIR/test_standalone" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then SA_PASS=$((SA_PASS + 1)); echo "test_standalone run $i: PASS"
    else echo "test_standalone run $i: FAIL (exit $rc)"; fi
    echo "$out" | sed 's/^/    /'
done
echo

echo "== hal_hw_test x$N =="
HW_PASS=0
for i in $(seq 1 "$N"); do
    # shellcheck disable=SC2086
    out=$(sudo "$BUILD_DIR/hal_hw_test" "$VEC" "$i" $EXTRA 2>&1); rc=$?
    if [ $rc -eq 0 ]; then
        HW_PASS=$((HW_PASS + 1)); echo "hal_hw_test run $i (seed $i): PASS"
    else
        echo "hal_hw_test run $i (seed $i): FAIL (exit $rc)"
        echo "$out" | grep -E "FAIL|mismatch|error" | head -10 | sed 's/^/    /'
    fi
done
echo

echo "== summary =="
echo "test_standalone: $SA_PASS / 3 passed"
echo "hal_hw_test:     $HW_PASS / $N passed"
echo "log: $LOG"
[ "$SA_PASS" -eq 3 ] && [ "$HW_PASS" -eq "$N" ]
