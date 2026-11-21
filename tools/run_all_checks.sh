#!/usr/bin/env bash
# One-command check: copy the repo to a scratch dir OUTSIDE it, build, run ctest.
#   tools/run_all_checks.sh
# Environment:
#   EXTERN_DIR  directory holding BUILT extern/libsodium and extern/liboqs to use
#               instead of the repo's own extern/ (default: repo extern/)
#   KEEP=1      keep the scratch dir
# The repo is never modified (ca/ is left alone; add_subdirectory(ca) is removed in
# the copy only, because ca/CMakeLists.txt lists a nonexistent src/ca.c).
# Exits non-zero on any build/test failure, or if fewer tests ran than expected.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/pqc-checks.XXXXXX")"
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$SCRATCH"' EXIT

# Tests that MUST be registered and pass: the 8 original ones, test_kdf_binding,
# and the new integration tests. Keep this list in step with the CMake files.
REQUIRED_TESTS="test_kem test_kdf test_utils test_aead test_hal_equiv test_hal_fallback
multi_session_stress test_seq_exhaustion test_kdf_binding test_hw_oversize
test_aead_null test_session_wipe test_e2e_loopback test_multi_thread test_failure_cases
test_fpga_state test_board_config test_keccak_board test_keccak_suspend test_hal_reprobe test_dma_irq test_aes_dma_irq test_dma_buf test_keccak_irq test_sw_aes_noinit test_hal_probe_log test_load_overlay test_fpga_swap test_keccak_sreset test_aes_sreset test_fpga_setup test_reg_bounds test_reg_bounds_keccak test_reg_bounds_hw test_dma_cached_mode"

EXTERN_SRC="${EXTERN_DIR:-$REPO/extern}"
if [ -z "${EXTERN_DIR:-}" ] && [ ! -f "$REPO/extern/libsodium/configure.ac" ]; then
    echo "[checks] initialising submodules"
    git -C "$REPO" submodule update --init extern/libsodium extern/liboqs
fi

echo "[checks] copying repo to $SCRATCH"
tar -C "$REPO" --exclude=.git --exclude=./extern --exclude=./build --exclude='./data' -cf - . | tar -C "$SCRATCH" -xf -
mkdir -p "$SCRATCH/extern"
cp -a "$EXTERN_SRC/libsodium" "$EXTERN_SRC/liboqs" "$SCRATCH/extern/"
# wolfSSL (installed headers + libwolfssl.a, small) is only needed by the Crypto API conformance tests; without it that half is SKIPPED loudly
[ -d "$EXTERN_SRC/wolfssl/install" ] && { mkdir -p "$SCRATCH/extern/wolfssl"; cp -a "$EXTERN_SRC/wolfssl/install" "$SCRATCH/extern/wolfssl/"; }

for lib in extern/libsodium/src/libsodium/.libs/libsodium.a extern/liboqs/build/lib/liboqs.a; do
    [ -f "$SCRATCH/$lib" ] || { echo "[checks] FAIL: $lib not built (build libsodium and liboqs first, or set EXTERN_DIR)"; exit 2; }
done

sed -i '/add_subdirectory(ca)/d' "$SCRATCH/CMakeLists.txt"

echo "[checks] configure + build"
cmake -S "$SCRATCH" -B "$SCRATCH/build" -DBUILD_TESTING=ON >"$SCRATCH/cmake.log" 2>&1 || { cat "$SCRATCH/cmake.log"; exit 1; }
cmake --build "$SCRATCH/build" -j"$(nproc)" >"$SCRATCH/build.log" 2>&1 || { tail -40 "$SCRATCH/build.log"; exit 1; }

echo "[checks] ctest"
cd "$SCRATCH/build"
ctest --output-on-failure 2>&1 | tee "$SCRATCH/ctest.log"
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "[checks] FAIL: ctest reported failures"; exit 1; }

missing=0
for t in $REQUIRED_TESTS; do
    grep -Eq "Test +#[0-9]+: $t \.+ +Passed" "$SCRATCH/ctest.log" || { echo "[checks] FAIL: required test not run/passed: $t"; missing=1; }
done
[ "$missing" -eq 0 ] || exit 1
ran=$(grep -Ec "Test +#[0-9]+:" "$SCRATCH/ctest.log")
echo "[checks] OK: $ran tests passed (required: $(echo $REQUIRED_TESTS | wc -w))"

# W10 benchmark tool: tiny pc dry run into a temp folder, then the schema check (CSV columns, no empty/NaN values,
# median within min/max, skipped.csv reasons, metadata complete). Never touches hardware (--board pc).
echo "[checks] benchmark tool smoke (pc, schema)"
python3 "$SCRATCH/tools/pq_benchmark.py" --smoke >"$SCRATCH/bench_smoke.log" 2>&1 || { tail -40 "$SCRATCH/bench_smoke.log"; echo "[checks] FAIL: benchmark smoke"; exit 1; }
tail -1 "$SCRATCH/bench_smoke.log"
# --board names: every PQ_BOARD preset is accepted by both benchmark front ends, anything else is refused (no hardware: the
# hardware backends are skipped on a PC host whatever the board name).
echo "[checks] benchmark --board names (pqbench + pq_benchmark.py)"
PQB="$SCRATCH/build/pqbench/pqbench"
[ -x "$PQB" ] || { echo "[checks] FAIL: pqbench not built by the smoke run ($PQB)"; exit 1; }
for b in pc kr260 kr260_combined pynqz2; do
    "$PQB" list --board "$b" >"$SCRATCH/pqb_$b.log" 2>&1 || { tail -5 "$SCRATCH/pqb_$b.log"; echo "[checks] FAIL: pqbench list --board $b"; exit 1; }
    python3 "$SCRATCH/tools/pq_benchmark.py" --help | grep -q "kr260_combined" || { echo "[checks] FAIL: pq_benchmark.py --help does not list kr260_combined"; exit 1; }
done
"$PQB" list --board bogus >/dev/null 2>&1 && { echo "[checks] FAIL: pqbench accepted --board bogus"; exit 1; }
python3 "$SCRATCH/tools/pq_benchmark.py" --board bogus --list-backends >/dev/null 2>&1 && { echo "[checks] FAIL: pq_benchmark.py accepted --board bogus"; exit 1; }
python3 "$SCRATCH/tools/pq_benchmark.py" --board kr260_combined --list-backends >"$SCRATCH/bench_kc.log" 2>&1 || { tail -20 "$SCRATCH/bench_kc.log"; echo "[checks] FAIL: pq_benchmark.py --board kr260_combined --list-backends"; exit 1; }
grep -q "^INFO,board,kr260_combined" "$SCRATCH/pqb_kr260_combined.log" || { echo "[checks] FAIL: pqbench list --board kr260_combined did not report the board"; head -5 "$SCRATCH/pqb_kr260_combined.log"; exit 1; }

# Crypto API: surface check (same functions/signatures/constants in crypto_api.c and crypto_api_wolf.c) and conformance tests
# (one source, two backends: NIST CAVP + independent vectors, then cross-backend record files in both directions).
# Without wolfSSL the wolf half prints "SKIPPED: wolfSSL not found" and only the libsodium half runs.
echo "[checks] Crypto API surface (nm + typed function pointers)"
bash "$SCRATCH/tools/check_api_surface.sh" >"$SCRATCH/api_surface.log" 2>&1 || { cat "$SCRATCH/api_surface.log"; echo "[checks] FAIL: Crypto API surface check"; exit 1; }
grep -E "^(PASS|INFO|SKIPPED|API SURFACE)" "$SCRATCH/api_surface.log"
echo "[checks] Crypto API conformance (libsodium/liboqs vs wolfCrypt, both directions)"
bash "$SCRATCH/tools/run_conformance.sh" >"$SCRATCH/conformance.log" 2>&1 || { grep -E "FAIL|FAILED|\[|error" "$SCRATCH/conformance.log" | head -60; echo "[checks] FAIL: Crypto API conformance"; exit 1; }
grep -E "^(RESULT|SKIPPED|checked|CONFORMANCE)" "$SCRATCH/conformance.log"
