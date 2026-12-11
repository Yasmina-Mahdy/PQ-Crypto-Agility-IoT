#!/usr/bin/env bash
# One-command check: copy the repo to a scratch dir OUTSIDE it, build, run ctest.
#   tools/run_all_checks.sh
# Environment:
#   EXTERN_DIR  directory holding BUILT extern/libsodium and extern/liboqs to use
#               instead of the repo's own extern/ (default: repo extern/)
#   PQ_OPENSSL_PREFIX / PQ_LIBOQS_PREFIX  the unaccelerated OpenSSL / liboqs of tools/build_openssl.sh / build_liboqs.sh
#               (default unset: system OpenSSL and the repo's extern/liboqs, as before)
#   KEEP=1      keep the scratch dir
#   WOLFSSL_SRC_CACHE  wolfSSL source tree for the wolfCrypt half of the kdf known-answer tests
#               (default: the Makefile's $HOME/.cache/pq-crypto-agility-iot/wolfssl-src)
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
test_fpga_state test_board_config test_keccak_board test_keccak_suspend test_hal_reprobe test_dma_irq test_aes_dma_irq test_dma_buf test_keccak_irq test_sw_aes_noinit test_hal_probe_log test_load_overlay test_fpga_swap test_keccak_sreset test_aes_sreset test_fpga_setup test_reg_bounds test_reg_bounds_keccak test_reg_bounds_hw test_dma_cached_mode test_state_preset_guard test_pollwin test_keccak_dma_cached test_sw_baseline test_hw_queue_aes test_hw_queue_keccak test_calibrate_thresholds test_percall_aes test_hw_queue_keccak_async test_keccak_fastpath test_lifetime_lock test_lock_before_reset test_exit_stats test_hal_timing"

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
# PQ_OPENSSL_PREFIX / PQ_LIBOQS_PREFIX (tools/build_openssl.sh, tools/build_liboqs.sh): build and test against the unaccelerated prefixes
cmake -S "$SCRATCH" -B "$SCRATCH/build" -DBUILD_TESTING=ON ${PQ_OPENSSL_PREFIX:+-DPQ_OPENSSL_PREFIX="$PQ_OPENSSL_PREFIX"} ${PQ_LIBOQS_PREFIX:+-DPQ_LIBOQS_PREFIX="$PQ_LIBOQS_PREFIX"} >"$SCRATCH/cmake.log" 2>&1 || { cat "$SCRATCH/cmake.log"; exit 1; }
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
# --queue (bounded-wait queue ON, stand-in engine on pc): valid CSV, every row tier=hardware + mode=queue, counters present
echo "[checks] benchmark --queue smoke (pc stand-in, schema, labels)"
python3 "$SCRATCH/tools/pq_benchmark.py" --smoke --queue --out "$SCRATCH/bench_queue" >"$SCRATCH/bench_queue.log" 2>&1 || { tail -40 "$SCRATCH/bench_queue.log"; echo "[checks] FAIL: benchmark --queue smoke"; exit 1; }
python3 - "$SCRATCH/bench_queue/raw.csv" <<'PY' || { echo "[checks] FAIL: --queue rows not labelled / no counters"; exit 1; }
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
assert rows and all(r["tier"] == "hardware" and r["mode"] == "queue" and r["backend"] == "hw_queue" for r in rows), "labels"
assert all(int(r["hw_calls"]) + int(r["fallbacks"]) + int(r["below_threshold_calls"]) > 0 and int(r["thr_max_wait_us"]) > 0 for r in rows), "counters/thresholds"
PY
python3 "$SCRATCH/tools/pq_benchmark.py" --queue --only pq --board pc --no-build >/dev/null 2>&1 && { echo "[checks] FAIL: --queue accepted --only pq"; exit 1; }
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

# kdf_derive known-answer tests: the recipes of the Makefile targets test-kdf-kat and test-kdf-kat-pq, built here directly
# (the root Makefile is not run: its prerequisites would rebuild extern/ in this copy). One test source per target, two
# backends each: kdf.c (libsodium) and crypto_api_wolf.c with the DEVICE wolfcrypt_min config (as the ESP32 builds it).
# Keep in step with those two Makefile targets. The wolf half needs the wolfSSL source cache (make deps-wolfssl);
# without it that half prints SKIPPED and only the libsodium half runs, as for the conformance tests above.
echo "[checks] kdf_derive known-answer tests (test-kdf-kat, test-kdf-kat-pq; libsodium and wolfCrypt)"
cd "$SCRATCH"
KAT="$SCRATCH/build/kdf_kat"; mkdir -p "$KAT"
KAT_INC="-I. -I./session-management -I./ca/include -I./risk/include -I./risk/optional -I./Crypto/include -Iextern/libsodium/install/include -Iextern/liboqs/build/include"
WOLFSSL_SRC_CACHE="${WOLFSSL_SRC_CACHE:-$HOME/.cache/pq-crypto-agility-iot/wolfssl-src}"
kat_run() {   # name binary: run it, show its last line, fail the checks on a non-zero exit
    "$2" >"$KAT/$1.log" 2>&1 || { tail -30 "$KAT/$1.log"; echo "[checks] FAIL: $1"; exit 1; }
    echo "PASS $1: $(tail -1 "$KAT/$1.log")"
}
for t in kdf_kat kdf_kat_pq; do
    cc -Wall -Wextra -std=gnu11 -D_FILE_OFFSET_BITS=64 $KAT_INC -o "$KAT/test_${t}_sodium" "tests/test_${t}.c" Crypto/src/kdf.c Crypto/src/utils.c \
        -Lextern/libsodium/install/lib -Wl,-Bstatic -lsodium -Wl,-Bdynamic >"$KAT/build_${t}_sodium.log" 2>&1 \
        || { cat "$KAT/build_${t}_sodium.log"; echo "[checks] FAIL: build test_${t}_sodium"; exit 1; }
    kat_run "test_${t}_sodium" "$KAT/test_${t}_sodium"
done
if [ -d "$WOLFSSL_SRC_CACHE/wolfcrypt/src" ]; then
    WOLF_SRCS=$(grep -E '^[a-z0-9_]+$' wolfcrypt_min/sources.txt | sed "s#.*#$WOLFSSL_SRC_CACHE/wolfcrypt/src/&.c#")
    WOLF_TRUST="trust/src/der_min.c trust/src/trust_verify.c trust/src/csr.c trust/src/codec.c trust/port/posix/trust_port_posix.c trust/src/trust_backend_wolfssl.c"
    WOLF_FLAGS="-std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -I. -I./session-management -I./Crypto/include -I./firmware/esp32_console/components/wolfcrypt_min/include -I./wolfcrypt_min -I$WOLFSSL_SRC_CACHE"
    for t in kdf_kat kdf_kat_pq; do
        extra=""; [ "$t" = kdf_kat_pq ] && extra="-DDEVICE_PQ_KEM -Iextern/liboqs/build/include"   # WOLF_DEV_CFLAGS in the Makefile
        cc $WOLF_FLAGS $extra -o "$KAT/test_${t}_wolf" "tests/test_${t}.c" Crypto/src/crypto_api_wolf.c $WOLF_TRUST $WOLF_SRCS -lm -lpthread \
            >"$KAT/build_${t}_wolf.log" 2>&1 || { tail -30 "$KAT/build_${t}_wolf.log"; echo "[checks] FAIL: build test_${t}_wolf"; exit 1; }
        kat_run "test_${t}_wolf" "$KAT/test_${t}_wolf"
    done
else
    echo "SKIPPED: wolfSSL source cache not found ($WOLFSSL_SRC_CACHE; make deps-wolfssl) - the wolfCrypt half of the kdf known-answer tests is NOT run"
fi
