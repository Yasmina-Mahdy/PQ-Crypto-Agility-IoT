#!/usr/bin/env bash
# Run the Crypto API conformance tests (build first with tools/build_conformance.sh; this script does that itself).
#
#   tools/run_conformance.sh                 build, run conf_sodium and conf_wolf, then the cross-backend files in BOTH directions
#   tools/run_conformance.sh --emit FILE     (e.g. on the PYNQ) run conf_sodium's own tests, then write its records to FILE
#                                            and, if the wolf half exists, to FILE.wolf; copy the files to the PC
#   tools/run_conformance.sh --check FILE    check records written elsewhere with BOTH binaries (use this on the PC)
# Env: DEPS, OUT, HAL_OPENSSL, CC as in tools/build_conformance.sh.
#
# Cross-backend: conf_sodium --emit s.txt -> conf_wolf --check s.txt, and conf_wolf --emit w.txt -> conf_sodium --check w.txt.
# Both backends define the same function names, so they cannot live in one binary; the text files carry key, iv_seed,
# seq_num, plaintext, ciphertext||tag, KDF inputs/outputs, HMAC, KEM and signature records, plus tampered cases with the
# error code each backend returned.
#
# Next PYNQ board session (software only: no /dev/mem, no FPGA, no PYNQ; PQ_BOARD not needed):
#   on the board:  DEPS=$HOME/pq-deps/armv7 tools/run_conformance.sh --emit /tmp/pynq_conf.txt
#                  (builds both binaries natively, runs all test groups on armv7, writes /tmp/pynq_conf.txt and /tmp/pynq_conf.txt.wolf)
#   on the PC:     scp xilinx@192.168.2.99:/tmp/pynq_conf.txt* . ; tools/run_conformance.sh --check pynq_conf.txt ; tools/run_conformance.sh --check pynq_conf.txt.wolf
# Exit status: 0 only if every test passes. If wolfSSL is missing the wolf half prints "SKIPPED: wolfSSL not found" and is not run.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${OUT:-$REPO/build/conformance}"
export OUT
MODE=all; FILE=""
case "${1:-}" in --emit) MODE=emit; FILE="${2:?FILE}";; --check) MODE=check; FILE="${2:?FILE}";; "") ;; *) echo "usage: $0 [--emit FILE | --check FILE]" >&2; exit 2;; esac
bash "$REPO/tools/build_conformance.sh" || exit 1
S="$OUT/conf_sodium"; W="$OUT/conf_wolf"
HAVE_W=1; [ -x "$W" ] || { HAVE_W=0; echo "SKIPPED: wolfSSL not found - the wolfCrypt half and both cross-backend directions are NOT run"; }
rc=0
run() { echo "---- $*"; "$@" || { echo "FAILED: $*"; rc=1; }; }
case "$MODE" in
  all)
    run "$S"
    [ $HAVE_W = 1 ] && run "$W"
    if [ $HAVE_W = 1 ]; then
      run "$S" --emit "$OUT/records_sodium.txt"; run "$W" --check "$OUT/records_sodium.txt"
      run "$W" --emit "$OUT/records_wolf.txt";   run "$S" --check "$OUT/records_wolf.txt"
    fi ;;
  emit)
    run "$S"
    run "$S" --emit "$FILE"
    [ $HAVE_W = 1 ] && { run "$W"; run "$W" --emit "$FILE.wolf"; } ;;
  check)
    run "$S" --check "$FILE"
    [ $HAVE_W = 1 ] && run "$W" --check "$FILE" ;;
esac
if [ $rc = 0 ]; then echo "CONFORMANCE: ALL PASSED"; else echo "CONFORMANCE: FAILURES (see above)"; fi
exit $rc
