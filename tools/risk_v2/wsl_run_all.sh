#!/bin/sh
# Run the whole v2 suite from a LF copy of the working tree, for Windows checkouts.
# Why: with core.autocrlf=true the Windows working tree has CRLF line endings, which breaks string-replace tests (bad_policy_bad_epoch) and the v1 hash
# checks when the suite is run straight from /mnt/c. This script copies risk_v2, tests/risk_v2, tools/risk_v2, docs/risk_v2 (and the dirs the check scripts need)
# (plus Crypto, hal, session-management, which the crypto tests build from) to ~/rv2work with CRLF removed, builds, and runs everything. It changes nothing in the repo.
#   wsl -d Ubuntu -- sh /mnt/c/Users/admin/Desktop/PQ-Crypto-Agility-IoT/tools/risk_v2/wsl_run_all.sh
# libsodium and liboqs: set PREFIX to an install of both (default ~/local). Without them the crypto-backed tests are reported as SKIPPED, never as passed.
SRC=$(cd "$(dirname "$0")/../.." && pwd)
DST=${RV2_WORK:-$HOME/rv2work}
mkdir -p "$DST"
for d in risk_v2 tests/risk_v2 tools/risk_v2 docs/risk_v2 Crypto hal session-management; do
  mkdir -p "$DST/$d"
  (cd "$SRC/$d" && find . -type f -not -path './build/*' -not -path '*/__pycache__/*' -not -path '*/jev_cache/*' -not -path '*/results*' -not -name '*.pyc') | while read -r f; do
    mkdir -p "$DST/$d/$(dirname "$f")"
    sed 's/\r$//' "$SRC/$d/$f" > "$DST/$d/$f.tmp" && mv "$DST/$d/$f.tmp" "$DST/$d/$f"
  done
done
chmod +x "$DST"/tools/risk_v2/*.sh "$DST"/tools/risk_v2/jev/tests/*.sh 2>/dev/null
cd "$DST" || exit 1
export PREFIX=${PREFIX:-$HOME/local}
make -s -C risk_v2 clean >/dev/null 2>&1
# The unit suite stops at the first failing binary; run every binary so one known failure does not hide the rest.
make -s -C risk_v2 all >/dev/null 2>&1
make -C risk_v2 -k test > /tmp/rv2_unit.txt 2>&1
tp=0; tf=0
for t in risk_v2/build/test_*; do
  [ -x "$t" ] || continue
  timeout 120 "./$t" > /tmp/rv2_one.txt 2>&1
  p=$(grep -c '^PASS ' /tmp/rv2_one.txt); f=$(grep -c '^FAIL ' /tmp/rv2_one.txt); tp=$((tp+p)); tf=$((tf+f))
  [ "$f" != 0 ] && { echo "$t: $f failed"; grep '^FAIL ' /tmp/rv2_one.txt; }
done
echo "UNIT: $tp passed, $tf failed"
if make -s -C risk_v2 crypto-available >/dev/null 2>&1; then
  make -C risk_v2 test-crypto > /tmp/rv2_crypto.txt 2>&1
  echo "CRYPTO: $(grep -c '^PASS ' /tmp/rv2_crypto.txt) passed, $(grep -c '^FAIL ' /tmp/rv2_crypto.txt) failed"; grep '^FAIL ' /tmp/rv2_crypto.txt
else
  echo "CRYPTO: SKIPPED (libsodium/liboqs not found under PREFIX=$PREFIX)"
fi
sh tools/risk_v2/check_portable_core.sh
sh tools/risk_v2/status_check.sh
echo "-- Phase 7 end to end (real enroll_type.py + MOCK Jev server)"
sh tools/risk_v2/jev/tests/run_e2e.sh
echo "-- Python tests"
(cd tools/risk_v2/jev && RV2_REGISTRY_REPORT="$DST/risk_v2/build/rv2_registry_report" PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests 2>&1 | tail -4)
