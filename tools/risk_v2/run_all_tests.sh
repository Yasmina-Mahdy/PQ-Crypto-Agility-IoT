#!/bin/sh
# Build and run every v2 test; last line is the summary STATE.md quotes.
# Unit tests need only a C compiler. Crypto-backed tests (real Crypto API) need libsodium + liboqs: if they are not
# installed they are reported as SKIPPED (never as passed). Set PREFIX=/path to point at a non-standard install.
cd "$(dirname "$0")/../.." || exit 1
out=$(make -s -C risk_v2 test 2>&1); rc=$?
echo "$out"
skipped=0
if make -s -C risk_v2 crypto-available >/dev/null 2>&1; then
  cout=$(make -s -C risk_v2 test-crypto 2>&1); crc=$?
  echo "$cout" | grep -v 'build_nonce\|\^~\|warning generated\|warnings generated'
  out="$out
$cout"; [ $crc -ne 0 ] && rc=$crc
else
  echo "SKIP crypto tests (libsodium/liboqs not found; set PREFIX=...)"; skipped=1
fi
if sh tools/risk_v2/check_portable_core.sh >/dev/null 2>&1; then l="PASS NFR-9_core_is_iso_c11"; else l="FAIL NFR-9_core_is_iso_c11"; fi
echo "$l"; out="$out
$l"
p=$(echo "$out" | grep -c '^PASS '); f=$(echo "$out" | grep -c '^FAIL ')
[ $rc -ne 0 ] && [ "$f" -eq 0 ] && f=1   # build error or crash counts as a failure
echo "RV2 SUMMARY: $p passed, $f failed, $skipped skipped-suites ($(date +%Y-%m-%d))"
[ "$f" -eq 0 ] && [ $rc -eq 0 ]
