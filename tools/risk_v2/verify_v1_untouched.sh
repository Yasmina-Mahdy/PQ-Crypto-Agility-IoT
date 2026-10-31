#!/bin/sh
# Checks archived copies and live v1 originals against the frozen manifest.
cd "$(dirname "$0")/../.." || exit 1
M=docs/risk_v1_archive/MANIFEST.sha256
bad=0
while read -r sum file; do
  if [ ! -f "$file" ]; then echo "FAIL missing  $file"; bad=$((bad+1)); continue; fi
  got=$(shasum -a 256 "$file" | cut -d' ' -f1)
  if [ "$got" = "$sum" ]; then echo "PASS $file"; else echo "FAIL changed  $file"; bad=$((bad+1)); fi
done < "$M"
if [ $bad -eq 0 ]; then echo "verify_v1_untouched: PASS"; else echo "verify_v1_untouched: FAIL ($bad)"; exit 1; fi
