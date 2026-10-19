#!/usr/bin/env bash
# regress.sh - tb_hal_axi regression matrix with pass/fail/xfail summary.
#   scripts/regress.sh xsim        (Windows, Vivado XSim)
#   scripts/regress.sh verilator   (WSL/Linux)
# A "pass" row must be N/N ok. An "xfail" row documents a known defect outside
# the RTL (the committed HAL c88eb56) and must NOT be fully ok - if it is, the
# expectation is stale and the row is reported as XPASS.
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SIM="${1:-xsim}"

MATRIX=(
  "pass |MODE=0|legacy TB order, fixed waits"
  "pass |MODE=5 LAT=0|fixed protocol, back-to-back bus"
  "pass |MODE=5 LAT=1"
  "pass |MODE=5 LAT=5"
  "pass |MODE=5 LAT=13|old race threshold"
  "pass |MODE=5 LAT=40"
  "pass |MODE=5 LAT=30 RLAT SEED=7|random bus gaps"
  "pass |MODE=5 LAT=30 RLAT SEED=99 ABORT=3|abandoned sessions"
  "pass |MODE=5 LAT=8 RLAT SEED=1234 ABORT=4 PICK=1 N=64|random order, aborts"
  "pass |MODE=5 LAT=3 PICK=2 N=16|identical sessions"
  "pass |MODE=3 LAT=0|old HAL order, nonce before INIT"
  "pass |MODE=3 LAT=5"
  "pass |MODE=4 LAT=0|decrypt"
  "xfail|MODE=1 LAT=20|committed HAL: nonce written after INIT"
  "xfail|MODE=2 LAT=20|committed HAL decrypt: nonce after INIT, no DEC bit"
)

cd "$HERE"
python -I scripts/gen_vectors.py build --seed 1 >/dev/null 2>&1 || python3 -I scripts/gen_vectors.py build --seed 1 >/dev/null
if [ "$SIM" = xsim ]; then bash scripts/sim.sh compile >/dev/null || exit 1; fi

np=0; nf=0; nx=0; nxp=0
printf '%-6s %-7s %-55s %s\n' RESULT EXPECT ARGS DETAIL
for row in "${MATRIX[@]}"; do
  exp="$(echo "${row%%|*}" | tr -d ' ')"; rest="${row#*|}"; args="${rest%%|*}"
  if [ "$SIM" = xsim ]; then
    line=$(bash scripts/sim.sh run "$args QUIET" regress_tmp | grep RESULT)
  else
    pa=""; for a in $args; do pa="$pa +$a"; done
    line=$(bash scripts/verilator.sh "$pa +QUIET" | grep RESULT)
  fi
  ok=$(echo "$line" | sed -n 's/.*: \([0-9]*\)\/\([0-9]*\) ok.*/\1 \2/p')
  set -- $ok; full=$([ -n "$1" ] && [ "$1" = "$2" ] && echo 1 || echo 0)
  if   [ "$exp" = pass  ] && [ $full = 1 ]; then r=PASS;  np=$((np+1))
  elif [ "$exp" = pass  ];                  then r=FAIL;  nf=$((nf+1))
  elif [ $full = 0 ];                       then r=XFAIL; nx=$((nx+1))
  else                                           r=XPASS; nxp=$((nxp+1)); fi
  printf '%-6s %-7s %-55s %s\n' "$r" "$exp" "$args" "${1:-?}/${2:-?} ok"
done
echo "SUMMARY [$SIM]: $np pass, $nf fail, $nx xfail (expected), $nxp xpass"
[ $nf -eq 0 ] && [ $nxp -eq 0 ]
