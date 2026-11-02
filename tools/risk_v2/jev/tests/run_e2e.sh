#!/bin/sh
# End-to-end Phase 7 test: C engine + wire + label adapter + the REAL enroll_type.py + the MOCK Jev server (keyword fake, not the model).
# Needs a C compiler and python3 (Linux/WSL). Never contacts the real Open-Jev server: it only uses 127.0.0.1:$MOCK_PORT.
#   sh tools/risk_v2/jev/tests/run_e2e.sh
cd "$(dirname "$0")/../../../.." || exit 1
ROOT=$(pwd)
MOCK_PORT=${MOCK_PORT:-8792}
WORK=${TMPDIR:-/tmp}/rv2_e2e.$$
mkdir -p "$WORK"
make -s -C risk_v2 >/dev/null || { echo "FAIL build"; exit 1; }
CFL="-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -O1"
cc $CFL -Wno-error=misleading-indentation -Irisk_v2/include -Irisk_v2/src/core -Itests/risk_v2/unit -DRV2_ROOT="\"$ROOT\"" -o "$WORK/e2e" tests/risk_v2/e2e/e2e_unknown_type.c risk_v2/build/librisk_v2.a -lpthread -lm || { echo "FAIL compile e2e"; exit 1; }
python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >/dev/null 2>&1 &
MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$WORK"' EXIT
i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$MOCK_PORT),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 50 ] && { echo "FAIL mock server did not start"; exit 1; }; sleep 0.1; done
RV2_E2E_PY=python3 RV2_E2E_SCRIPT="$ROOT/tools/risk_v2/jev/enroll_type.py" RV2_E2E_WORK="$WORK/work" \
RV2_E2E_LOADER="$ROOT/risk_v2/build/rv2_registry_report" JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone" PYTHONDONTWRITEBYTECODE=1 \
  "$WORK/e2e"
