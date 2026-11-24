#!/bin/bash
# setcaps.sh [RIG]  -- let the device binaries (and the x86 gateway, for the veth dry run) open raw sockets (root)
#
#   sudo tools/pc-fleet/setcaps.sh                 # RIG = build/pc-fleet/rig
#
# cap_net_raw+ep on RIG/device_dev*_{small,fast,} and RIG/gateway. Relinking a binary (build.py) drops the
# capability, so run this again after every build. fleet.py checks it before it starts.
set -euo pipefail
RIG=${1:-$(cd "$(dirname "$0")/../.." && pwd)/build/pc-fleet/rig}
[ "$(id -u)" = 0 ] || { echo "setcaps.sh: run as root (sudo)" >&2; exit 1; }
[ -d "$RIG" ] || { echo "no rig at $RIG (python3 tools/pc-fleet/build.py first)" >&2; exit 1; }
n=0
for f in "$RIG"/device_dev* "$RIG"/gateway; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    setcap cap_net_raw+ep "$f"
    n=$((n + 1))
done
echo "cap_net_raw+ep on $n binaries in $RIG"
getcap "$RIG/gateway" "$RIG/device_dev001_small" 2>/dev/null || true
