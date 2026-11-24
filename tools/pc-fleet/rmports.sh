#!/bin/bash
# rmports.sh [PREFIX] [--purge]  -- remove every macvlan port named PREFIX<number> (default mvd) (root)
#
#   sudo tools/pc-fleet/rmports.sh            # delete mvd1, mvd2, ... (whatever exists)
#   sudo tools/pc-fleet/rmports.sh --purge    # also remove the NetworkManager udev rule mkports.sh wrote
#
# Only interfaces that are macvlans AND named PREFIX<digits> are deleted; the parent is never touched. Idempotent.
set -euo pipefail
PREFIX=mvd PURGE=0
for a in "$@"; do case "$a" in --purge) PURGE=1;; *) PREFIX=$a;; esac; done
[ "$(id -u)" = 0 ] || { echo "rmports.sh: run as root (sudo)" >&2; exit 1; }
n=0
for p in $(ls /sys/class/net); do
    [[ "$p" =~ ^${PREFIX}[0-9]+$ ]] || continue
    ip -d -o link show "$p" | grep -q " macvlan " || { echo "skip $p (not a macvlan)"; continue; }
    ip link del "$p"
    n=$((n + 1))
done
echo "removed $n ${PREFIX}* macvlan ports"
if [ "$PURGE" = 1 ] && [ -f /etc/udev/rules.d/90-pc-fleet-nm-unmanaged.rules ]; then
    rm -f /etc/udev/rules.d/90-pc-fleet-nm-unmanaged.rules
    udevadm control --reload-rules
    echo "removed /etc/udev/rules.d/90-pc-fleet-nm-unmanaged.rules"
fi
