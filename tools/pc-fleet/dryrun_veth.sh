#!/bin/bash
# dryrun_veth.sh up [N] | down  -- a cable inside the PC for the dry run (root)
#
#   sudo tools/pc-fleet/dryrun_veth.sh up 64     # veth pcf-gw <-> pcf-dev, macvlans mvd1..mvd64 on pcf-dev
#   sudo tools/pc-fleet/dryrun_veth.sh down      # remove the macvlans and the veth pair
#
# pcf-gw is where the x86 gateway listens (fleet.py --local-gateway pcf-gw), pcf-dev plays the PC's enp3s0 (the
# parent of the device ports). Both ends: IPv6 off, no IP, unmanaged by NetworkManager (udev rule written by
# mkports.sh covers pcf-*). Nothing else on the machine is touched.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "dryrun_veth.sh: run as root (sudo)" >&2; exit 1; }
case "${1:-}" in
up)
    N=${2:-64}
    "$HERE/mkports.sh" --rule-only          # the udev rule first, so NetworkManager never takes the veth
    if ! ip link show pcf-gw >/dev/null 2>&1; then
        ip link add pcf-gw type veth peer name pcf-dev
    fi
    for p in pcf-gw pcf-dev; do
        command -v nmcli >/dev/null && nmcli device set "$p" managed no >/dev/null 2>&1 || true
        sysctl -qw "net.ipv6.conf.$p.disable_ipv6=1" "net.ipv6.conf.$p.accept_ra=0" >/dev/null
        ip addr flush dev "$p"
        ip link set dev "$p" up
    done
    "$HERE/mkports.sh" "$N" pcf-dev mvd
    "$HERE/setcaps.sh"
    ip -br link show pcf-gw; ip -br link show pcf-dev
    ;;
down)
    "$HERE/rmports.sh" mvd
    ip link show pcf-gw >/dev/null 2>&1 && ip link del pcf-gw && echo "removed veth pcf-gw/pcf-dev" || echo "no veth pcf-gw"
    ;;
*) echo "usage: dryrun_veth.sh up [N] | down" >&2; exit 2;;
esac
