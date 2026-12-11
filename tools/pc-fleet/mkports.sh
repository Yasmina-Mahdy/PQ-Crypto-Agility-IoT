#!/bin/bash
# mkports.sh N PARENT [PREFIX]  -- one macvlan port per simulated device (root)
#
#   sudo tools/pc-fleet/mkports.sh 1024 enp3s0          # mvd1 ... mvd1024 on enp3s0
#
# Each port: macvlan mode private on PARENT (ports cannot reach each other, only the wire), a fixed locally
# administered MAC 02:50:46:00:HH:LL (HH:LL = the port number), IPv6 off, no IP address, link up, and unmanaged
# by NetworkManager (udev rule NM_UNMANAGED=1 for PREFIX* and pcf-*, plus `nmcli device set PORT managed no`),
# so NetworkManager never runs DHCP on them. PARENT itself is not changed (macvlan only adds its MACs to the
# parent's address filter; past the NIC's filter size the NIC goes promiscuous, which the kernel handles itself).
#
# Idempotent: an existing port with the right parent, mode and MAC is only brought to the state above; a port of
# the same name that is something else is an error (nothing is deleted). Ports above N are left alone (rmports.sh).
#
#   sudo tools/pc-fleet/mkports.sh --rule-only          # only the NetworkManager udev rule (dryrun_veth.sh uses it)
set -euo pipefail
RULE_ONLY=0
[ "${1:-}" = --rule-only ] && { RULE_ONLY=1; set -- 1 lo; }
N=${1:?usage: mkports.sh N PARENT [PREFIX]}
PARENT=${2:?usage: mkports.sh N PARENT [PREFIX]}
PREFIX=${3:-mvd}
[ "$(id -u)" = 0 ] || { echo "mkports.sh: run as root (sudo)" >&2; exit 1; }
[[ "$N" =~ ^[0-9]+$ ]] && [ "$N" -ge 1 ] && [ "$N" -le 65535 ] || { echo "N must be 1..65535" >&2; exit 1; }
ip link show "$PARENT" >/dev/null || { echo "no interface $PARENT" >&2; exit 1; }
case "$PARENT" in "$PREFIX"[0-9]*) echo "parent $PARENT is one of the ports" >&2; exit 1;; esac

RULE=/etc/udev/rules.d/90-pc-fleet-nm-unmanaged.rules
WANT="ACTION==\"add\", SUBSYSTEM==\"net\", KERNEL==\"${PREFIX}[0-9]*|pcf-*\", ENV{NM_UNMANAGED}=\"1\""
if [ ! -f "$RULE" ] || ! grep -qxF "$WANT" "$RULE"; then
    printf '# tools/pc-fleet: simulated-device ports, never managed by NetworkManager\n%s\n' "$WANT" > "$RULE"
    udevadm control --reload-rules
    echo "wrote $RULE"
fi
[ "$RULE_ONLY" = 1 ] && exit 0
NMCLI=$(command -v nmcli || true)

mac_of() { printf '02:50:46:00:%02x:%02x' $(( $1 >> 8 )) $(( $1 & 255 )); }

made=0 kept=0
for i in $(seq 1 "$N"); do
    p="$PREFIX$i"; mac=$(mac_of "$i")
    if ip link show "$p" >/dev/null 2>&1; then
        d=$(ip -d -o link show "$p")
        if ! grep -q "macvlan mode private" <<<"$d" || ! grep -q "@$PARENT:" <<<"$d"; then
            echo "$p exists but is not a private macvlan on $PARENT: $d" >&2; exit 1
        fi
        kept=$((kept + 1))
    else
        ip link add link "$PARENT" name "$p" address "$mac" type macvlan mode private
        made=$((made + 1))
    fi
    [ -n "$NMCLI" ] && "$NMCLI" device set "$p" managed no >/dev/null 2>&1 || true
    sysctl -qw "net.ipv6.conf.$p.disable_ipv6=1" "net.ipv6.conf.$p.accept_ra=0" >/dev/null
    ip addr flush dev "$p"
    [ "$(cat /sys/class/net/$p/address)" = "$mac" ] || ip link set dev "$p" address "$mac"
    ip link set dev "$p" up
done
echo "ports ${PREFIX}1..${PREFIX}$N on $PARENT: $made created, $kept already there (private, IPv6 off, no IP, up)"
