#!/bin/sh
# Steps 1+3 of PYNQ setup (needs root). Rules are added only if missing.
set -e
/home/group01/Desktop/pq-pcfleet/tools/pc-fleet/rmports.sh
echo "macvlan left: $(ip -d link show type macvlan | grep -c macvlan || true)"
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -C POSTROUTING -s 192.168.2.0/24 -o wlp4s0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 192.168.2.0/24 -o wlp4s0 -j MASQUERADE
iptables -C FORWARD -i enp3s0 -o wlp4s0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i enp3s0 -o wlp4s0 -j ACCEPT
iptables -C FORWARD -i wlp4s0 -o enp3s0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -A FORWARD -i wlp4s0 -o enp3s0 -m state --state RELATED,ESTABLISHED -j ACCEPT
echo "--- nat POSTROUTING"; iptables -t nat -S POSTROUTING
echo "--- FORWARD"; iptables -S FORWARD
