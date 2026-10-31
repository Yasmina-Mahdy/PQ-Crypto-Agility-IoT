#!/bin/bash
# Load the AES-GCM or the Keccak design on the KR260 and record which one is loaded. Run as root.
#
#   scripts/fpga_swap.sh aes       AES-GCM (stage 2, with DMA): fpga_manager + u-dma-buf udmabuf0=1 MiB, sync_mode 2
#   scripts/fpga_swap.sh keccak    Keccak: the xmutil app "keccak" (its overlay creates udmabuf0)
#   scripts/fpga_swap.sh status    print the recorded design
#
# Used by the gateway (--fpga-swap) to switch at run time, and by hand. The two designs are separate full
# bitstreams at overlapping addresses with no ID register, so the HALs rely on the state file this script
# writes (hal/fpga_state.h): "none" before anything is unloaded, the design's name only after it loaded.
# Prints the time the switch took. Exit status 0 = loaded.
#
# Env: PQ_FPGA_STATE_FILE (default /run/pq_fpga_personality), UDMABUF_KO (u-dma-buf.ko; default: the
#      first of /opt/u-dma-buf/u-dma-buf.ko, ~$SUDO_USER/stage2/udmabuf/u-dma-buf.ko), GCM_FIRMWARE
#      (in /lib/firmware, default gcm_stage2_bootgen.bin), KECCAK_APP (default keccak), UDMABUF_BYTES (1048576).
set -u
STATE=${PQ_FPGA_STATE_FILE:-/run/pq_fpga_personality}
GCM_FIRMWARE=${GCM_FIRMWARE:-gcm_stage2_bootgen.bin}
KECCAK_APP=${KECCAK_APP:-keccak}
UDMABUF_BYTES=${UDMABUF_BYTES:-1048576}
FPGA=/sys/class/fpga_manager/fpga0

if [ -z "${UDMABUF_KO:-}" ]; then
    home=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)
    for k in /opt/u-dma-buf/u-dma-buf.ko "$home/stage2/udmabuf/u-dma-buf.ko"; do [ -f "$k" ] && { UDMABUF_KO=$k; break; }; done
fi

say()  { echo "fpga_swap: $*" >&2; }
die()  { say "$*"; exit 1; }
now()  { date +%s%3N; }

case "${1:-}" in
    status) cat "$STATE" 2>/dev/null || echo "unknown (no $STATE)"; exit 0 ;;
    aes|keccak) ;;
    *) echo "usage: $0 aes | keccak | status" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || die "must run as root"
[ -n "${UDMABUF_KO:-}" ] && [ -f "$UDMABUF_KO" ] || die "u-dma-buf.ko not found (set UDMABUF_KO)"

t0=$(now)
echo none > "$STATE" || die "cannot write $STATE"
xmutil unloadapp >/dev/null 2>&1 || true
rmmod u_dma_buf >/dev/null 2>&1 || true

if [ "$1" = aes ]; then
    insmod "$UDMABUF_KO" "udmabuf0=$UDMABUF_BYTES" || die "insmod u-dma-buf failed"
    for _ in $(seq 50); do [ -e /sys/class/u-dma-buf/udmabuf0/sync_mode ] && break; sleep 0.02; done
    echo 2 > /sys/class/u-dma-buf/udmabuf0/sync_mode || die "cannot set sync_mode 2"
    [ -f "/lib/firmware/$GCM_FIRMWARE" ] || die "/lib/firmware/$GCM_FIRMWARE missing"
    echo 0 > "$FPGA/flags" || die "cannot set $FPGA/flags"
    echo "$GCM_FIRMWARE" > "$FPGA/firmware" || die "loading $GCM_FIRMWARE failed"
else
    insmod "$UDMABUF_KO" || die "insmod u-dma-buf failed"
    xmutil loadapp "$KECCAK_APP" >/dev/null 2>&1 || die "xmutil loadapp $KECCAK_APP failed"
    for _ in $(seq 100); do [ -e /dev/udmabuf0 ] && break; sleep 0.02; done
    [ -e /dev/udmabuf0 ] || die "the $KECCAK_APP overlay did not create /dev/udmabuf0"
fi
st=$(cat "$FPGA/state" 2>/dev/null)
[ "$st" = operating ] || die "fpga0 state is '$st', not operating"
echo "$1" > "$STATE"
say "$1 loaded in $(( $(now) - t0 )) ms"
