#!/bin/bash
# Load the AES-GCM or the Keccak design on the KR260 and record which one is loaded. Run as root.
#
#   scripts/fpga_swap.sh aes       AES-GCM (stage 2, with DMA): the xmutil app "aes" (hal/board/aes.dtso: 100 MHz,
#                                  creates udmabuf0 = 1 MiB), then sync_mode 2
#   scripts/fpga_swap.sh keccak    Keccak: the xmutil app "keccak" (hal_keccak/board/keccak.dtso: 250 MHz,
#                                  creates udmabuf0 = 4 MiB)
#   scripts/fpga_swap.sh status    print the recorded design
#
# Both designs go through xmutil/dfx-mgr so that each one's overlay sets the PL clock (pl_clk0) it was built
# for. A bitstream does not set that clock: loading AES-GCM raw after Keccak ran it at 250 MHz instead of 100 MHz
# and its first register access hung the board (docs/fpga_swap_board_hang.md). After loading, the clock is read
# back and a mismatch fails the load (the state stays "none", so no HAL touches the PL).
#
# Used by the gateway (--fpga-swap) to switch at run time, and by hand. The two designs are separate full
# bitstreams at overlapping addresses with no ID register, so the HALs rely on the state file this script
# writes (hal/fpga_state.h): "none" before anything is unloaded, the design's name only after it loaded.
# Prints the time the switch took. Exit status 0 = loaded.
#
# One-time setup on the board: sudo sh hal/board/setup_aes_on_board.sh   (installs the "aes" app)
#                              sudo sh hal_keccak/board/setup_on_board.sh (installs the "keccak" app)
#
# Env: PQ_FPGA_STATE_FILE (default /run/pq_fpga_personality), UDMABUF_KO (u-dma-buf.ko; default: the
#      first of /opt/u-dma-buf/u-dma-buf.ko, ~$SUDO_USER/stage2/udmabuf/u-dma-buf.ko), AES_APP (default aes),
#      KECCAK_APP (default keccak), AES_CLK_HZ (99999999), KECCAK_CLK_HZ (249999998),
#      PL_CLK_FILE (default /sys/kernel/debug/clk/pl0_ref/clk_rate), FPGA_SKIP_CLK_CHECK=1 (do not check the clock).
set -u
STATE=${PQ_FPGA_STATE_FILE:-/run/pq_fpga_personality}
AES_APP=${AES_APP:-aes}
KECCAK_APP=${KECCAK_APP:-keccak}
AES_CLK_HZ=${AES_CLK_HZ:-99999999}
KECCAK_CLK_HZ=${KECCAK_CLK_HZ:-249999998}
PL_CLK_FILE=${PL_CLK_FILE:-/sys/kernel/debug/clk/pl0_ref/clk_rate}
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
    aes)    APP=$AES_APP;    WANT_HZ=$AES_CLK_HZ ;;
    keccak) APP=$KECCAK_APP; WANT_HZ=$KECCAK_CLK_HZ ;;
    *) echo "usage: $0 aes | keccak | status" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || die "must run as root"
[ -n "${UDMABUF_KO:-}" ] && [ -f "$UDMABUF_KO" ] || die "u-dma-buf.ko not found (set UDMABUF_KO)"
[ -d "/lib/firmware/xilinx/$APP" ] || die "xmutil app '$APP' not installed in /lib/firmware/xilinx/$APP" \
    "(run: sudo sh $( [ "$1" = aes ] && echo hal/board/setup_aes_on_board.sh || echo hal_keccak/board/setup_on_board.sh ))"

t0=$(now)
echo none > "$STATE" || die "cannot write $STATE"
xmutil unloadapp >/dev/null 2>&1 || true
if lsmod | grep -q '^u_dma_buf '; then
    rmmod u_dma_buf 2>/dev/null
    # still loaded = something holds /dev/udmabuf0 open or mapped; reloading under it is not safe
    lsmod | grep -q '^u_dma_buf ' && die "rmmod u_dma_buf failed (in use: $(fuser /dev/udmabuf0 2>&1 | tr -s ' '))"
fi

insmod "$UDMABUF_KO" || die "insmod u-dma-buf failed"
xmutil loadapp "$APP" >/dev/null 2>&1 || die "xmutil loadapp $APP failed"
for _ in $(seq 100); do [ -e /dev/udmabuf0 ] && break; sleep 0.02; done
[ -e /dev/udmabuf0 ] || die "the $APP overlay did not create /dev/udmabuf0"
if [ "$1" = aes ]; then
    for _ in $(seq 50); do [ -e /sys/class/u-dma-buf/udmabuf0/sync_mode ] && break; sleep 0.02; done
    echo 2 > /sys/class/u-dma-buf/udmabuf0/sync_mode || die "cannot set sync_mode 2"
fi

st=$(cat "$FPGA/state" 2>/dev/null)
[ "$st" = operating ] || die "fpga0 state is '$st', not operating"

# The PL clock must be what the design was built for (within 1 %); otherwise its AXI ports may never answer.
if [ "${FPGA_SKIP_CLK_CHECK:-0}" != 1 ]; then
    [ -r "$PL_CLK_FILE" ] || mount -t debugfs none /sys/kernel/debug 2>/dev/null
    hz=$(cat "$PL_CLK_FILE" 2>/dev/null) || die "cannot read the PL clock ($PL_CLK_FILE); FPGA_SKIP_CLK_CHECK=1 skips this check"
    [ $(( hz > WANT_HZ ? hz - WANT_HZ : WANT_HZ - hz )) -le $(( WANT_HZ / 100 )) ] ||
        die "PL clock is $hz Hz, $1 needs $WANT_HZ Hz: not marking it loaded (check the $APP overlay's assigned-clock-rates)"
fi

echo "$1" > "$STATE"
say "$1 loaded in $(( $(now) - t0 )) ms (pl_clk0 ${hz:-unchecked} Hz)"
