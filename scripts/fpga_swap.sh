#!/bin/bash
# Load the AES-GCM or the Keccak design on the KR260 and record which one is loaded. Run as root.
#
#   scripts/fpga_swap.sh aes       AES-GCM (stage 2, with DMA): the xmutil app "aes" (hal/board/aes.dtso: 100 MHz,
#                                  creates udmabuf0 = 1 MiB), then sync_mode 2
#   scripts/fpga_swap.sh keccak    Keccak: the xmutil app "keccak" (hal/keccak/board/keccak.dtso: 250 MHz,
#                                  creates udmabuf0 = 4 MiB)
#   scripts/fpga_swap.sh combined  ONE bitstream with both designs (xmutil app $COMBINED_APP, default "combined"): two
#                                  clock domains, BOTH checked (AES on pl0_ref, Keccak on pl1_ref); state "combined"
#   scripts/fpga_swap.sh checkclk aes|keccak|combined
#                                  only the clock check (no root, no loading): exit 0 = in tolerance, 1 = wrong
#   scripts/fpga_swap.sh status    print the recorded design
#
# Both designs go through xmutil/dfx-mgr so that each one's overlay sets the PL clock (pl_clk0) it was built
# for. A bitstream does not set that clock: loading AES-GCM raw after Keccak ran it at 250 MHz instead of 100 MHz
# and its first register access hung the board (see the git history of this file). After loading, the clock is read
# back and a mismatch fails the load (the state stays "none", so no HAL touches the PL).
#
# Used by the gateway (--fpga-swap) to switch at run time, and by hand. The two designs are separate full
# bitstreams at overlapping addresses with no ID register, so the HALs rely on the state file this script
# writes (hal/fpga_state.h): "none" before anything is unloaded, the design's name only after it loaded.
# Prints the time the switch took. Exit status 0 = loaded.
#
# One-time setup on the board: sudo sh hal/board/setup_aes_on_board.sh   (installs the "aes" app)
#                              sudo sh hal/keccak/board/setup_on_board.sh (installs the "keccak" app)
#
# Env: PQ_FPGA_STATE_FILE (default /run/pq_fpga_personality), UDMABUF_KO (u-dma-buf.ko; default: the
#      first of /opt/u-dma-buf/u-dma-buf.ko, ~$SUDO_USER/stage2/udmabuf/u-dma-buf.ko), AES_APP (default aes),
#      KECCAK_APP (default keccak), COMBINED_APP (default combined), PL_CLK_FILE (default
#      /sys/kernel/debug/clk/pl0_ref/clk_rate), PL1_CLK_FILE (default .../pl1_ref/clk_rate), FPGA_SKIP_CLK_CHECK=1 (do not
#      check the clock).
# Expected clocks and the tolerance are NOT written here: they come from hal/board_config.h (the PQ_CLK_* lines, the one
# place to edit; single design = PQ_CLK_KR260_*, combined = PQ_CLK_KR260_COMBINED_*). The env vars AES_CLK_HZ,
# KECCAK_CLK_HZ, COMBINED_AES_CLK_HZ, COMBINED_KECCAK_CLK_HZ, CLK_TOLERANCE_PPM still override them.
set -u
STATE=${PQ_FPGA_STATE_FILE:-/run/pq_fpga_personality}
AES_APP=${AES_APP:-aes}
KECCAK_APP=${KECCAK_APP:-keccak}
COMBINED_APP=${COMBINED_APP:-combined}
PL_CLK_FILE=${PL_CLK_FILE:-/sys/kernel/debug/clk/pl0_ref/clk_rate}
PL1_CLK_FILE=${PL1_CLK_FILE:-/sys/kernel/debug/clk/pl1_ref/clk_rate}
BOARD_CFG=${BOARD_CONFIG_H:-$(dirname "$0")/../hal/board_config.h}
# value of "#define <name> <number>[UL]" in board_config.h; empty if absent
cfg_define() { sed -n "s/^#define[[:space:]]\+$1[[:space:]]\+\([0-9]\+\)[Uu]\?[Ll]\?.*/\1/p" "$BOARD_CFG" 2>/dev/null | head -n1; }
AES_CLK_HZ=${AES_CLK_HZ:-$(cfg_define PQ_CLK_KR260_AES_HZ)}
KECCAK_CLK_HZ=${KECCAK_CLK_HZ:-$(cfg_define PQ_CLK_KR260_KECCAK_HZ)}
COMBINED_AES_CLK_HZ=${COMBINED_AES_CLK_HZ:-$(cfg_define PQ_CLK_KR260_COMBINED_AES_HZ)}
COMBINED_KECCAK_CLK_HZ=${COMBINED_KECCAK_CLK_HZ:-$(cfg_define PQ_CLK_KR260_COMBINED_KECCAK_HZ)}
CLK_TOLERANCE_PPM=${CLK_TOLERANCE_PPM:-$(cfg_define PQ_CLK_TOLERANCE_PPM)}
# Paths (defaults = the board; the env overrides exist so the tests can run the whole script against stubs, no root, no board)
FPGA=${FPGA_SYSFS:-/sys/class/fpga_manager/fpga0}
FW_DIR=${XILINX_FW_DIR:-/lib/firmware/xilinx}
DEV_DIR=${PQ_DEV_DIR:-/dev}
UDMABUF_SYSFS=${PQ_UDMABUF_SYSFS:-/sys/class/u-dma-buf}

if [ -z "${UDMABUF_KO:-}" ]; then
    home=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6)
    for k in /opt/u-dma-buf/u-dma-buf.ko "$home/stage2/udmabuf/u-dma-buf.ko"; do [ -f "$k" ] && { UDMABUF_KO=$k; break; }; done
fi

say()  { echo "fpga_swap: $*" >&2; }
die()  { say "$*"; exit 1; }
now()  { date +%s%3N; }

# clk_in_tolerance <read_hz> <want_hz>: within CLK_TOLERANCE_PPM of want
clk_in_tolerance() {
    local hz=$1 want=$2
    case "$hz$want" in *[!0-9]*|"") return 1 ;; esac
    [ "$want" -gt 0 ] && [ "$hz" -gt 0 ] || return 1
    [ $(( (hz > want ? hz - want : want - hz) * 1000000 )) -le $(( want * CLK_TOLERANCE_PPM )) ]
}
# check_clk <file> <want_hz> <label>: reads the file, dies on an unreadable or out-of-tolerance clock
check_clk() {
    local file=$1 want=$2 label=$3 hz
    [ -r "$file" ] || mount -t debugfs none /sys/kernel/debug 2>/dev/null
    hz=$(cat "$file" 2>/dev/null) || die "cannot read the $label clock ($file); FPGA_SKIP_CLK_CHECK=1 skips this check"
    clk_in_tolerance "$hz" "$want" ||
        die "$label clock is $hz Hz, expected $want Hz (+/- $CLK_TOLERANCE_PPM ppm): not marking it loaded (check the overlay's assigned-clock-rates)"
    CLK_READ="$CLK_READ $label $hz Hz"
}
[ -n "$CLK_TOLERANCE_PPM" ] || die "no clock tolerance: PQ_CLK_TOLERANCE_PPM not found in $BOARD_CFG (set CLK_TOLERANCE_PPM)"
CLK_READ=""
# the clocks a design needs: "<file> <want_hz> <label>" lines
clk_plan() {
    case "$1" in
        aes)      echo "$PL_CLK_FILE $AES_CLK_HZ pl_clk0" ;;
        keccak)   echo "$PL_CLK_FILE $KECCAK_CLK_HZ pl_clk0" ;;
        combined) echo "$PL_CLK_FILE $COMBINED_AES_CLK_HZ pl_clk0(AES)"; echo "$PL1_CLK_FILE $COMBINED_KECCAK_CLK_HZ pl_clk1(Keccak)" ;;
    esac
}

case "${1:-}" in
    status) cat "$STATE" 2>/dev/null || echo "unknown (no $STATE)"; exit 0 ;;
    checkclk)
        case "${2:-}" in aes|keccak|combined) ;; *) echo "usage: $0 checkclk aes|keccak|combined" >&2; exit 2 ;; esac
        while read -r f w l; do check_clk "$f" "$w" "$l"; done < <(clk_plan "$2")
        say "$2 clocks ok:$CLK_READ"; exit 0 ;;
    aes)      APP=$AES_APP ;;
    keccak)   APP=$KECCAK_APP ;;
    combined) APP=$COMBINED_APP ;;
    *) echo "usage: $0 aes | keccak | combined | checkclk <design> | status" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || die "must run as root"
[ -n "${UDMABUF_KO:-}" ] && [ -f "$UDMABUF_KO" ] || die "u-dma-buf.ko not found (set UDMABUF_KO)"
case "$1" in
    aes)      HINT="run: sudo sh hal/board/setup_aes_on_board.sh" ;;
    keccak)   HINT="run: sudo sh hal/keccak/board/setup_on_board.sh" ;;
    combined) HINT="install B's combined bitstream + .dtbo + shell.json there; the repo has no setup script for it, and the app name is COMBINED_APP (default combined)" ;;
esac
[ -d "$FW_DIR/$APP" ] || die "xmutil app '$APP' not installed in $FW_DIR/$APP ($HINT)"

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
for _ in $(seq 100); do [ -e $DEV_DIR/udmabuf0 ] && break; sleep 0.02; done
[ -e $DEV_DIR/udmabuf0 ] || die "the $APP overlay did not create /dev/udmabuf0"
if [ "$1" = combined ]; then   # the combined board config puts the Keccak buffer on udmabuf1
    for _ in $(seq 100); do [ -e $DEV_DIR/udmabuf1 ] && break; sleep 0.02; done
    [ -e $DEV_DIR/udmabuf1 ] || die "the $APP overlay did not create /dev/udmabuf1 (Keccak buffer)"
fi
if [ "$1" = aes ] || [ "$1" = combined ]; then
    for _ in $(seq 50); do [ -e $UDMABUF_SYSFS/udmabuf0/sync_mode ] && break; sleep 0.02; done
    echo 2 > $UDMABUF_SYSFS/udmabuf0/sync_mode || die "cannot set sync_mode 2"
fi

st=$(cat "$FPGA/state" 2>/dev/null)
[ "$st" = operating ] || die "fpga0 state is '$st', not operating"

# Every PL clock the design needs must be what it was built for (within CLK_TOLERANCE_PPM); otherwise its AXI ports may
# never answer. One clock for aes/keccak (pl_clk0), TWO for combined (pl_clk0 = AES, pl_clk1 = Keccak).
if [ "${FPGA_SKIP_CLK_CHECK:-0}" != 1 ]; then
    while read -r f w l; do check_clk "$f" "$w" "$l"; done < <(clk_plan "$1")
fi
hz=${CLK_READ:-unchecked}

echo "$1" > "$STATE"
say "$1 loaded in $(( $(now) - t0 )) ms (${hz# })"
