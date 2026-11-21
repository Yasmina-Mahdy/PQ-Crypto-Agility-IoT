#!/usr/bin/env python3
"""load_overlay.py - load a COMBINED (AES + Keccak) bitstream through the PYNQ Overlay and check BOTH PL clocks.

    sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py \\
         --board pynqz2 --bit ~/pq/<combined>.bit --dtbo ~/pq/<combined>.dtbo | tee ~/results/overlay.log

What it does, in ONE process: Overlay(bit) is loaded, the .dtbo is inserted, then fclk0 AND fclk1 are read back and
compared with the board's expected clocks. The expected values and the tolerance are NOT in this file: they are the
PQ_CLK_* lines of hal/board_config.h (the one place to edit; this script reads that header).
  pynqz2          fclk0 (AES) 100 MHz, fclk1 (Keccak) 58.82 MHz (58,823,529 Hz)   read with pynq.Clocks
  kr260_combined  pl_clk0 (AES) 99,999,999 Hz, pl_clk1 (Keccak) 249,999,998 Hz   read from /sys/kernel/debug/clk/pl{0,1}_ref

On a mismatch it REFUSES: exit status 3, a message with expected vs read for both clocks, and nothing further happens.
Exit status: 0 = loaded and both clocks fine, 3 = a clock is wrong, 2 = bad usage / load or read failure.
Right before a real load it writes `none` to the FPGA state file, and on exit 0 it then writes the word `combined` (hal/fpga_state.h: $PQ_FPGA_STATE_FILE, default
/run/pq_fpga_personality), which is what the gateway's combined mode and the HALs read. On exit 2 or 3 after a load was started the file stays at `none`;
nothing is written in a --fake-clocks dry run, nor when the arguments are rejected before a load starts. If the file cannot be written (not root?) a
warning says so and the exit status is unchanged.

RULE: NO OTHER PYNQ PROCESS MAY RUN AFTER THIS. Starting PYNQ again (an Overlay, Clocks, a notebook, another loader)
can reprogram the PL clocks or the bitstream behind the HAL's back. This script exits right after the check and
leaves nothing running; run the HAL / benchmark commands afterwards WITHOUT PYNQ.

Testing on a PC (no PYNQ): --fake-clocks AES_MHZ,KECCAK_MHZ skips the import and the load and uses those readings
(dry run: nothing is loaded; the result is still checked and reported). For code, run() takes injectable
`overlay_loader` and `clock_reader` callables.
"""
import argparse
import os
import re
import sys

VERSION = "1.0.0"
REFUSED = 3
ERROR = 2
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOARD_CONFIG_H = os.path.join(REPO, "hal", "board_config.h")
# board name (PQ_BOARD value) -> macro prefix in board_config.h
BOARDS = {"pynqz2": "PQ_CLK_PYNQZ2", "kr260_combined": "PQ_CLK_KR260_COMBINED"}
KR260_DEBUGFS = {"aes": "/sys/kernel/debug/clk/pl0_ref/clk_rate", "keccak": "/sys/kernel/debug/clk/pl1_ref/clk_rate"}
STATE_FILE_DEFAULT = "/run/pq_fpga_personality"      # same logic as fpga_state_path() in hal/fpga_state.h
NO_PYNQ_RULE = "RULE: no other PYNQ process may run after this one (it could change the clocks or the bitstream)."


def state_path():
    p = os.environ.get("PQ_FPGA_STATE_FILE")
    return p if p else STATE_FILE_DEFAULT


def write_state(path, text="combined"):
    """Record the loaded design for the HALs and the gateway (hal/fpga_state.h). True = written."""
    try:
        with open(path, "w") as f:
            f.write(text + "\n")
        return True
    except OSError:
        return False


def read_define(name, header=BOARD_CONFIG_H):
    """Value of '#define <name> <number>[UL]' in board_config.h (ValueError if missing)."""
    with open(header) as f:
        for line in f:
            m = re.match(r"\s*#define\s+%s\s+([0-9]+)[uUlL]*\b" % re.escape(name), line)
            if m:
                return int(m.group(1))
    raise ValueError("%s not found in %s" % (name, header))


def expected_clocks(board, header=BOARD_CONFIG_H):
    """(aes_hz, keccak_hz, tolerance_ppm) of a board, from board_config.h."""
    if board not in BOARDS:
        raise ValueError("unknown board %r (choose: %s)" % (board, ", ".join(sorted(BOARDS))))
    p = BOARDS[board]
    return read_define(p + "_AES_HZ", header), read_define(p + "_KECCAK_HZ", header), read_define("PQ_CLK_TOLERANCE_PPM", header)


def in_tolerance(expected_hz, read_hz, ppm):
    """Same rule as pq_clock_ok() in board_config.h: |read - expected| * 1e6 <= expected * ppm; 0 never passes."""
    if not expected_hz or not read_hz or read_hz <= 0:
        return False
    return abs(read_hz - expected_hz) * 1000000 <= expected_hz * ppm


def real_overlay_loader(bit, dtbo):
    """Load through PYNQ (imported here, so a PC without PYNQ can still run --help / --fake-clocks / the tests)."""
    from pynq.overlay import Overlay                      # noqa: E402
    ol = Overlay(bit)
    if dtbo:
        from pynq.devicetree import DeviceTreeSegment     # noqa: E402
        DeviceTreeSegment(dtbo).insert()
    return ol


def real_clock_reader(board):
    """(aes_hz, keccak_hz) read in this process: pynqz2 = pynq.Clocks fclk0/fclk1 (MHz), kr260_combined = debugfs."""
    if board == "pynqz2":
        from pynq import Clocks                           # noqa: E402
        return int(round(Clocks.fclk0_mhz * 1e6)), int(round(Clocks.fclk1_mhz * 1e6))
    out = []
    for k in ("aes", "keccak"):
        with open(KR260_DEBUGFS[k]) as f:
            out.append(int(f.read().strip()))
    return out[0], out[1]


def _mhz(hz):
    return "%.6f" % (hz / 1e6)


def run(argv, overlay_loader=real_overlay_loader, clock_reader=real_clock_reader, out=None, err=None, header=BOARD_CONFIG_H):
    """Entry point with injectable pieces. Returns the exit status; never leaves anything running."""
    out = out or sys.stdout
    err = err or sys.stderr
    ap = argparse.ArgumentParser(prog="load_overlay.py", description=__doc__.split("\n\n")[0], epilog=__doc__.split("\n\n", 1)[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="store_true", help="print the version and exit")
    ap.add_argument("--board", choices=sorted(BOARDS), help="board preset (the PQ_BOARD value)")
    ap.add_argument("--bit", help="the combined .bit")
    ap.add_argument("--dtbo", help="the .dtbo (inserted after the bitstream is loaded)")
    ap.add_argument("--fake-clocks", metavar="AES_MHZ,KECCAK_MHZ",
                    help="PC dry run: do not import PYNQ or load anything, use these clock readings")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    print("load_overlay.py version %s" % VERSION, file=out)
    if args.version:
        return 0
    if not args.board:
        print("load_overlay.py: --board is required", file=err)
        return ERROR
    try:
        exp_aes, exp_kec, ppm = expected_clocks(args.board, header)
    except (ValueError, OSError) as e:
        print("load_overlay.py: cannot get the expected clocks: %s" % e, file=err)
        return ERROR
    print("board %s: expected AES %d Hz, Keccak %d Hz, tolerance %d ppm (from hal/board_config.h)" % (args.board, exp_aes, exp_kec, ppm), file=out)

    if args.fake_clocks:
        try:
            a, k = (float(x) for x in args.fake_clocks.split(","))
        except ValueError:
            print("load_overlay.py: --fake-clocks wants AES_MHZ,KECCAK_MHZ (two numbers)", file=err)
            return ERROR
        read_aes, read_kec = int(round(a * 1e6)), int(round(k * 1e6))
        print("DRY RUN (--fake-clocks): nothing loaded, readings given on the command line", file=out)
    else:
        if not args.bit or not args.dtbo:
            print("load_overlay.py: --bit and --dtbo are required (or --fake-clocks for a PC dry run)", file=err)
            return ERROR
        for p in (args.bit, args.dtbo):
            if not os.path.isfile(p):
                print("load_overlay.py: no such file: %s" % p, file=err)
                return ERROR
        sp = state_path()                                  # reset first, as scripts/fpga_swap.sh does: a failed load must not leave an old "combined"
        if not write_state(sp, "none"):
            print("WARNING: could not write %s: an old state may still be recorded there (run as root, or set PQ_FPGA_STATE_FILE)" % sp, file=err)
        try:
            overlay_loader(args.bit, args.dtbo)
            print("overlay loaded: %s + %s" % (os.path.basename(args.bit), os.path.basename(args.dtbo)), file=out)
            read_aes, read_kec = clock_reader(args.board)
        except Exception as e:                            # PYNQ raises many kinds; nothing further may happen
            print("load_overlay.py: loading or reading the clocks failed: %s: %s" % (type(e).__name__, e), file=err)
            return ERROR

    # the lines pq_benchmark.py greps ("fclk0 MHz <value>"), plus the second clock
    print("fclk0 MHz %s" % _mhz(read_aes), file=out)
    print("fclk1 MHz %s" % _mhz(read_kec), file=out)
    ok_aes = in_tolerance(exp_aes, read_aes, ppm)
    ok_kec = in_tolerance(exp_kec, read_kec, ppm)
    if not (ok_aes and ok_kec):
        print("CLOCK MISMATCH - refusing: the bitstream is NOT to be used.", file=err)
        print("  AES    (fclk0): expected %d Hz, read %d Hz  %s" % (exp_aes, read_aes, "ok" if ok_aes else "WRONG"), file=err)
        print("  Keccak (fclk1): expected %d Hz, read %d Hz  %s" % (exp_kec, read_kec, "ok" if ok_kec else "WRONG"), file=err)
        print("  (tolerance %d ppm). Nothing further was done. Fix the clock setup, then reload." % ppm, file=err)
        print(NO_PYNQ_RULE, file=err)
        return REFUSED
    print("clocks OK: AES %d Hz (expected %d), Keccak %d Hz (expected %d)" % (read_aes, exp_aes, read_kec, exp_kec), file=out)
    if not args.fake_clocks:
        if write_state(sp):
            print("state file %s = combined (the gateway and the HALs now see the combined design)" % sp, file=out)
        else:
            print("WARNING: could not write %s: the state file still has to say \"combined\" for the gateway's combined mode (run as root, or set PQ_FPGA_STATE_FILE)" % sp, file=err)
    print(NO_PYNQ_RULE, file=out)
    print("done; this process exits now and leaves nothing running.", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
