#!/usr/bin/env python3
"""
Layer-2 / end-to-end statistics and stress tests. Run through the Makefile (it passes the build
variables), from the repo root:

    make stats-l2 STATS="overhead latency"          # one or more tests
    make stats-l2 STATS=all                         # every test below except esp32
    make stats-l2 STATS=scale L2STATS_ARGS="--max-devices 256"
    make stats-l2 STATS=latency L2STATS_ARGS=--quick   # a short smoke run
    make stats-l2-bench                             # the C bench (simulated wire, CPU cost)
    make stats-l2-esp32 L2STATS_ARGS="--port /dev/ttyUSB0 --reps 30"

Tests (see each t_*.py for details):
    overhead  #1 wire bytes / frames per handshake and per record, classical vs PQ
    latency   #2 handshake and echo RTT distributions; message-rate and message-size stress
    impair    #3 loss / delay / jitter sweeps through the relay until handshakes stop succeeding;
              rekey to PQ under loss
    attacks   #4 every attack case repeated; attack-position sweep; flood ramp to the breaking point
    scale     #5 device ramp to the breaking point; reconnect storm; mixed fleet; soak (memory)
    e2e       #8 E1-E8 (23 Nov requests): record sizes vs the FPGA cut-off, handshake device/gateway split, SW vs FPGA,
              session ramp, hardware queue, FPGA fault, soak / stress / churn; per-core CPU throughout
    resources #6 power (board sensor), energy per handshake/record, CPU time of gateway and devices,
              memory and temperature
    esp32     #7 the real ESP32 over Wi-Fi: repeated handshakes, RTT, heap and stack (serial port)

Results: build/l2stats/<test>-<date>/ (CSV, summary.json, LaTeX tables, logs/).
"""
import argparse, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ALL = ["overhead", "latency", "impair", "attacks", "scale"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tests", nargs="*", default=["all"])
    ap.add_argument("--quick", action="store_true", help="short runs (smoke test of the harness)")
    ap.add_argument("--reps", type=int, default=0, help="repetitions per point (each test has its own default)")
    ap.add_argument("--modes", default="classical,pq")
    ap.add_argument("--max-devices", type=int, default=128, help="scale: largest fleet tried")
    ap.add_argument("--storm-devices", type=int, default=64)
    ap.add_argument("--soak-devices", type=int, default=16)
    ap.add_argument("--soak-min", type=float, default=10.0)
    ap.add_argument("--e4-max", type=int, default=4096, help="e2e/e4: largest fleet tried in the session ramp")
    ap.add_argument("--stress-min", type=float, default=30.0, help="e2e/e8: stress duration (minutes)")
    ap.add_argument("--stress-devices", type=int, default=256, help="e2e/e8: stress fleet if no E4 result is at hand")
    ap.add_argument("--only", default="", help="comma list of sub-tests inside a test (e.g. ramp,storm)")
    ap.add_argument("--port", default="/dev/ttyUSB0", help="esp32: serial port")
    ap.add_argument("--secs", type=float, default=40.0, help="esp32: seconds per boot")
    a = ap.parse_args()
    tests = []
    for t in a.tests:
        for x in t.replace(",", " ").split():
            tests += ALL if x == "all" else [x]
    for t in tests:
        mod = __import__("t_" + t)
        mod.run(a)


if __name__ == "__main__":
    main()
