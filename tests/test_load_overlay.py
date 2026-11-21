#!/usr/bin/env python3
"""test_load_overlay.py - tools/load_overlay.py and scripts/fpga_swap.sh clock checks, on the PC (no PYNQ, no board).
Match, mismatch on the AES clock, on the Keccak clock, both wrong, in-tolerance (99,999,999 for 100,000,000),
just outside the tolerance; fake loader / clock reader injection; --version; --help carries the PYNQ rule;
fpga_swap.sh checkclk (single design and combined) reads the same header."""
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("load_overlay", os.path.join(REPO, "tools", "load_overlay.py"))
lo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lo)
SWAP = os.path.join(REPO, "scripts", "fpga_swap.sh")

# load_overlay.py writes the state file after a successful real load: keep every test of this module away from /run/pq_fpga_personality
os.environ["PQ_FPGA_STATE_FILE"] = os.path.join(tempfile.mkdtemp(prefix="pq_state_mod."), "state")


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


def run(argv, **kw):
    out, err = io.StringIO(), io.StringIO()
    rc = lo.run(argv, out=out, err=err, **kw)
    return rc, out.getvalue(), err.getvalue()


class Loader:
    def __init__(self, aes_hz, kec_hz):
        self.calls, self.aes, self.kec = [], aes_hz, kec_hz

    def load(self, bit, dtbo):
        self.calls.append(("load", os.path.basename(bit), os.path.basename(dtbo)))

    def read(self, board):
        self.calls.append(("read", board))
        return self.aes, self.kec


class ExpectedValues(unittest.TestCase):
    def test_header_values(self):
        self.assertEqual(lo.expected_clocks("pynqz2"), (100000000, 58823529, 10000))
        self.assertEqual(lo.expected_clocks("kr260_combined"), (99999999, 249999998, 10000))

    def test_unknown_board(self):
        with self.assertRaises(ValueError):
            lo.expected_clocks("kr260")                 # single design: not a combined-overlay board

    def test_tolerance_rule(self):
        ppm = 10000
        self.assertTrue(lo.in_tolerance(100000000, 99999999, ppm))       # the real KR260 reading
        self.assertTrue(lo.in_tolerance(100000000, 99000000, ppm))       # exactly 1 %
        self.assertFalse(lo.in_tolerance(100000000, 98999999, ppm))      # one Hz outside
        self.assertTrue(lo.in_tolerance(100000000, 101000000, ppm))
        self.assertFalse(lo.in_tolerance(100000000, 101000001, ppm))
        self.assertFalse(lo.in_tolerance(100000000, 58823529, ppm))      # clearly wrong
        self.assertFalse(lo.in_tolerance(0, 100, ppm))
        self.assertFalse(lo.in_tolerance(100, 0, ppm))


class LoaderRuns(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.bit, self.dtbo = os.path.join(self.d, "c.bit"), os.path.join(self.d, "c.dtbo")
        for p in (self.bit, self.dtbo):
            open(p, "w").close()

    def go(self, board, aes_hz, kec_hz):
        ld = Loader(aes_hz, kec_hz)
        rc, out, err = run(["--board", board, "--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=ld.load, clock_reader=ld.read)
        return rc, out, err, ld

    def test_match_pynqz2(self):
        rc, out, err, ld = self.go("pynqz2", 100000000, 58823529)
        self.assertEqual(rc, 0, err)
        self.assertIn("clocks OK", out)
        self.assertIn("fclk0 MHz 100.000000", out)          # the line pq_benchmark.py parses
        self.assertIn("fclk1 MHz 58.823529", out)
        self.assertIn("no other PYNQ process may run", out)
        self.assertEqual([c[0] for c in ld.calls], ["load", "read"])

    def test_match_kr260_combined_real_readings(self):
        rc, out, err, _ = self.go("kr260_combined", 99999999, 249999998)
        self.assertEqual(rc, 0, err)

    def test_in_tolerance(self):
        rc, _, err, _ = self.go("pynqz2", 99999999, 58823529)          # 99,999,999 vs 100,000,000
        self.assertEqual(rc, 0, err)

    def test_just_outside_tolerance(self):
        rc, _, err, _ = self.go("pynqz2", 98999999, 58823529)          # 1 Hz past 1 %
        self.assertEqual(rc, lo.REFUSED)
        self.assertIn("AES    (fclk0): expected 100000000 Hz, read 98999999 Hz  WRONG", err)
        rc, _, err, _ = self.go("pynqz2", 100000000, 59411765)          # 1 Hz past +1 % of 58,823,529
        self.assertEqual(rc, lo.REFUSED)
        rc, _, err, _ = self.go("pynqz2", 100000000, 58235293)          # 1 Hz past -1 %
        self.assertEqual(rc, lo.REFUSED)

    def test_z2_keccak_clock_58_82(self):
        for hz in (58823529, 58823528):                                 # the kernel may read 58,823,529 or the exact 58,823,528
            rc, _, err, _ = self.go("pynqz2", 100000000, hz)
            self.assertEqual(rc, 0, "read-back %d Hz must pass: %s" % (hz, err))
        rc, _, err, _ = self.go("pynqz2", 100000000, 50000000)          # the old 50 MHz clock is now wrong for the Z2
        self.assertEqual(rc, lo.REFUSED)
        self.assertIn("Keccak (fclk1): expected 58823529 Hz, read 50000000 Hz  WRONG", err)
        for hz in (58235294, 59411764):                                  # the edges of the 1 % window still pass
            self.assertEqual(self.go("pynqz2", 100000000, hz)[0], 0)

    def test_aes_clock_wrong(self):
        rc, out, err, _ = self.go("pynqz2", 50000000, 58823529)
        self.assertEqual(rc, lo.REFUSED)
        self.assertIn("expected 100000000 Hz, read 50000000 Hz  WRONG", err)
        self.assertIn("expected 58823529 Hz, read 58823529 Hz  ok", err)      # both clocks always shown
        self.assertNotIn("clocks OK", out)
        self.assertNotIn("done;", out)

    def test_keccak_clock_wrong(self):
        rc, _, err, _ = self.go("pynqz2", 100000000, 100000000)
        self.assertEqual(rc, lo.REFUSED)
        self.assertIn("Keccak (fclk1): expected 58823529 Hz, read 100000000 Hz  WRONG", err)
        self.assertIn("AES    (fclk0): expected 100000000 Hz, read 100000000 Hz  ok", err)

    def test_keccak_clock_wrong_kr260(self):
        rc, _, err, _ = self.go("kr260_combined", 99999999, 199999998)   # the possible later value is refused until the header changes
        self.assertEqual(rc, lo.REFUSED)

    def test_both_wrong(self):
        rc, _, err, _ = self.go("pynqz2", 50000000, 100000000)
        self.assertEqual(rc, lo.REFUSED)
        self.assertEqual(err.count("WRONG"), 2)
        self.assertIn("Nothing further was done", err)
        self.assertIn("no other PYNQ process may run", err)

    def test_load_failure_does_nothing_further(self):
        def boom(bit, dtbo):
            raise RuntimeError("no device")
        ld = Loader(1, 1)
        rc, out, err = run(["--board", "pynqz2", "--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=boom, clock_reader=ld.read)
        self.assertEqual(rc, lo.ERROR)
        self.assertEqual(ld.calls, [])                                   # clocks never read
        self.assertIn("no device", err)

    def test_missing_files_and_args(self):
        ld = Loader(100000000, 58823529)
        rc, _, err = run(["--board", "pynqz2", "--bit", "/nonexistent.bit", "--dtbo", self.dtbo], overlay_loader=ld.load, clock_reader=ld.read)
        self.assertEqual(rc, lo.ERROR); self.assertEqual(ld.calls, [])
        rc, _, _ = run(["--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=ld.load, clock_reader=ld.read)
        self.assertEqual(rc, lo.ERROR)
        rc, _, _ = run(["--board", "pynqz2"], overlay_loader=ld.load, clock_reader=ld.read)
        self.assertEqual(rc, lo.ERROR)

    def test_fake_clocks_dry_run_never_touches_pynq(self):
        def nope(*a):
            raise AssertionError("PYNQ must not be used in --fake-clocks mode")
        rc, out, _ = run(["--board", "pynqz2", "--fake-clocks", "100,58.823529"], overlay_loader=nope, clock_reader=nope)
        self.assertEqual(rc, 0); self.assertIn("DRY RUN", out)
        rc, _, err = run(["--board", "pynqz2", "--fake-clocks", "100,100"], overlay_loader=nope, clock_reader=nope)
        self.assertEqual(rc, lo.REFUSED)
        rc, _, _ = run(["--board", "pynqz2", "--fake-clocks", "99.999999,58.823529"], overlay_loader=nope, clock_reader=nope)
        self.assertEqual(rc, 0)
        self.assertNotIn("pynq", sys.modules)                            # nothing imported PYNQ

    def test_version_and_help(self):
        rc, out, _ = run(["--version"])
        self.assertEqual(rc, 0); self.assertIn("version " + lo.VERSION, out)
        rc, out, _ = run(["--board", "pynqz2", "--fake-clocks", "100,58.823529"])
        self.assertTrue(out.startswith("load_overlay.py version " + lo.VERSION))      # printed at start
        p = subprocess.run([sys.executable, os.path.join(REPO, "tools", "load_overlay.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn("NO OTHER PYNQ PROCESS MAY RUN AFTER THIS", p.stdout)
        p = subprocess.run([sys.executable, os.path.join(REPO, "tools", "load_overlay.py"), "--version"], capture_output=True, text=True)
        self.assertIn(lo.VERSION, p.stdout)

    def test_cli_exit_codes(self):
        base = [sys.executable, os.path.join(REPO, "tools", "load_overlay.py"), "--board", "pynqz2", "--fake-clocks"]
        self.assertEqual(subprocess.run(base + ["100,58.823529"], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(base + ["50,50"], capture_output=True).returncode, 3)


class StateFile(unittest.TestCase):
    """load_overlay.py writes `combined` to the state file on a real, successful load only (path logic of hal/fpga_state.h)."""
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        self.bit, self.dtbo = os.path.join(self.d, "c.bit"), os.path.join(self.d, "c.dtbo")
        for p in (self.bit, self.dtbo):
            open(p, "w").close()
        self.saved = os.environ.get("PQ_FPGA_STATE_FILE")
        os.environ["PQ_FPGA_STATE_FILE"] = self.state

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("PQ_FPGA_STATE_FILE", None)
        else:
            os.environ["PQ_FPGA_STATE_FILE"] = self.saved

    def go(self, aes_hz, kec_hz, boom=False):
        ld = Loader(aes_hz, kec_hz)
        def load(bit, dtbo):
            if boom:
                raise RuntimeError("no device")
        return run(["--board", "pynqz2", "--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=load, clock_reader=ld.read)

    def test_success_writes_combined(self):
        put(self.state, "none\n")                                           # a loader's "none" is replaced
        rc, out, err = self.go(100000000, 58823529)
        self.assertEqual(rc, 0, err)
        with open(self.state) as f:
            self.assertEqual(f.read().strip(), "combined")
        self.assertIn("state file", out)

    def read_state(self):
        with open(self.state) as f:
            return f.read().strip()

    def test_clock_mismatch_ends_as_none(self):
        rc, _, _ = self.go(50000000, 50000000)                               # no previous file: created as none
        self.assertEqual(rc, lo.REFUSED)
        self.assertEqual(self.read_state(), "none")
        put(self.state, "combined\n")                                        # a stale combined from an earlier load
        rc, _, _ = self.go(100000000, 100000000)                             # Keccak clock wrong
        self.assertEqual(rc, lo.REFUSED)
        self.assertEqual(self.read_state(), "none")
        put(self.state, "combined\n")
        rc, _, _ = self.go(50000000, 100000000)                              # both wrong
        self.assertEqual(rc, lo.REFUSED)
        self.assertEqual(self.read_state(), "none")

    def test_other_failure_ends_as_none(self):
        put(self.state, "combined\n")
        rc, _, _ = self.go(100000000, 58823529, boom=True)                   # the load itself fails
        self.assertEqual(rc, lo.ERROR)
        self.assertEqual(self.read_state(), "none")
        put(self.state, "combined\n")
        def bad_reader(board):
            raise RuntimeError("cannot read the clocks")
        rc, _, _ = run(["--board", "pynqz2", "--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=lambda b, d: None, clock_reader=bad_reader)
        self.assertEqual(rc, lo.ERROR)                                       # the clock read fails after the load
        self.assertEqual(self.read_state(), "none")

    def test_rejected_arguments_touch_nothing(self):
        put(self.state, "combined\n")
        rc, _, _ = run(["--board", "pynqz2", "--bit", "/nonexistent.bit", "--dtbo", self.dtbo])
        self.assertEqual(rc, lo.ERROR)
        rc, _, _ = run(["--board", "pynqz2"])
        self.assertEqual(rc, lo.ERROR)
        self.assertEqual(self.read_state(), "combined")                      # no load was started: nothing changed on the hardware either

    def test_none_is_written_BEFORE_the_load(self):
        seen = []
        def load(bit, dtbo):
            seen.append(self.read_state())
        put(self.state, "combined\n")
        ld = Loader(100000000, 58823529)
        rc, _, _ = run(["--board", "pynqz2", "--bit", self.bit, "--dtbo", self.dtbo], overlay_loader=load, clock_reader=ld.read)
        self.assertEqual(rc, 0)
        self.assertEqual(seen, ["none"])                                     # the loader saw none, not the old combined
        self.assertEqual(self.read_state(), "combined")

    def test_dry_run_writes_nothing(self):
        rc, _, _ = run(["--board", "pynqz2", "--fake-clocks", "100,58.823529"])
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(self.state))
        put(self.state, "combined\n")
        for clocks in ("100,58.823529", "50,50"):                                   # good and bad dry runs leave an existing file untouched
            run(["--board", "pynqz2", "--fake-clocks", clocks])
            self.assertEqual(self.read_state(), "combined")
        put(self.state, "aes\n")
        run(["--board", "pynqz2", "--fake-clocks", "100,58.823529"])
        self.assertEqual(self.read_state(), "aes")

    def test_unwritable_state_file_warns_but_exit_status_is_unchanged(self):
        os.environ["PQ_FPGA_STATE_FILE"] = os.path.join(self.d, "no_such_dir", "state")
        rc, out, err = self.go(100000000, 58823529)
        self.assertEqual(rc, 0)
        self.assertEqual(err.count("could not write"), 2)                    # the reset to none and the final combined
        rc, _, err = self.go(50000000, 50000000)
        self.assertEqual(rc, lo.REFUSED)
        self.assertIn("could not write", err)
        rc, _, _ = self.go(100000000, 58823529, boom=True)
        self.assertEqual(rc, lo.ERROR)

    def test_default_path_and_env_override(self):
        self.assertEqual(lo.state_path(), self.state)
        os.environ.pop("PQ_FPGA_STATE_FILE")
        self.assertEqual(lo.state_path(), "/run/pq_fpga_personality")
        os.environ["PQ_FPGA_STATE_FILE"] = ""
        self.assertEqual(lo.state_path(), "/run/pq_fpga_personality")          # empty = unset, as in fpga_state.h

    def test_hal_reads_what_was_written(self):
        self.go(100000000, 58823529)
        src = os.path.join(REPO, "hal", "fpga_state.h")
        self.assertTrue(os.path.isfile(src))
        with open(src) as f:
            self.assertIn('strcmp(t, "combined") == 0', f.read())            # the word fpga_state_is() treats as combined


class BenchFclk(unittest.TestCase):
    """tools/pq_benchmark.py reads fclk0 (unchanged regex) and fclk1 from load_overlay.py's output."""
    @classmethod
    def setUpClass(cls):
        sp = importlib.util.spec_from_file_location("pq_benchmark", os.path.join(REPO, "tools", "pq_benchmark.py"))
        cls.pb = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(cls.pb)

    def args(self, log=None, f0=None, f1=None):
        import argparse
        return argparse.Namespace(overlay_log=log, fclk0_mhz=f0, fclk1_mhz=f1)

    def log_of(self, text):
        fd, path = tempfile.mkstemp(suffix=".log"); os.close(fd)
        put(path, text); self.addCleanup(os.unlink, path)
        return path

    def test_reads_both_from_load_overlay_output(self):
        out = io.StringIO()
        lo.run(["--board", "pynqz2", "--fake-clocks", "100,58.823529"], out=out, err=io.StringIO())
        a = self.args(log=self.log_of(out.getvalue()))
        self.assertEqual(self.pb.read_fclk0(a)["value_mhz"], 100.0)
        self.assertEqual(self.pb.read_fclk1(a)["value_mhz"], 58.823529)

    def test_old_fclk0_line_formats_still_parse(self):
        a = self.args(log=self.log_of("overlay loaded, fclk0 MHz 100.0\n"))       # the 19 Nov single-clock loader
        self.assertEqual(self.pb.read_fclk0(a)["value_mhz"], 100.0)
        r = self.pb.read_fclk1(a)
        self.assertEqual(r["value_mhz"], "not provided"); self.assertIn("no 'fclk1 MHz", r["source"])

    def test_options_and_missing_log(self):
        a = self.args(f0=100.0, f1=58.823529)
        self.assertEqual((self.pb.read_fclk0(a)["value_mhz"], self.pb.read_fclk1(a)["value_mhz"]), (100.0, 58.823529))
        a = self.args()
        self.assertEqual(self.pb.read_fclk1(a)["value_mhz"], "not provided")

    def test_board_names(self):
        self.assertEqual(self.pb.BOARDS, ["pc", "kr260", "kr260_combined", "pynqz2"])


class SwapScript(unittest.TestCase):
    def check(self, design, pl0, pl1=None):
        d = tempfile.mkdtemp()
        env = dict(os.environ, PL_CLK_FILE=os.path.join(d, "p0"), PL1_CLK_FILE=os.path.join(d, "p1"))
        put(env["PL_CLK_FILE"], "%d\n" % pl0)
        if pl1 is not None:
            put(env["PL1_CLK_FILE"], "%d\n" % pl1)
        return subprocess.run(["bash", SWAP, "checkclk", design], capture_output=True, text=True, env=env)

    def test_single_design_unchanged(self):
        self.assertEqual(self.check("aes", 99999999).returncode, 0)
        self.assertEqual(self.check("aes", 100000000).returncode, 0)
        self.assertEqual(self.check("aes", 249999998).returncode, 1)          # Keccak's clock on the AES design
        self.assertEqual(self.check("keccak", 249999998).returncode, 0)
        self.assertEqual(self.check("keccak", 99999999).returncode, 1)
        self.assertEqual(self.check("aes", 98999999).returncode, 1)           # just outside 1 %
        self.assertEqual(self.check("aes", 99000000).returncode, 0)

    def test_combined_two_clocks(self):
        self.assertEqual(self.check("combined", 99999999, 249999998).returncode, 0)
        r = self.check("combined", 249999998, 249999998)                      # AES clock wrong
        self.assertEqual(r.returncode, 1); self.assertIn("pl_clk0(AES)", r.stderr)
        r = self.check("combined", 99999999, 99999999)                        # Keccak clock wrong
        self.assertEqual(r.returncode, 1); self.assertIn("pl_clk1(Keccak)", r.stderr)
        self.assertEqual(self.check("combined", 249999998, 99999999).returncode, 1)   # both
        self.assertEqual(self.check("combined", 99999999, 199999998).returncode, 1)   # later value not accepted until edited

    def test_unreadable_clock_refused(self):
        env = dict(os.environ, PL_CLK_FILE="/nonexistent/p0", PL1_CLK_FILE="/nonexistent/p1")
        r = subprocess.run(["bash", SWAP, "checkclk", "combined"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 1)

    def test_values_come_from_the_header(self):
        d = tempfile.mkdtemp()
        hdr = os.path.join(d, "board_config.h")
        put(hdr, "#define PQ_CLK_KR260_AES_HZ 1000UL\n#define PQ_CLK_KR260_KECCAK_HZ 2000UL\n"
                             "#define PQ_CLK_KR260_COMBINED_AES_HZ 1000UL\n#define PQ_CLK_KR260_COMBINED_KECCAK_HZ 2000UL\n#define PQ_CLK_TOLERANCE_PPM 10000UL\n")
        env = dict(os.environ, BOARD_CONFIG_H=hdr, PL_CLK_FILE=os.path.join(d, "p0"), PL1_CLK_FILE=os.path.join(d, "p1"))
        put(env["PL_CLK_FILE"], "1000\n"); put(env["PL1_CLK_FILE"], "2000\n")
        self.assertEqual(subprocess.run(["bash", SWAP, "checkclk", "combined"], capture_output=True, env=env).returncode, 0)
        env["BOARD_CONFIG_H"] = "/nonexistent.h"
        self.assertEqual(subprocess.run(["bash", SWAP, "checkclk", "combined"], capture_output=True, env=env).returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
