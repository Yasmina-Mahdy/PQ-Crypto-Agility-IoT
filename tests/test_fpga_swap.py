#!/usr/bin/env python3
"""test_fpga_swap.py - scripts/fpga_swap.sh run END TO END against stubs: no root, no board, no xmutil.
A temp tree stands in for /lib/firmware/xilinx, /dev, /sys/class/u-dma-buf, fpga_manager and the debugfs clock files; stub
`id` (root), `xmutil`, `lsmod`, `rmmod`, `insmod`, `fuser`, `mount` come first in PATH. aes, keccak and combined each load,
get their clocks checked and write the state file; wrong clocks / missing app / failing xmutil / missing buffer refuse and
leave the state at "none"."""
import os
import stat
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWAP = os.path.join(REPO, "scripts", "fpga_swap.sh")


def put(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def get(path):
    with open(path) as f:
        return f.read()


class Rig:
    def __init__(self, apps=("aes", "keccak", "combined")):
        self.d = tempfile.mkdtemp(prefix="fpgaswap.")
        d = self.d
        for sub in ("bin", "fw", "dev", "ub", "fpga", "clk"):
            os.makedirs(os.path.join(d, sub))
        for a in apps:
            os.makedirs(os.path.join(d, "fw", a))
        put(d + "/fpga/state", "operating\n")
        put(d + "/ub/udmabuf0/sync_mode", "0\n")
        put(d + "/u-dma-buf.ko", "")
        x = stat.S_IRWXU
        put(d + "/bin/id", "#!/bin/sh\n[ \"$1\" = -u ] && echo 0 || /usr/bin/id \"$@\"\n", x)
        put(d + "/bin/lsmod", "#!/bin/sh\nexit 0\n", x)
        put(d + "/bin/rmmod", "#!/bin/sh\nexit 0\n", x)
        put(d + "/bin/insmod", "#!/bin/sh\necho insmod \"$@\" >> \"$STUB_LOG\"\n", x)
        put(d + "/bin/fuser", "#!/bin/sh\nexit 1\n", x)
        put(d + "/bin/mount", "#!/bin/sh\nexit 0\n", x)
        put(d + "/bin/xmutil", """#!/bin/sh
echo xmutil "$@" >> "$STUB_LOG"
if [ "$1" = loadapp ]; then
    [ "${STUB_LOAD_FAIL:-0}" = 1 ] && exit 1
    [ "${STUB_NO_DEV:-0}" = 1 ] && exit 0
    : > "$PQ_DEV_DIR/udmabuf0"
    [ "$2" != aes ] && [ "$2" != keccak ] && [ "${STUB_NO_BUF1:-0}" != 1 ] && : > "$PQ_DEV_DIR/udmabuf1"
fi
exit 0
""", x)
        self.state = d + "/state"
        self.log = d + "/log"
        self.pl0, self.pl1 = d + "/clk/pl0", d + "/clk/pl1"
        self.clocks(99999999, 249999998)

    def clocks(self, pl0, pl1):
        put(self.pl0, "%d\n" % pl0)
        put(self.pl1, "%d\n" % pl1)

    def run(self, *args, **extra):
        d = self.d
        env = dict(os.environ, PATH=d + "/bin:" + os.environ["PATH"], STUB_LOG=self.log, PQ_FPGA_STATE_FILE=self.state,
                   UDMABUF_KO=d + "/u-dma-buf.ko", XILINX_FW_DIR=d + "/fw", PQ_DEV_DIR=d + "/dev", PQ_UDMABUF_SYSFS=d + "/ub",
                   FPGA_SYSFS=d + "/fpga", PL_CLK_FILE=self.pl0, PL1_CLK_FILE=self.pl1)
        env.update({k: str(v) for k, v in extra.items()})
        open(self.log, "a").close()
        return subprocess.run(["bash", SWAP, *args], capture_output=True, text=True, env=env)

    def calls(self):
        return get(self.log)

    def current(self):
        return get(self.state).strip() if os.path.exists(self.state) else None


class Swap(unittest.TestCase):
    def test_aes_end_to_end(self):
        r = Rig(); p = r.run("aes")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(r.current(), "aes")
        self.assertIn("xmutil loadapp aes", r.calls()); self.assertIn("xmutil unloadapp", r.calls()); self.assertIn("insmod", r.calls())
        self.assertEqual(get(r.d + "/ub/udmabuf0/sync_mode").strip(), "2")        # the AES DMA needs sync_mode 2
        self.assertIn("pl_clk0 99999999 Hz", p.stderr)
        self.assertNotIn("pl_clk1", p.stderr)                                     # one clock only on a single design

    def test_keccak_end_to_end(self):
        r = Rig(); r.clocks(249999998, 1)                                         # pl1 is irrelevant for a single design
        p = r.run("keccak")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(r.current(), "keccak"); self.assertIn("xmutil loadapp keccak", r.calls())
        self.assertEqual(get(r.d + "/ub/udmabuf0/sync_mode").strip(), "0")        # Keccak does not touch sync_mode

    def test_combined_end_to_end_two_clocks(self):
        r = Rig(); p = r.run("combined")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(r.current(), "combined"); self.assertIn("xmutil loadapp combined", r.calls())
        self.assertIn("pl_clk0(AES) 99999999 Hz", p.stderr); self.assertIn("pl_clk1(Keccak) 249999998 Hz", p.stderr)
        self.assertEqual(get(r.d + "/ub/udmabuf0/sync_mode").strip(), "2")
        self.assertTrue(os.path.exists(r.d + "/dev/udmabuf1"))

    def test_combined_app_name_override(self):
        r = Rig(apps=("aes", "keccak", "kc_both"))
        p = r.run("combined", COMBINED_APP="kc_both")
        self.assertEqual(p.returncode, 0, p.stderr); self.assertIn("xmutil loadapp kc_both", r.calls())

    def test_single_design_wrong_clock_refused(self):
        r = Rig(); r.clocks(249999998, 249999998)                                 # Keccak's clock under the AES design
        p = r.run("aes")
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none")
        self.assertIn("expected 99999999 Hz", p.stderr)
        r.clocks(99999999, 249999998)
        p = r.run("keccak")                                                       # AES clock under the Keccak design
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none")

    def test_combined_wrong_aes_clock_refused(self):
        r = Rig(); r.clocks(249999998, 249999998)
        p = r.run("combined")
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none")
        self.assertIn("pl_clk0(AES) clock is 249999998", p.stderr)

    def test_combined_wrong_keccak_clock_refused(self):
        r = Rig(); r.clocks(99999999, 99999999)
        p = r.run("combined")
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none")
        self.assertIn("pl_clk1(Keccak) clock is 99999999", p.stderr)

    def test_combined_both_wrong_and_later_value(self):
        r = Rig(); r.clocks(1, 1)
        self.assertEqual(r.run("combined").returncode, 1); self.assertEqual(r.current(), "none")
        r.clocks(99999999, 199999998)                                             # not accepted until the header line is edited
        self.assertEqual(r.run("combined").returncode, 1)

    def test_skip_clock_check(self):
        r = Rig(); r.clocks(1, 1)
        p = r.run("combined", FPGA_SKIP_CLK_CHECK=1)
        self.assertEqual(p.returncode, 0, p.stderr); self.assertEqual(r.current(), "combined")

    def test_app_not_installed(self):
        r = Rig(apps=("aes",))
        for design, hint in (("combined", "install B's combined"), ("keccak", "setup_on_board.sh")):
            p = r.run(design)
            self.assertEqual(p.returncode, 1); self.assertIn("not installed", p.stderr); self.assertIn(hint, p.stderr)
            self.assertIsNone(r.current())                                        # refused before anything was touched

    def test_xmutil_load_fails(self):
        r = Rig(); p = r.run("combined", STUB_LOAD_FAIL=1)
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none"); self.assertIn("loadapp combined failed", p.stderr)

    def test_missing_buffer_refused(self):
        r = Rig(); p = r.run("combined", STUB_NO_BUF1=1)
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none"); self.assertIn("udmabuf1", p.stderr)

    def test_fpga_not_operating_refused(self):
        r = Rig(); put(r.d + "/fpga/state", "unknown\n")
        p = r.run("aes")
        self.assertEqual(p.returncode, 1); self.assertEqual(r.current(), "none"); self.assertIn("not operating", p.stderr)

    def test_state_file_sequence_and_status(self):
        r = Rig()
        self.assertEqual(r.run("aes").returncode, 0)
        self.assertEqual(r.run("status").stdout.strip(), "aes")
        self.assertEqual(r.run("combined").returncode, 0)
        self.assertEqual(r.run("status").stdout.strip(), "combined")
        r.clocks(1, 1); r.run("aes")                                              # a refused swap must not leave the old name behind
        self.assertEqual(r.run("status").stdout.strip(), "none")

    def test_usage(self):
        r = Rig(); self.assertEqual(r.run("bogus").returncode, 2); self.assertEqual(r.run().returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
