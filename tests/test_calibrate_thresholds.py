#!/usr/bin/env python3
"""tests/test_calibrate_thresholds.py -- tools/calibrate_thresholds.py on synthetic summary.csv files with a known crossover, plus
the committed KR260 run. No hardware. Run: python3 tests/test_calibrate_thresholds.py"""
import csv, io, os, re, shutil, subprocess, sys, tempfile, unittest, contextlib

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "tools"))
import calibrate_thresholds as ct

COLS = ["board", "section", "op", "tier", "backend", "backend_detail", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions", "alignment",
        "window_s", "unit", "median", "min", "max", "n"]
SIZES = [16, 64, 256, 1024, 4096, 16384, 65536]


def row(board, op, backend, size, us, alg=None, direction=None, section=None, sessions=1, tier=""):
    """One summary row for a call that takes `us` microseconds at `size` bytes (throughput = size / us MB/s)."""
    a = {"aes": ("AES-256-GCM", "enc", "aes_grid"), "keccak": ("SHA3-256", "hash", "keccak")}[op]
    return dict(board=board, section=section or a[2], op=op, tier=tier, backend=backend, backend_detail="", algorithm=alg or a[0], direction=direction or a[1],
                size_bytes=size, aad_bytes=0, sessions=sessions, alignment="aligned64" if op == "aes" else "n/a", window_s="0.3", unit="MB/s",
                median="%.6g" % (size / us), min="%.6g" % (size / us), max="%.6g" % (size / us), n=5)


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS, extrasaction="ignore"); w.writeheader(); w.writerows(rows)


def synth(board="kr260_combined", hw=(10.0, 0.03), sw=(2.0, 0.04), sw_name="sw_unaccel", op="aes", hw_name="dma_poll", extra=()):
    rows = []
    for s in SIZES:
        rows.append(row(board, op, hw_name, s, hw[0] + hw[1] * s))
        rows.append(row(board, op, sw_name, s, sw[0] + sw[1] * s))
    return rows + list(extra)


def run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = ct.main(args)
    return rc, out.getvalue(), err.getvalue()


def slurp(path):
    with open(path) as f:
        return f.read()


class Calibrate(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="calib")
        self.addCleanup(shutil.rmtree, self.d)
        self.csv = os.path.join(self.d, "summary.csv")
        self.cfg = os.path.join(self.d, "board_config.h")
        shutil.copy(os.path.join(REPO, "hal", "board_config.h"), self.cfg)
        # the committed file carries the kr260_combined values measured on 2026-11-23 and the pynqz2 values of 2026-11-24: these tests start from the uncalibrated state
        t = open(self.cfg).read()
        t = re.sub(r"(#define\s+PQ_HWQ_(?:KR260_COMBINED|PYNQZ2)_\w+\s+)\d+UL", r"\g<1>0UL", t)
        open(self.cfg, "w").write(t)

    def values(self, text, prefix):
        return {f: int(re.search(r"#define\s+%s%s\s+(\d+)UL" % (prefix, f), text).group(1)) for f in ct.FIELDS}

    def test_crossover_matches_the_analytic_value(self):
        # hw 10 + 0.03 s  =  sw 2 + 0.04 s  ->  s = 800 B
        write_csv(self.csv, synth())
        rc, out, err = run([self.csv, "--config", self.cfg, "--apply", "--engine", "aes"])
        self.assertEqual(rc, 0, err)
        v = self.values(slurp(self.cfg), "PQ_HWQ_KR260_COMBINED_AES_")
        self.assertTrue(800 <= v["MIN_BYTES"] <= 816 and v["MIN_BYTES"] % 16 == 0, v)
        self.assertAlmostEqual(v["HW_FIXED_NS"], 10000, delta=100); self.assertAlmostEqual(v["HW_NS_PER_KIB"], 30720, delta=300)
        self.assertAlmostEqual(v["SW_FIXED_NS"], 2000, delta=100); self.assertAlmostEqual(v["SW_NS_PER_KIB"], 40960, delta=400)
        self.assertEqual(v["MAX_WAIT_US"], 2000)
        # nothing else changed: the other presets and the Keccak engine are still uncalibrated
        self.assertEqual(self.values(slurp(self.cfg), "PQ_HWQ_PYNQZ2_AES_")["HW_FIXED_NS"], 0)
        self.assertEqual(self.values(slurp(self.cfg), "PQ_HWQ_KR260_COMBINED_KECCAK_")["HW_FIXED_NS"], 0)
        self.assertEqual(self.values(slurp(self.cfg), "PQ_HWQ_KR260_AES_")["HW_FIXED_NS"], 0)

    def test_hardware_always_faster_and_never_faster(self):
        write_csv(self.csv, synth(hw=(1.0, 0.01), sw=(2.0, 0.04)))
        self.assertEqual(run([self.csv, "--config", self.cfg, "--apply", "--engine", "aes"])[0], 0)
        self.assertEqual(self.values(slurp(self.cfg), "PQ_HWQ_KR260_COMBINED_AES_")["MIN_BYTES"], 0)
        write_csv(self.csv, synth(hw=(10.0, 0.05), sw=(2.0, 0.04)))
        self.assertEqual(run([self.csv, "--config", self.cfg, "--apply", "--engine", "aes"])[0], 0)
        self.assertEqual(self.values(slurp(self.cfg), "PQ_HWQ_KR260_COMBINED_AES_")["MIN_BYTES"], ct.NEVER)

    def test_primary_is_the_unaccelerated_row_never_the_best_software(self):
        # libsodium (fast, CPU AES instructions) is present but must not be used; with no primary row the tool refuses
        rows = [r for r in synth(sw_name="libsodium")]
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--engine", "aes"])
        self.assertEqual(rc, 2); self.assertIn("no PRIMARY", err); self.assertIn("libsodium", err)
        # naming it explicitly is allowed
        self.assertEqual(run([self.csv, "--config", self.cfg, "--engine", "aes", "--primary-aes", "libsodium"])[0], 0)
        # a row flagged primary in the file wins over the name list
        rows = synth(sw_name="openssl_scalar", sw=(50.0, 0.4)) + [dict(r, backend="x_primary") for r in synth(sw=(2.0, 0.04)) if r["backend"] == "sw_unaccel"]
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--engine", "aes", "--primary-aes", "x_primary"])
        self.assertEqual(rc, 0); self.assertIn("x_primary", out)

    def test_tier_column_picks_the_baseline_row_before_any_name(self):
        # a CSV with the benchmark's tier column: the tier == "baseline" row wins even though its name is in no list, even though a
        # name-list backend (openssl_scalar) is present, and with no --primary-aes given
        rows = synth(sw_name="weird_baseline", sw=(2.0, 0.04))
        for r in rows:
            r["tier"] = "baseline" if r["backend"] == "weird_baseline" else "hardware"
        rows += [dict(r, backend="openssl_scalar", tier="accelerated") for r in synth(sw=(50.0, 0.4)) if r["backend"] == "sw_unaccel"]
        rows += [dict(r, backend="libsodium", tier="accelerated") for r in synth(sw=(0.5, 0.005)) if r["backend"] == "sw_unaccel"]
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--engine", "aes"])
        self.assertEqual(rc, 0, err); self.assertRegex(out, r"AES\s+weird_baseline")
        # an explicit --primary-aes still wins over the tier column
        rc, out, err = run([self.csv, "--config", self.cfg, "--engine", "aes", "--primary-aes", "openssl_scalar"])
        self.assertEqual(rc, 0, err); self.assertRegex(out, r"AES\s+openssl_scalar")
        # a tier column with no baseline row falls back to the name list
        rows = [dict(r, tier="accelerated") for r in synth(sw_name="sw_unaccel")]
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--engine", "aes"])
        self.assertEqual(rc, 0, err); self.assertRegex(out, r"AES\s+sw_unaccel")

    def test_preference_order_and_keccak(self):
        rows = synth(sw_name="openssl_scalar", sw=(9.0, 0.09)) + [r for r in synth(sw_name="sw_unaccel", sw=(2.0, 0.04)) if r["backend"] == "sw_unaccel"]
        rows += synth(op="keccak", hw_name="keccak_hw", sw_name="keccak_sw", hw=(7.0, 0.001), sw=(1.0, 0.012))
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--apply"])
        self.assertEqual(rc, 0, err)
        self.assertRegex(out, r"AES\s+sw_unaccel")
        self.assertRegex(out, r"KECCAK\s+keccak_sw")
        v = self.values(slurp(self.cfg), "PQ_HWQ_KR260_COMBINED_KECCAK_")
        self.assertTrue(540 <= v["MIN_BYTES"] <= 560, v)         # 7 + 0.001 s = 1 + 0.012 s -> 545 B

    def test_patch_applies_with_git_apply_and_matches_apply(self):
        write_csv(self.csv, synth())
        patch = os.path.join(self.d, "c.patch")
        self.assertEqual(run([self.csv, "--config", self.cfg, "--engine", "aes", "--patch-out", patch])[0], 0)
        before = slurp(self.cfg)
        work = os.path.join(self.d, "tree"); os.makedirs(os.path.join(work, "hal"))
        shutil.copy(self.cfg, os.path.join(work, "hal", "board_config.h"))
        self.assertEqual(before, slurp(self.cfg))     # patch only, file untouched
        subprocess.run(["git", "apply", "--check", patch], cwd=work, check=True)
        subprocess.run(["git", "apply", patch], cwd=work, check=True)
        run([self.csv, "--config", self.cfg, "--engine", "aes", "--apply"])
        self.assertEqual(slurp(os.path.join(work, "hal", "board_config.h")), slurp(self.cfg))

    def test_boards_and_missing_engines(self):
        rows = synth(board="pc") + synth(board="pynqz2", hw_name="axi_lite")
        write_csv(self.csv, rows)
        rc, out, err = run([self.csv, "--config", self.cfg, "--apply"])
        self.assertEqual(rc, 0, err)
        self.assertIn("pc: not a preset", out)
        self.assertIn("pynqz2/KECCAK: no hardware rows", out)
        t = slurp(self.cfg)
        self.assertGreater(self.values(t, "PQ_HWQ_PYNQZ2_AES_")["HW_FIXED_NS"], 0)
        self.assertEqual(self.values(t, "PQ_HWQ_KR260_COMBINED_AES_")["HW_FIXED_NS"], 0)

    def test_bad_input(self):
        with open(self.csv, "w") as f:
            f.write("a,b\n1,2\n")
        self.assertEqual(run([self.csv, "--config", self.cfg])[0], 2)
        self.assertEqual(run([os.path.join(self.d, "nope.csv")])[0], 2)

    def test_committed_kr260_run(self):
        s = os.path.join(REPO, "docs", "hw_runs", "20261121_kr260_combined", "k7_full", "summary.csv")
        if not os.path.exists(s):
            self.skipTest("run folder not present")
        rc, out, err = run([s, "--config", self.cfg, "--apply"])
        self.assertEqual(rc, 0, err)
        t = slurp(self.cfg)
        self.assertTrue(4096 <= self.values(t, "PQ_HWQ_KR260_COMBINED_AES_")["MIN_BYTES"] <= 4400)
        self.assertTrue(400 <= self.values(t, "PQ_HWQ_KR260_COMBINED_KECCAK_")["MIN_BYTES"] <= 800)

    def test_config_values_survive_the_c_parser(self):
        """The rewritten board_config.h still compiles and the preset carries the values (what the HAL will read)."""
        write_csv(self.csv, synth())
        run([self.csv, "--config", self.cfg, "--apply", "--engine", "aes"])
        src = os.path.join(self.d, "t.c")
        with open(src, "w") as f:
            f.write('#include "board_config.h"\n#include <stdio.h>\nint main(void){const pq_board_t*b=pq_board_find("kr260_combined");'
                             'printf("%lu %lu %lu\\n",b->aes_q.min_bytes,b->aes_q.hw_fixed_ns,b->keccak_q.hw_fixed_ns);return 0;}\n')
        shutil.copy(os.path.join(REPO, "hal", "hw_queue_types.h"), self.d)
        exe = os.path.join(self.d, "t")
        subprocess.run(["cc", "-Wall", "-Werror", "-o", exe, src, "-I", self.d], check=True)
        mn, hwf, kf = map(int, subprocess.run([exe], capture_output=True, text=True, check=True).stdout.split())
        self.assertTrue(800 <= mn <= 816 and abs(hwf - 10000) < 100 and kf == 0, (mn, hwf, kf))


if __name__ == "__main__":
    unittest.main(verbosity=2)
