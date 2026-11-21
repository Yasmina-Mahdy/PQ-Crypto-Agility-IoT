#!/usr/bin/env python3
"""Self-test of the kit's tools on SYNTHETIC inputs (nothing here is a result).

    python3 tests/test_kit.py          # from the kit directory; writes only to a temp dir
"""
import csv, json, os, random, subprocess, sys, tempfile, unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(KIT, "tools")
DATA = os.path.join(KIT, "data", "catalogue_v2")
sys.path.insert(0, TOOLS)
import stats_lib as S


def run(*args, cwd=None):
    p = subprocess.run([sys.executable, *args], capture_output=True, text=True, cwd=cwd)
    if p.returncode != 0:
        raise AssertionError(f"{args[0]} failed:\n{p.stdout}\n{p.stderr}")
    return p.stdout


class Stats(unittest.TestCase):
    def test_rule_of_three(self):
        for n in (30, 100, 300):
            self.assertAlmostEqual(S.clopper_pearson_upper(0, n), 1 - 0.05 ** (1 / n), places=4)
            self.assertLess(abs(S.clopper_pearson_upper(0, n) - 3 / n), 0.02)

    def test_wilson(self):
        lo, hi = S.wilson(0, 32)
        self.assertEqual(lo, 0.0); self.assertAlmostEqual(hi, 0.1072, places=3)

    def test_mcnemar_holm(self):
        self.assertAlmostEqual(S.mcnemar_exact(0, 10), 2 * 0.5 ** 10, places=8)
        self.assertEqual(S.mcnemar_exact(0, 0), 1.0)
        self.assertEqual(S.holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])

    def test_kappa(self):
        self.assertAlmostEqual(S.cohen_kappa(list("aabb"), list("aabb")), 1.0)
        self.assertAlmostEqual(S.cohen_kappa(list("abab"), list("baba")), -1.0)


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="kit_selftest_")

    def test_validate_catalogue(self):
        out = run(os.path.join(TOOLS, "validate_catalogue.py"), os.path.join(KIT, "data", "medical_catalogue_base32.json"), DATA)
        self.assertIn("ERRORS: 0", out)

    def test_score(self):
        sx = json.load(open(os.path.join(DATA, "unknown_types_SX.json")))["types"]
        rng = random.Random(1)
        g = os.path.join(self.tmp, "gold.csv"); d = os.path.join(self.tmp, "dec.csv")
        with open(g, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["type_id", "name", "category", "gold_horizon", "gold_reversibility", "gold_aggregation", "gold_mode", "contested", "weight"])
            for t in sx:  # SYNTHETIC gold mode rule, only to exercise the scorer
                mode = "pq" if t["gold"]["horizon"] in ("long-term", "permanent") else "classical"
                w.writerow([t["id"], t["name"], t["category"], *t["gold"].values(), mode, int(rng.random() < 0.05), 1])
        with open(d, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["set", "type_id", "system", "run", "pred_horizon", "pred_reversibility", "pred_aggregation", "pred_mode", "abstained", "latency_ms"])
            for t in sx:
                gm = "pq" if t["gold"]["horizon"] in ("long-term", "permanent") else "classical"
                for run_ in (1, 2, 3):
                    w.writerow(["SX", t["id"], "H", run_, *t["gold"].values(), gm if rng.random() > 0.03 else ("classical" if gm == "pq" else "pq"), 0, 900])
                w.writerow(["SX", t["id"], "R-fc", 1, "", "", "", "pq", 0, 0.01])
                w.writerow(["SX", t["id"], "B0", 1, "", "", "", "classical", 0, 0.01])
        out = run(os.path.join(TOOLS, "score_decisions.py"), "--gold", g, "--decisions", d, "--out", os.path.join(self.tmp, "score"))
        sc = {r["system"]: r for r in csv.DictReader(open(os.path.join(self.tmp, "score", "scores.csv"))) if r["subset"] == "all-uncontested"}
        self.assertEqual(float(sc["R-fc"]["fc_rate"]), 0.0)
        self.assertEqual(float(sc["R-fc"]["overuse_rate"]), 1.0)
        self.assertEqual(float(sc["B0"]["fc_rate"]), 1.0)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "score", "pairwise.csv")))
        self.__class__.scores = os.path.join(self.tmp, "score", "scores.csv")

    def test_merge_annotations(self):
        blind = list(csv.DictReader(open(os.path.join(DATA, "SX_blind_annotation.csv"))))
        sx = {t["id"]: t for t in json.load(open(os.path.join(DATA, "unknown_types_SX.json")))["types"]}
        rng = random.Random(2)
        paths = []
        for who in ("A", "B"):
            p = os.path.join(self.tmp, f"annot_{who}.csv"); paths.append(p)
            with open(p, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(blind[0].keys())); w.writeheader()
                for r in blind:
                    gl = dict(sx[r["id"]]["gold"])
                    if who == "B" and rng.random() < 0.1:
                        gl["horizon"] = rng.choice(["ephemeral", "short-term", "long-term", "permanent"])
                    w.writerow({**r, "annotator": who, **gl, "unsure(y/n)": "n"})
        out = run(os.path.join(TOOLS, "merge_annotations.py"), "--a", paths[0], "--b", paths[1],
                  "--sx", os.path.join(DATA, "unknown_types_SX.json"), "--out", os.path.join(self.tmp, "annot"))
        self.assertIn("Cohen's kappa", out)
        rows = list(csv.DictReader(open(os.path.join(self.tmp, "annot", "gold_cells.csv"))))
        self.assertEqual(len(rows), len(sx))

    def test_fleet_and_amortised(self):
        sc = os.path.join(self.tmp, "scen")
        run(os.path.join(TOOLS, "gen_fleet_scenario.py"), "--devices", os.path.join(DATA, "device_catalogue.json"),
            "--sx", os.path.join(DATA, "unknown_types_SX.json"), "--opens", "3000", "--churn", "1", "10", "--out", sc)
        summ = list(csv.DictReader(open(os.path.join(sc, "summary.csv"))))
        self.assertTrue(int(summ[1]["unknown_first_opens"]) > int(summ[0]["unknown_first_opens"]))
        ev = json.load(open(os.path.join(sc, "scenario_c10.json")))["events"]
        names = [e["type"] for e in ev if e["kind"] == "undefined"]
        self.assertEqual(len(names), len(set(names)), "a type is unknown only on its first open")
        lat = os.path.join(self.tmp, "lat.csv")
        with open(lat, "w", newline="") as f:  # SYNTHETIC latencies
            w = csv.writer(f); w.writerow(["run_id", "host", "cache", "stage", "ms"])
            for i in range(30):
                for st, ms in (("spawn", 80), ("jev_inference", 2500), ("mapping", 5), ("validate", 40), ("reload", 3)):
                    w.writerow([i, "pc", "off", st, ms * (0.8 + 0.4 * random.random())])
        ot = os.path.join(self.tmp, "open.csv")
        with open(ot, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["kind", "host", "ms"]); [w.writerow(["known", "pc", 2.0]) for _ in range(10)]
        am = os.path.join(self.tmp, "amortised.csv")
        run(os.path.join(TOOLS, "amortised_delay.py"), "--latency", lat, "--scenarios", os.path.join(sc, "summary.csv"),
            "--open-times", ot, "--out", am)
        self.__class__.amortised = am

    def test_record_run(self):
        out = subprocess.run([sys.executable, os.path.join(TOOLS, "record_run.py"), "--exp", "T0", "--label", "self test",
                              "--dry-run", "--hash", os.path.join(DATA, "medical_catalogue_v2.json"),
                              "--runs-dir", os.path.join(self.tmp, "runs"), "--", sys.executable, "-c", "print('hello')"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        d = [x for x in os.listdir(os.path.join(self.tmp, "runs")) if x != "RUNLOG.md"][0]
        meta = json.load(open(os.path.join(self.tmp, "runs", d, "meta.json")))
        self.assertFalse(meta["reportable"]); self.assertEqual(meta["exit_code"], 0)
        self.assertIn("hello", open(os.path.join(self.tmp, "runs", d, "stdout.log")).read())

    def test_zz_figures(self):
        try:
            import matplotlib  # noqa
        except ImportError:
            self.skipTest("matplotlib not installed")
        cm = os.path.join(self.tmp, "cellmap.csv")
        with open(cm, "w", newline="") as f:  # SYNTHETIC rho values
            w = csv.writer(f); w.writerow(["horizon", "reversibility", "aggregation", "rho", "mode"])
            for i, h in enumerate(["ephemeral", "short-term", "long-term", "permanent"]):
                for j, r in enumerate(["recoverable", "partial", "irreversible"]):
                    for k, g in enumerate(["one-off", "recurring"]):
                        rho = 0.05 * (3 ** i) * (1.6 ** j) * (1.3 ** k)
                        w.writerow([h, r, g, rho, "pq" if rho >= 1 else "classical"])
        args = [os.path.join(TOOLS, "make_figures.py"), "--cellmap", cm, "--out", os.path.join(self.tmp, "fig")]
        if getattr(self, "scores", None): args += ["--scores", self.scores]
        if getattr(self, "amortised", None): args += ["--amortised", self.amortised]
        out = run(*args)
        self.assertIn("F1", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
