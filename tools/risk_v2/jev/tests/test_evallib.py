"""Tests for the evaluation library: statistics, candidates, the freeze gate, and test-set determinism. MOCK data only."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

JEV = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(JEV))
import evallib as L  # noqa: E402
import rv2_eval as ev  # noqa: E402


class Stats(unittest.TestCase):
    def test_wilson_known_values(self):
        lo, hi = L.wilson(0, 32)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.1073, places=3)          # zero errors in 32: upper bound near 10.7% (rule of three says ~9.4%)
        lo, hi = L.wilson(16, 32)
        self.assertAlmostEqual(lo, 0.3363, places=3)
        self.assertAlmostEqual(hi, 0.6637, places=3)
        self.assertEqual(L.wilson(0, 0), (0.0, 1.0))
        lo, hi = L.wilson(32, 32)
        self.assertEqual(hi, 1.0)

    def test_rule_of_three(self):
        self.assertAlmostEqual(L.rule_of_three(32), 3 / 32)

    def test_mcnemar_exact(self):
        self.assertEqual(L.mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(L.mcnemar_exact(4, 0), 0.125)  # 2 * (1/16)
        self.assertAlmostEqual(L.mcnemar_exact(5, 5), 1.0)
        self.assertAlmostEqual(L.mcnemar_exact(10, 0), 2 / 1024)
        self.assertEqual(L.mcnemar_exact(3, 7), L.mcnemar_exact(7, 3))


class Candidates(unittest.TestCase):
    def setUp(self):
        self.pol = ev.load_policy(L.POLICY)
        self.reg = {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}

    def test_candidate_2_refuse_and_pq_for_unknown(self):
        self.assertEqual(L.cand_2("not-in-registry", self.reg, self.pol, "refuse"), "Refused")
        self.assertEqual(L.cand_2("not-in-registry", self.reg, self.pol, "pq"), "PQ")
        self.assertEqual(L.cand_2("ecg-waveform-stream", self.reg, self.pol, "refuse"), "PQ")
        self.assertEqual(L.cand_2("device-heartbeat", self.reg, self.pol, "refuse"), "Classical")

    def test_missing_jev_answer_fails_toward_pq(self):
        self.assertEqual(L.cand_1(None), "PQ")
        self.assertEqual(L.cand_1b(None, "numeric", self.pol)[0], "PQ")

    def test_h_strict_needs_approval_only_for_jev_classical(self):
        prov = L.Provider("mock")
        row = {"stream_type": "lobby-humidity", "device": "room_sensor", "data_type": "lobby_humidity", "fields": "temperature|humidity",
               "department": "Ward", "data_class": "telemetry", "key": "Classical"}
        self.assertEqual(L.cand_3(row, {}, self.pol, prov, False), ("Classical", 0))
        self.assertEqual(L.cand_3(row, {}, self.pol, prov, True), ("Classical", 1))
        row2 = dict(row, key="PQ")                             # the owner would override a wrong Classical to PQ
        self.assertEqual(L.cand_3(row2, {}, self.pol, prov, True), ("PQ", 1))

    def test_score_counts_unsure_and_refusals_separately(self):
        s = L.score([("PQ", "PQ"), ("PQ", "Classical"), ("Classical", "PQ"), ("Classical", "Classical"), ("Unsure", "PQ"), ("PQ", "Refused")])
        self.assertEqual((s["n"], s["n_hard"], s["unsure"], s["refused"]), (6, 5, 1, 1))
        self.assertEqual((s["false_classical"], s["false_pq"], s["correct"]), (1, 1, 2))


class Hygiene(unittest.TestCase):
    def test_real_runs_refuse_without_freeze(self):
        frozen = L.FROZEN
        backup = frozen.read_bytes() if frozen.exists() else None
        try:
            if frozen.exists():
                frozen.unlink()
            r = subprocess.run([sys.executable, str(JEV / "experiments/e1_known.py"), "--source", "live"], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("frozen.json is missing", r.stderr + r.stdout)
        finally:
            if backup is not None:
                frozen.write_bytes(backup)

    def test_freeze_detects_a_changed_file(self):
        frozen = L.FROZEN
        backup = frozen.read_bytes() if frozen.exists() else None
        m = JEV / "mapping.py"
        orig = m.read_bytes()
        try:
            L.freeze()
            self.assertIsNone(L.check_frozen())
            m.write_bytes(orig + b"\n# tampered\n")
            self.assertIn("mapping.py", L.check_frozen())
        finally:
            m.write_bytes(orig)
            if backup is not None:
                frozen.write_bytes(backup)
            elif frozen.exists():
                frozen.unlink()

    def test_mock_output_is_separate_and_marked(self):
        prov = L.Provider("mock")
        self.assertEqual(L.out_dir(prov).name, "results_mock")
        self.assertEqual(L.meta(prov)["source"], "MOCK")

    def test_test_sets_are_deterministic(self):
        before = {f: hashlib.sha256((L.SETS / f).read_bytes()).hexdigest() for f in ("s1_known.csv", "s2_draws.json", "s5_perturbed.csv")}
        subprocess.run([sys.executable, str(JEV / "make_test_sets.py")], check=True, capture_output=True)
        after = {f: hashlib.sha256((L.SETS / f).read_bytes()).hexdigest() for f in before}
        self.assertEqual(before, after)

    def test_s2_draws_cover_three_churn_levels_with_20_seeds(self):
        d = json.loads((L.SETS / "s2_draws.json").read_text())["draws"]
        self.assertEqual(len(d), 60)
        for pct, n in ((10, 3), (25, 8), (50, 16)):
            sel = [x for x in d if x["churn_pct"] == pct]
            self.assertEqual((len(sel), {x["n_removed"] for x in sel}), (20, {n}))
        self.assertEqual(len({tuple(x["removed"]) for x in d if x["churn_pct"] == 25}) > 1, True)

    def test_s5_labels_equal_the_original_rows_labels(self):
        key = {r["stream_type"]: r["label"] for r in L.read_csv(L.DATA / "answer_key_v1.csv")}
        for r in L.read_csv(L.SETS / "s5_perturbed.csv"):
            self.assertEqual(r["expected_label"], key[r["orig_type"]])

    def test_s3_template_is_empty_claude_does_not_write_it(self):
        self.assertEqual(len(L.read_csv(L.SETS / "s3_template.csv")), 0)

    def test_answer_key_hash_matches_the_recorded_one(self):
        rec = (L.DATA / "answer_key_v1.sha256").read_text().split()[0]
        self.assertEqual(hashlib.sha256((L.DATA / "answer_key_v1.csv").read_bytes()).hexdigest(), rec)


if __name__ == "__main__":
    unittest.main()
