"""make_registry_v1.py with a THROWAWAY decisions file in a temp directory. These are test inputs, not proposals: no label decision is made here."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

JEV = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(JEV))
import rv2_eval as ev  # noqa: E402

V0 = ev.REPO / "risk_v2/config/registry/registry_v0.json"
TOOL = JEV / "make_registry_v1.py"


def run(tmp, decisions, extra=()):
    d = Path(tmp) / "dec.json"
    d.write_text(json.dumps(decisions))
    out = Path(tmp) / "v1.json"
    cmd = [sys.executable, str(TOOL), "--decisions", str(d), "--out", str(out), "--changelog", str(Path(tmp) / "log.md"), *extra]
    if os.environ.get("RV2_REGISTRY_REPORT"):
        cmd += ["--loader", os.environ["RV2_REGISTRY_REPORT"]]
    return subprocess.run(cmd, capture_output=True, text=True), out


BASE = {"approved_by": "TEST SIGNER", "approved_on": "2026-11-05", "version": "test-v1"}


class T(unittest.TestCase):
    def test_no_changes_resigns_everything_and_changes_no_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, out = run(tmp, {**BASE, "changes": {}})
            self.assertEqual(r.returncode, 0, r.stderr)
            v0, v1 = json.loads(V0.read_text()), json.loads(out.read_text())
            self.assertEqual(v1["registry_version"], "test-v1")
            for a, b in zip(v0["entries"], v1["entries"]):
                for k in ("horizon", "reversibility", "aggregation", "stream_type", "allowed_classes"):
                    self.assertEqual(a[k], b[k])
                self.assertEqual((b["approved_by"], b["approved_on"], b["review_by"]), ("TEST SIGNER", "2026-11-05", "2027-11-05"))

    def test_change_needs_a_reason_and_only_label_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, _ = run(tmp, {**BASE, "changes": {"time-sync": {"horizon": "short-term"}}})
            self.assertNotEqual(r.returncode, 0)
            r, _ = run(tmp, {**BASE, "changes": {"time-sync": {"horizon": "short-term", "reason": "x", "status": "withdrawn"}}})
            self.assertNotEqual(r.returncode, 0)
            r, _ = run(tmp, {**BASE, "changes": {"no-such-type": {"horizon": "short-term", "reason": "x"}}})
            self.assertNotEqual(r.returncode, 0)

    def test_change_is_recorded_with_because_and_version_bump(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, out = run(tmp, {**BASE, "changes": {"device-heartbeat": {"horizon": "short-term", "reason": "test input only"}}})
            self.assertEqual(r.returncode, 0, r.stderr)
            e = next(x for x in json.loads(out.read_text())["entries"] if x["stream_type"] == "device-heartbeat")
            old = next(x for x in json.loads(V0.read_text())["entries"] if x["stream_type"] == "device-heartbeat")
            self.assertEqual(e["horizon"], "short-term")
            self.assertEqual(e["version"], old["version"] + 1)
            self.assertIn("because test input only", e["label_rationale"])
            self.assertIn("device-heartbeat", (Path(tmp) / "log.md").read_text())

    def test_v0_is_never_modified_and_not_a_valid_output_path(self):
        before = V0.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "dec.json"
            d.write_text(json.dumps({**BASE, "changes": {}}))
            r = subprocess.run([sys.executable, str(TOOL), "--decisions", str(d), "--out", str(V0)], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
        self.assertEqual(V0.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
