"""story.py + the replay player: key moments, Next/Back, chapters, spotlight choice, captions."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bridge.bridge import Player, load_events, load_json  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures")
TOPO = load_json(os.path.join(ROOT, "config", "topology.json"))


def player(name, scenario=None):
    pl = Player(TOPO, scenario or {}, live=False, label=name)
    pl.load(load_events(os.path.join(FIX, name)))
    return pl


class KeyMoments(unittest.TestCase):
    def test_router_streams_moments(self):
        pl = player("router-streams.gateway.log")
        kinds = [k["kind"] for k in pl.story.keys]
        self.assertEqual(kinds[0], "hs_offer")                    # hello first
        self.assertIn("handshake_done", kinds)
        self.assertIn("jev_start", kinds)
        self.assertIn("rekey_start", kinds)
        self.assertIn("escalation_done", kinds)
        self.assertEqual(kinds[-1], "end")
        decisions = [k for k in pl.story.keys if k["kind"] == "stream_open"]
        # one Classical, one PQ, one JEV-labelled PQ decision: repeats on other devices are not new moments
        self.assertEqual(len(decisions), 3)
        idx = [k["i"] for k in pl.story.keys]
        self.assertEqual(idx, sorted(idx))

    def test_spotlight_follows_the_moment(self):
        pl = player("router-streams.gateway.log")
        want = {"hs_offer": "hs", "handshake_done": "hs", "stream_open": "risk", "jev_start": "jev", "rekey_start": "rekey",
                "escalation_done": "up", "route": "crypto", "end": "perf"}
        for k in pl.story.keys:
            pl._goto(k["i"])
            sn = pl.snapshot()
            self.assertEqual(sn["story"]["spotlight"]["k"], want[k["kind"]], k)
            self.assertTrue(sn["story"]["caption"], k)

    def test_captions_name_devices_from_topology(self):
        pl = player("router-streams.gateway.log")
        caps = []
        for k in pl.story.keys:
            pl._goto(k["i"])
            caps.append(pl.snapshot()["story"]["caption"])
        joined = " ".join(caps)
        self.assertIn("ESP32-0", joined)
        self.assertNotIn("a device opens", joined)


class Controls(unittest.TestCase):
    def test_next_back_are_inverse(self):
        pl = player("risk-e2e-a.gateway.log")
        pl.control({"action": "restart"})
        seen = []
        while pl.pos < len(pl.events) - 1:
            pl.control({"action": "next"})
            seen.append((pl.pos, json.dumps(pl.snapshot()["state"], sort_keys=True)))
        self.assertEqual([p for p, _ in seen], [k["i"] for k in pl.story.keys])
        for pos, st in reversed(seen[:-1]):
            pl.control({"action": "back"})
            self.assertEqual(pl.pos, pos)
            self.assertEqual(json.dumps(pl.snapshot()["state"], sort_keys=True), st)   # Back rebuilds the same state

    def test_chapters_from_scenario(self):
        scn = {"chapters": [
            {"title": "1 · Normal session", "starts_at": {"kind": "hs_begin"}},
            {"title": "3 · Unknown data", "starts_at": {"kind": "jev_start"}},
            {"title": "Performance", "perf": True}]}
        pl = player("risk-e2e-a.gateway.log", scn)
        chs = pl.snapshot()["ctl"]["chapters"]
        self.assertEqual([c["title"] for c in chs], ["1 · Normal session", "3 · Unknown data", "Performance"])
        pl.control({"action": "chapter", "value": 1})
        self.assertEqual(pl.snapshot()["story"]["spotlight"]["k"], "jev")
        pl.control({"action": "perf"})
        self.assertEqual(pl.snapshot()["story"]["spotlight"]["k"], "perf")
        self.assertEqual(pl.snapshot()["ctl"]["chapter"], 2)

    def test_snapshot_is_json_and_safe(self):
        pl = player("router-streams.gateway.log")
        for k in pl.story.keys:
            pl._goto(k["i"])
            txt = json.dumps(pl.snapshot(), ensure_ascii=False)
            self.assertNotIn("[HEX]", txt)
            self.assertNotIn("http://", txt)


if __name__ == "__main__":
    unittest.main()
