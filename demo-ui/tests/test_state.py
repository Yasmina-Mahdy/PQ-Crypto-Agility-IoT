"""state.py: replay each real fixture and check what the gateway itself decided (brief prompt 2)."""
import csv
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bridge.parse import parse_line  # noqa: E402
from bridge import state as S  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def events(name, src="gateway"):
    out = []
    with open(os.path.join(FIX, name), encoding="utf-8", errors="replace") as f:
        for i, ln in enumerate(f):
            ev = parse_line(ln, src)
            if ev:
                ev["t"] = i
                out.append(ev)
    return S.annotate(out)


def final(name):
    return S.build(events(name))


def streams(d):
    return {d["streams"][k]["type"]: d["streams"][k] for k in d["stream_order"]}


class RouterStreams(unittest.TestCase):
    """make test-router-streams: 4 devices, Classical only / ECG escalation x2 / undefined -> JEV -> PQ."""

    @classmethod
    def setUpClass(cls):
        cls.ev = events("router-streams.gateway.log")
        cls.s = S.build(cls.ev)

    def test_four_devices(self):
        self.assertEqual(sorted(self.s["devices"]), ["device-01", "device-02", "device-03", "device-04"])

    def test_session_modes(self):
        d = self.s["devices"]
        self.assertEqual(d["device-01"]["kem"], "classical")
        self.assertEqual(d["device-01"]["status"], "classical")
        for n in ("device-02", "device-03", "device-04"):
            self.assertEqual(d[n]["kem"], "pq", n)
            self.assertEqual(d[n]["status"], "pq", n)

    def test_per_stream_decisions(self):
        d = self.s["devices"]
        s1 = streams(d["device-01"])
        self.assertEqual({t: (x["status"], x["mode"]) for t, x in s1.items()},
                         {"device-heartbeat": ("accepted", "classical"), "time-sync": ("accepted", "classical")})
        for n in ("device-02", "device-04"):
            s2 = streams(d[n])
            self.assertEqual(s2["ecg-waveform-stream"]["status"], "accepted")
            self.assertEqual(s2["ecg-waveform-stream"]["mode"], "pq")
            self.assertGreater(s2["ecg-waveform-stream"]["rho"], 1)
            self.assertEqual(s2["device-heartbeat"]["mode"], "classical")

    def test_held_then_accepted_on_escalation(self):
        """The ECG stream is held from its decision until escalation_done for that session."""
        s = S.initial_state()
        seen_held = released = False
        for ev in self.ev:
            S.apply(s, ev)
            d = s["devices"].get("device-02")
            if not d:
                continue
            st = streams(d).get("ecg-waveform-stream")
            if st and st["status"] == "held":
                seen_held = True
                self.assertFalse(released, "held again after the engine released it")
            if ev["kind"] == "escalation_done" and s["sessions"].get(str(ev["sess"])) == "device-02":
                released = True
                self.assertTrue(seen_held)
                self.assertEqual(streams(d)["ecg-waveform-stream"]["status"], "accepted")
        self.assertTrue(seen_held)

    def test_jev_parked_then_labelled(self):
        s = S.initial_state()
        parked = labelled = False
        for ev in self.ev:
            S.apply(s, ev)
            d = s["devices"].get("device-03")
            st = streams(d).get("oxygen-saturation-trend") if d else None
            if st and st["status"] == "jev":
                parked = True
            if parked and st and st["status"] in ("held", "accepted") and st["mode"] == "pq":
                labelled = True
        self.assertTrue(parked and labelled)
        self.assertEqual(self.s["jev"]["labelled"], 1)
        self.assertIn("oxygen-saturation-trend", self.s["jev"]["added"])
        self.assertTrue(streams(self.s["devices"]["device-03"])["oxygen-saturation-trend"]["jev"])

    def test_mode_never_goes_down(self):
        s = S.initial_state()
        was_pq = set()
        for ev in self.ev:
            S.apply(s, ev)
            for n, d in s["devices"].items():
                if d["kem"] == "pq":
                    was_pq.add(n)
                if n in was_pq:
                    self.assertEqual(d["kem"], "pq", "%s went down after %s" % (n, ev["kind"]))

    def test_server_links_never_carry_pq_on_classical(self):
        self.assertEqual(self.s["metrics"]["pq_on_classical"], 0)
        a = self.s["servers"]["server-a"]
        self.assertEqual(a["links"]["pq"], "up")
        self.assertGreater(a["rx"]["pq"], 0)

    def test_matches_gateway_decision_lines(self):
        """Every final stream mode equals the mode in the gateway's own last decision line for it."""
        last = {}
        sess = {}
        for ev in self.ev:
            if ev["kind"] == "session_open":
                sess[str(ev["sess"])] = ev["device"]
            if ev["kind"] == "stream_open":
                last[(sess[str(ev["sess"])], ev["type"])] = ev["mode"]
        for (dev, typ), mode in last.items():
            self.assertEqual(streams(self.s["devices"][dev])[typ]["mode"], mode, (dev, typ))

    def test_handshakes_named(self):
        names = {ev.get("peer") for ev in self.ev if ev["kind"] == "hs_peer"}
        self.assertTrue({"device-01", "device-02", "device-03", "device-04", "server-a"} <= names)
        # the server link's handshake is tagged as such and never shows as a device
        self.assertNotIn("server-a", self.s["devices"])


class StatsLines(unittest.TestCase):
    """make test-router-streams with PQ_STATS=1 (brief section 7): hal_stats and traffic reach the state."""

    @classmethod
    def setUpClass(cls):
        cls.ev = events("router-streams-stats.gateway.log")
        cls.s = S.build(cls.ev)

    def test_hal_stats(self):
        hal = self.s["metrics"]["hal"]
        self.assertIn("aes/software", hal)
        self.assertIn("keccak/software", hal)
        for v in hal.values():
            self.assertGreater(v["calls"], 0)
            self.assertGreaterEqual(v["p95_us"], v["p50_us"])

    def test_traffic_per_stream_with_types(self):
        tr = self.s["metrics"]["traffic"]
        self.assertTrue(tr)
        types = {v["type"] for v in tr.values()}
        self.assertIn("ecg-waveform-stream", types)
        self.assertIn("oxygen-saturation-trend", types)
        for v in tr.values():
            self.assertIn(v["dir"], ("rx", "tx"))
            self.assertIsNotNone(v["device"])          # sess -> device through session_open

    def test_same_decisions_as_without_stats(self):
        """PQ_STATS changes nothing the gateway decides."""
        d = self.s["devices"]
        self.assertEqual(d["device-01"]["kem"], "classical")
        for n in ("device-02", "device-03", "device-04"):
            self.assertEqual(d[n]["kem"], "pq")


class SimFleet(unittest.TestCase):
    """make sim-fleet (8 devices, 2 servers): every decision equals decisions.csv, no PQ data on a Classical link."""

    @classmethod
    def setUpClass(cls):
        cls.s = final("sim-fleet.gateway.log")
        with open(os.path.join(FIX, "sim-fleet.decisions.csv"), newline="") as f:
            cls.rows = list(csv.DictReader(f))

    def test_decisions_match_csv(self):
        self.assertTrue(self.rows)
        for r in self.rows:
            st = streams(self.s["devices"][r["device"]])[r["type"]]
            self.assertEqual(st["mode"], r["mode"], (r["device"], r["type"]))
            self.assertAlmostEqual(st["rho"], float(r["rho"]), places=4)

    def test_escalated_devices_end_pq(self):
        for r in self.rows:
            if r["escalated"] == "1":
                self.assertEqual(self.s["devices"][r["device"]]["kem"], "pq", r["device"])

    def test_links(self):
        self.assertEqual(self.s["metrics"]["pq_on_classical"], 0)
        self.assertEqual(sorted(self.s["servers"]), ["server-1", "server-2"])


class SingleSession(unittest.TestCase):
    """make test-risk-e2e scenarios (single-session gateway)."""

    def test_a_jev_then_escalation(self):
        s = final("risk-e2e-a.gateway.log")
        d = s["devices"]["Client-Node-01"]
        self.assertEqual(d["kem"], "pq")
        st = streams(d)
        self.assertEqual(st["oxygen-saturation-trend"]["status"], "accepted")
        self.assertEqual(st["oxygen-saturation-trend"]["mode"], "pq")
        self.assertEqual(st["device-heartbeat"]["mode"], "classical")
        self.assertEqual(s["jev"]["labelled"], 1)
        self.assertIsNotNone(s["metrics"]["timing"])

    def test_b1_jev_down_queue(self):
        s = final("risk-e2e-b1.gateway.log")
        self.assertEqual(s["devices"]["Client-Node-01"]["kem"], "classical")
        self.assertEqual(s["jev"]["labelled"], 1)      # the queued job finished once JEV was back

    def test_b2_jev_down_pq_for_now(self):
        s = final("risk-e2e-b2.gateway.log")
        self.assertEqual(s["devices"]["Client-Node-01"]["kem"], "pq")
        self.assertEqual(s["jev"]["status"], "down")

    def test_b3_hold_then_labelled(self):
        s = final("risk-e2e-b3.gateway.log")
        st = streams(s["devices"]["Client-Node-01"])
        self.assertEqual(st["infusion-dose-trend"]["status"], "accepted")
        self.assertEqual(st["infusion-dose-trend"]["mode"], "pq")

    def test_c_manifest_types(self):
        st = streams(final("risk-e2e-c.gateway.log")["devices"]["Client-Node-01"])
        self.assertEqual(st["patient-vitals-numerics"]["mode"], "pq")

    def test_d_refused_and_no_phantom_device(self):
        s = final("risk-e2e-d.gateway.log")
        self.assertEqual(list(s["devices"]), ["Client-Node-01"])
        d = s["devices"]["Client-Node-01"]
        self.assertEqual(d["status"], "refused")
        self.assertEqual(d["refused"]["code"], "manifest_mismatch")

    def test_k1_escalation_with_hw_options(self):
        s = final("risk-e2e-k1.gateway.log")
        self.assertEqual(s["devices"]["Client-Node-01"]["kem"], "pq")


class Synthetic(unittest.TestCase):
    """Rules with no fixture yet: refusals of a Classical-only device."""

    def run_lines(self, lines):
        evs = [e for e in (parse_line(ln) for ln in lines) if e]
        return S.build(S.annotate(evs))

    def test_stream_refused_peer_cannot_pq(self):
        s = self.run_lines([
            "  [RV2] rv2 seq=3 t=1 ev=session_open sess=5 device=device-03 class=infusion-pump device_pq=0 upstream_pq=1",
            "  [ROUTER] device device-03 connected from unix:x (it contacted us) -- KEM=classical SIG=classical -- 1 device(s) online",
            "  [RV2] rv2 seq=4 t=1 ev=stream_refused sess=5 stream=1 type=infusion-pump-status reason_code=peer_cannot_pq",
        ])
        d = s["devices"]["device-03"]
        self.assertEqual(d["status"], "refused")
        self.assertFalse(d["device_pq"])
        st = streams(d)["infusion-pump-status"]
        self.assertEqual((st["status"], st["reason_code"]), ("refused", "peer_cannot_pq"))

    def test_handshake_refused_kem_cap(self):
        s = self.run_lines([
            "  [GW]  Session created at 2026-11-22 10:00:00",
            "    supported KEM :  Classical (X25519)",
            "  [GW ERROR]  GW_ERR_PEER_KEM_CAP: peer d (x) cannot satisfy the required mode — recommended KEM=PQ SIG=PQ, "
            "peer offers KEM caps 0x01 SIG caps 0x01 — rejecting the session",
        ])
        # the peer is not named before step 11: nothing to attach to, and no phantom device
        self.assertEqual(s["devices"], {})

    def test_reduce_is_pure(self):
        s0 = S.initial_state()
        ev = parse_line("  [RV2] rv2 seq=3 t=1 ev=session_open sess=1 device=d1 class=c device_pq=1 upstream_pq=1")
        s1 = S.reduce(s0, ev)
        self.assertEqual(s0["devices"], {})
        self.assertIn("d1", s1["devices"])


if __name__ == "__main__":
    unittest.main()
