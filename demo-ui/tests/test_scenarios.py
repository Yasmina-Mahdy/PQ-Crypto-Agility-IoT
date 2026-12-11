"""Scenario buttons: done / fail detection, requirements, timeouts, process exits, reset. No processes are started: the
runner is given a fake Popen and a fake clock, and fed the events a real run produced (parse.parse_line on real lines)."""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bridge import parse
from bridge.live import Live
from bridge.scenarios import Runner, match

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = json.load(open(os.path.join(os.path.dirname(HERE), "config", "scenarios", "live.json"), encoding="utf-8"))


class FakeProc:
    _pid = 1000

    def __init__(self, argv, **kw):
        FakeProc._pid += 1
        self.argv, self.pid = argv, FakeProc._pid
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(b"")
        self.code = None
        self.sent = []

    def poll(self):
        return self.code

    def wait(self):
        return self.code or 0

    def terminate(self):
        self.code = -15

    def kill(self):
        self.code = -9


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def rv2(line):
    return parse.parse_line("  [RV2] rv2 seq=1 t=20779.5 ev=" + line)


def feed(live, *lines, src="gateway"):
    for ln in lines:
        live.add_line(src, ln)


SESSION1 = "  [RV2] rv2 seq=3 t=20779.65514 ev=session_open sess=1 device=device-01 class=bedside-monitor device_pq=1 upstream_pq=1"
OPEN_HB = ("  [RV2] rv2 seq=4 t=20779.65514 ev=stream_open sess=1 stream=1 type=device-heartbeat tier=moderate L=0.02 f_now=0.0008 "
           "f_nowL=0.001 p_q=0.00026 q=0.2 rho=0.0013 mode=classical action=none reason=stream_open policy=p registry=r entry_v=1")
OPEN_TS = OPEN_HB.replace("stream=1 type=device-heartbeat", "stream=2 type=time-sync")
OPEN_ECG = ("  [RV2] rv2 seq=7 t=20779.65514 ev=stream_open sess=1 stream=3 type=ecg-waveform-stream tier=high L=7 f_now=0.04 "
            "f_nowL=0.9 p_q=0.4 q=0.2 rho=2.1 mode=pq action=escalate reason=stream_open policy=p registry=r entry_v=1")
ESC_DONE = "  [RV2] rv2 seq=12 t=20779.65514 ev=escalation_done sess=1 ok=1 trigger=3 session_mode=pq"
REKEY_DONE = "  [ROUTER] device-01: rekeyed in 42 ms -- KEM=PQ SIG=PQ, new keys active"
REKEY_START = "  [ROUTER] device-01: a stream needs PQ -- escalating"


def rig(popen=FakeProc):
    live = Live({}, live=True)
    clock = Clock()
    r = Runner(CFG, live, target="pc", variables={"T": "build/x"}, popen=popen, now=clock)
    live.runner = r
    return live, r, clock


class TestMatch(unittest.TestCase):
    def test_device_matches_attributed_device(self):
        self.assertTrue(match({"device": "d1", "kind": "k"}, {"kind": "k", "_dev": "d1"}))
        self.assertTrue(match({"device": "d1"}, {"device": "d1"}))
        self.assertFalse(match({"device": "d1"}, {"device": "d2"}))
        self.assertFalse(match({"kind": "a"}, {"kind": "b"}))


class TestStep1(unittest.TestCase):
    def test_done_only_after_both_events(self):
        live, r, _ = rig()
        ok, err = r.run(1)
        self.assertTrue(ok, err)
        self.assertEqual(r.snapshot()["steps"][0]["status"], "running")
        feed(live, SESSION1)
        self.assertEqual(r.snapshot()["steps"][0]["status"], "running")      # the stream is not accepted yet
        feed(live, OPEN_HB)
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "done")
        self.assertIsNotNone(s["dur_ms"])

    def test_events_before_the_click_do_not_count(self):
        live, r, _ = rig()
        feed(live, SESSION1, OPEN_HB)
        r.run(1)
        self.assertEqual(r.snapshot()["steps"][0]["status"], "running")

    def test_waiting_for_lists_what_is_missing(self):
        live, r, _ = rig()
        r.run(1)
        feed(live, SESSION1)
        w = r.snapshot()["steps"][0]["waiting_for"]
        self.assertEqual(len(w), 1)
        self.assertIn("stream_accept", w[0])

    def test_refused_stream_fails_with_the_gateway_line(self):
        live, r, _ = rig()
        r.run(1)
        feed(live, SESSION1)
        feed(live, "  [RV2] rv2 seq=5 t=1.0 ev=stream_refused sess=1 stream=1 type=device-heartbeat reason_code=no_manifest")
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "failed")
        self.assertIn("stream refused", s["error"])
        self.assertIn("ev=stream_refused", s["error"])        # the actual log line


class TestRequirements(unittest.TestCase):
    def test_steps_2_and_3_wait_for_step_1(self):
        live, r, _ = rig()
        steps = r.snapshot()["steps"]
        self.assertFalse(steps[1]["enabled"])
        self.assertFalse(steps[2]["enabled"])
        self.assertIn("step 1", steps[1]["blocked"])
        self.assertTrue(steps[0]["enabled"] and steps[3]["enabled"] and steps[4]["enabled"])
        ok, err = r.run(2)
        self.assertFalse(ok)
        self.assertIn("step 1", err)

    def test_they_open_once_the_session_is_up_and_the_process_is_alive(self):
        live, r, _ = rig()
        r.run(1)
        feed(live, SESSION1, OPEN_HB)
        steps = r.snapshot()["steps"]
        self.assertTrue(steps[1]["enabled"] and steps[2]["enabled"])
        r.procs[1].code = 0                                        # the device process ends
        steps = r.snapshot()["steps"]
        self.assertFalse(steps[1]["enabled"])
        self.assertIn("ended", steps[1]["blocked"])

    def test_any_order_for_4_and_5(self):
        live, r, _ = rig()
        self.assertTrue(r.run(5)[0])
        self.assertTrue(r.run(4)[0])


class TestStep2And3(unittest.TestCase):
    def up(self):
        live, r, clock = rig()
        r.run(1)
        feed(live, SESSION1, OPEN_HB)
        return live, r, clock

    def test_step2_sends_the_command_to_the_running_session(self):
        live, r, _ = self.up()
        sent = []
        r.procs[1].stdin.write = lambda b: sent.append(b)
        r.procs[1].stdin.flush = lambda: None
        ok, err = r.run(2)
        self.assertTrue(ok, err)
        self.assertEqual(sent, [b"open time-sync\n"])

    def test_step2_done_on_classical_accept_and_fails_on_rekey(self):
        live, r, _ = self.up()
        r.run(2)
        feed(live, OPEN_TS)
        self.assertEqual(r.snapshot()["steps"][1]["status"], "done")
        live, r, _ = self.up()
        r.run(2)
        feed(live, REKEY_START)
        s = r.snapshot()["steps"][1]
        self.assertEqual(s["status"], "failed")
        self.assertIn("unexpected rekey", s["error"])

    def test_step3_needs_the_hold_the_rekey_and_the_accept(self):
        live, r, _ = self.up()
        r.run(3)
        feed(live, OPEN_ECG)
        self.assertEqual(r.snapshot()["steps"][2]["status"], "running")
        self.assertEqual(r.snapshot()["steps"][2]["waiting_for"] and len(r.snapshot()["steps"][2]["waiting_for"]), 2)
        feed(live, REKEY_DONE)
        self.assertEqual(r.snapshot()["steps"][2]["status"], "running")
        feed(live, ESC_DONE)                                        # the held stream becomes accepted
        self.assertEqual(r.snapshot()["steps"][2]["status"], "done")

    def test_step3_fails_when_the_connection_drops(self):
        live, r, _ = self.up()
        r.run(3)
        feed(live, "  [ROUTER] device device-01 disconnected")
        s = r.snapshot()["steps"][2]
        self.assertEqual(s["status"], "failed")
        self.assertIn("connection dropped", s["error"])


class TestStep4And5(unittest.TestCase):
    def test_step4_done_after_jev_label_and_decision(self):
        live, r, _ = rig()
        r.run(4)
        feed(live, "  [RV2] rv2 seq=2 t=1.0 ev=session_open sess=2 device=device-02 class=pulse-oximeter device_pq=1 upstream_pq=1")
        feed(live, "  [RV2] rv2 seq=5 t=1.0 ev=stream_pending sess=2 stream=1 type=oxygen-saturation-trend")
        feed(live, "  [GW]  stream 1 (\"undefined\", proposed 'oxygen-saturation-trend') -> JEV for labelling")
        feed(live, "  [GW]  stream 1: labelled, registry updated")
        self.assertEqual(r.snapshot()["steps"][3]["status"], "running")
        feed(live, OPEN_HB.replace("sess=1", "sess=2").replace("type=device-heartbeat", "type=oxygen-saturation-trend")
             .replace("reason=stream_open", "reason=label_ready").replace("mode=classical", "mode=pq").replace("action=none", "action=escalate"))
        self.assertEqual(r.snapshot()["steps"][3]["status"], "done")
        self.assertIsNotNone(live.state["jev"]["jobs"])

    def test_step4_fails_when_jev_is_down(self):
        live, r, _ = rig()
        r.run(4)
        feed(live, "  [GW]  stream 1: JEV unavailable — stream held")
        s = r.snapshot()["steps"][3]
        self.assertEqual(s["status"], "failed")
        self.assertIn("JEV", s["error"])

    def test_step5_done_is_the_refusal(self):
        live, r, _ = rig()
        r.run(5)
        feed(live, "  [RV2] rv2 seq=2 t=1.0 ev=session_open sess=3 device=device-03 class=infusion-pump device_pq=0 upstream_pq=1")
        feed(live, "  [RV2] rv2 seq=5 t=1.0 ev=stream_refused sess=3 stream=1 type=infusion-pump-status reason_code=peer_cannot_pq")
        self.assertEqual(r.snapshot()["steps"][4]["status"], "done")

    def test_step5_fails_if_the_stream_is_accepted(self):
        live, r, _ = rig()
        r.run(5)
        feed(live, "  [RV2] rv2 seq=2 t=1.0 ev=session_open sess=3 device=device-03 class=infusion-pump device_pq=1 upstream_pq=1")
        feed(live, OPEN_HB.replace("sess=1", "sess=3"))
        self.assertEqual(r.snapshot()["steps"][4]["status"], "failed")


class TestFailures(unittest.TestCase):
    def test_timeout(self):
        live, r, clock = rig()
        r.run(2 - 1)
        clock.t += 31
        r.tick()
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "failed")
        self.assertIn("after 30 s", s["error"])
        self.assertIn("stream_accept", s["error"])

    def test_process_that_cannot_start_reports_the_real_error(self):
        def bad(*a, **k):
            raise FileNotFoundError(2, "No such file or directory: 'build/x/bin_dev1'")
        live, r, _ = rig(bad)
        ok, err = r.run(1)
        self.assertFalse(ok)
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "failed")
        self.assertIn("No such file", s["error"])

    def test_gateway_stopped_fails_with_the_connection_error(self):
        live, r, _ = rig()

        class Probe:
            def check(self):
                return False, "gateway build/x/gw.sock: [Errno 111] Connection refused"

            def status(self):
                return False, "x"
        live.probe = Probe()
        ok, err = r.run(1)
        self.assertFalse(ok)
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "failed")
        self.assertIn("Connection refused", s["error"])
        self.assertEqual(r.procs, {})                              # nothing was started

    def test_process_exit_before_done_fails_with_its_last_error_line(self):
        live, r, clock = rig()
        r.run(1)
        with r.lock:
            r.rt[1]["tail"] = ["  [SRV] dialing", "l2: connect: Connection refused"]
            r.rt[1]["exit"], r.rt[1]["exited_at"] = 1, clock.t
        clock.t += 3
        r.tick()
        s = r.snapshot()["steps"][0]
        self.assertEqual(s["status"], "failed")
        self.assertIn("Connection refused", s["error"])

    def test_placeholder_hosts_are_reported(self):
        live = Live({}, live=True)
        r = Runner(CFG, live, target="board", variables={"T": "x"}, popen=FakeProc, now=Clock())
        ok, err = r.run(1)
        self.assertFalse(ok)
        self.assertIn("ESP32_01_HOST", err)

    def test_failed_step_can_be_run_again(self):
        live, r, clock = rig()
        r.run(1)
        clock.t += 31
        r.tick()
        self.assertTrue(r.snapshot()["steps"][0]["enabled"])
        self.assertTrue(r.run(1)[0])


class TestReset(unittest.TestCase):
    def test_reset_clears_state_log_and_buttons_but_keeps_the_gateway_config(self):
        live, r, _ = rig()
        feed(live, "  [ROUTER] server server-a at 127.0.0.1:19990 (connections opened when first needed)")
        r.run(1)
        feed(live, SESSION1, OPEN_HB)
        self.assertTrue(live.state["devices"])
        live.reset()
        self.assertEqual(live.state["devices"], {})
        self.assertEqual(live.log_since(0), [])
        self.assertEqual([s["status"] for s in r.snapshot()["steps"]], ["idle"] * 5)
        self.assertIn("server-a", live.state["servers"])           # known from the gateway's start-up, not from the run
        self.assertEqual(r.procs, {})
        self.assertEqual(live.epoch, 1)


if __name__ == "__main__":
    unittest.main()
