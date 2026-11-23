"""The live core: every log line from every source goes in, the page's state comes out. Standard library only.

    live = Live(topology)
    live.add_line("gateway", line)      # a raw line from a source  (parse -> attribute -> reduce -> derive)
    live.add(ev)                         # an already parsed event (replay, tests)
    live.snapshot()                      # what the page draws
    live.log_since(seq)                  # raw lines for the log panel

Nothing here is scripted: the state is the reducer's fold of what the gateway, servers and devices logged, plus
"derived" events that are pure functions of that state (stream_accept: a stream just became accepted). The scenario
runner (scenarios.py) is told about every event, so a button's "done" is decided by the same lines the page shows.
"""
import collections
import copy
import threading
import time

from . import facts, parse, state as S

LOG_MAX = 3000
# Lines that describe how the gateway was started, not what happened since: kept across Reset so the stage still
# knows its servers and JEV (the gateway is not restarted by Reset).
CONFIG_KINDS = ("gw_start", "jev_config", "server_cfg", "listening", "hs_bench", "fpga", "keccak_backend", "aes_backend",
                "engine_start")
# Events that set the "last key event" line in the status bar.
KEY_KINDS = ("session_open", "stream_open", "stream_pending", "stream_refused", "stream_accept", "rekey_start", "rekey_done",
             "escalation_done", "rekey_failed", "jev_start", "jev_done", "jev_down", "device_connected", "device_disconnected",
             "hs_time", "hs_refused", "hs_failed", "risk_refuse", "session_refused", "device_refused")


class Live:
    def __init__(self, topology=None, live=True, label=""):
        self.topo = topology or {}
        self.live = live
        self.label = label
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)
        self.runner = None                    # set by bridge.py (scenarios.Runner), None in replay
        self.probe = None                     # gateway probe (scenarios.GatewayProbe), None = judge by log lines
        self.recorder = None                  # bridge.Recorder: every event is written as it arrives
        self.version = 0
        self.epoch = 0
        self._t0 = time.time()
        self.config_events = []
        self._fresh()

    def _fresh(self):
        self.state = S.initial_state(self.topo)
        self.tracker = S.HandshakeTracker()
        self.log = collections.deque(maxlen=LOG_MAX)
        self.log_seq = 0
        self.last_fact = None
        self.last_ev = None
        self.mods = {}
        self.gw_seen_up = False
        self._snap_cache = (None, None)

    # ── input ──────────────────────────────────────────────────────────────────────────────────────────────────
    def now_ms(self):
        return int((time.time() - self._t0) * 1000)

    def _ts(self, t_ms):
        """Time stamp of a log line: the clock at the PC for a live run, the run clock (mm:ss.mmm) for a replay."""
        if self.live:
            now = time.time()
            return time.strftime("%H:%M:%S", time.localtime(now)) + ".%03d" % int((now % 1) * 1000)
        return "%02d:%02d.%03d" % (t_ms // 60000, t_ms // 1000 % 60, t_ms % 1000)

    def add_line(self, src, line):
        ev = parse.parse_line(line, src)
        if ev is not None:
            self.add(ev)

    def add(self, ev):
        with self.lock:
            self._add(ev, True)
            self._changed()

    def _stream_status(self):
        out = {}
        for name, d in self.state["devices"].items():
            for k, st in d["streams"].items():
                out[(name, k)] = st["status"]
        return out

    def _add(self, ev, log):
        s = self.state
        if ev.get("t") is None:
            ev["t"] = self.now_ms()
        if self.recorder and log:
            self.recorder.write(ev)
        if ev.get("sess") is not None and not ev.get("device") and not ev.get("_dev"):
            dev = s["sessions"].get(str(ev["sess"]))
            if dev:
                ev["_dev"] = dev
        ev = self.tracker.feed(ev)
        before = self._stream_status()
        S.apply(s, ev)
        k = ev.get("kind")
        if k in CONFIG_KINDS and log:
            self.config_events.append(copy.deepcopy(ev))
        if k == "listening" or k == "gw_start":
            self.gw_seen_up = True
        if log:
            self.log_seq += 1
            self.log.append({"i": self.log_seq, "t": ev["t"], "ts": self._ts(ev["t"]), "src": ev.get("src", "gateway"), "kind": k,
                             "cls": facts.log_class(ev), "raw": ev.get("raw", "")})
        derived = []
        if k != "log":
            for (name, sk), status in self._stream_status().items():
                if status == "accepted" and before.get((name, sk)) != "accepted":
                    d = s["devices"][name]
                    st = d["streams"][sk]
                    derived.append({"kind": "stream_accept", "src": "bridge", "t": ev["t"], "device": name, "stream": st["id"],
                                    "type": st["type"], "mode": st["mode"], "session_mode": d["kem"] or "classical"})
        for e in [ev] + derived:
            f = facts.fact(e, s, self.topo) if e.get("kind") in KEY_KINDS else None
            if f:
                self.last_fact = {"text": f, "kind": e.get("kind"), "t": e["t"], "device": e.get("device") or e.get("_dev")}
            if e.get("kind") not in ("log", "traffic", "hal_stats", "hs_time", "srv_rx", "stream_accept"):
                m = facts.modules(e, s, self.topo)
                if any(m.values()):               # an event that touches no module leaves the last one lit
                    self.mods = m
        self.last_ev = ev
        if self.runner:
            for e in [ev] + derived:
                self.runner.on_event(e)

    def _changed(self):
        self.version += 1
        self.cond.notify_all()

    def poke(self):
        """Something outside the log changed (a scenario's status, the gateway probe): tell the pages."""
        with self.lock:
            self._changed()

    def wait_change(self, seen_version, timeout):
        with self.cond:
            if self.version == seen_version:
                self.cond.wait(timeout)
            return self.version

    # ── reset ──────────────────────────────────────────────────────────────────────────────────────────────────
    def reset(self):
        """Stop every device process and clear the screen. The gateway keeps running; what it logged when it started
        (servers, JEV, listening) is re-applied so the stage still knows them."""
        with self.lock:
            if self.runner:
                self.runner.reset()
            keep = self.config_events
            self.config_events = []
            self.epoch += 1
            self._fresh()
            for ev in keep:
                self._add(copy.deepcopy(ev), False)
                self.config_events.append(ev)
            self._changed()

    # ── output ─────────────────────────────────────────────────────────────────────────────────────────────────
    def log_since(self, seq, limit=600):
        with self.lock:
            out = [e for e in self.log if e["i"] > seq]
            return out[-limit:] if len(out) > limit else out

    def gateway_status(self):
        """(up, why): up is True/False from the probe when there is one, else what the log said; None = unknown."""
        if self.probe is not None:
            return self.probe.status()
        return (True, "log: gateway is listening") if self.gw_seen_up else (None, "no gateway line seen yet")

    def status(self):
        s = self.state
        devs = s["devices"].values()
        n_sess = sum(1 for d in devs if d["status"] in ("classical", "pq", "rekey"))
        cnt = {"classical": 0, "pq": 0, "held": 0, "refused": 0}
        for d in devs:
            for st in d["streams"].values():
                if st["status"] == "accepted":
                    cnt["pq" if (d["kem"] == "pq" or st.get("mode") == "pq") else "classical"] += 1
                elif st["status"] in ("held", "jev"):
                    cnt["held"] += 1
                elif st["status"] == "refused":
                    cnt["refused"] += 1
        j = s["jev"]
        jev = {"on": j["on"], "status": j["status"], "labelled": j["labelled"]}
        up, why = self.gateway_status()
        return {"gateway_up": up, "gateway_why": why, "sessions": n_sess, "streams": cnt, "jev": jev, "fact": self.last_fact}

    def snapshot(self):
        with self.lock:
            st = copy.copy(self.state)
            st.pop("handshakes", None)
            st.pop("last", None)
            return {"v": self.version, "epoch": self.epoch, "live": self.live, "label": self.label, "t": self.state["t"],
                    "state": st, "status": self.status(), "modules": self.mods,
                    "scenarios": self.runner.snapshot() if self.runner else None,
                    "topology": {k: self.topo.get(k) for k in ("gateway", "devices", "servers", "jev")}}

    def snapshot_json(self):
        import json
        with self.lock:
            if self._snap_cache[0] == self.version:
                return self._snap_cache[1]
            data = json.dumps(self.snapshot(), ensure_ascii=False, default=str)
            self._snap_cache = (self.version, data)
            return data
