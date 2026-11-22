"""Demo UI bridge: live | replay | record. Standard library only (Python 3.8+).

  python3 -m bridge.bridge replay RECORDING.jsonl|GATEWAY.log [--scenario full-demo] [--port 8080]
  python3 -m bridge.bridge replay GATEWAY.log --dump [--at K]      # print the state (+ story) as JSON and exit
  python3 -m bridge.bridge live   [--source gateway=ssh] [--record NAME] [--port 8080]
  python3 -m bridge.bridge record NAME [same options as live]          # = live --record NAME

Run from demo-ui/. Then open http://localhost:8080 in Chromium (F11 for full screen). See docs/RUNBOOK.md.
"""
import argparse
import json
import os
import sys
import threading
import time

from . import parse, state as S, story as ST

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                       # demo-ui/


def load_json(path, default=None):
    if not path:
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_scenario(name):
    if not name:
        return None
    if os.path.exists(name):
        return load_json(name)
    p = os.path.join(ROOT, "config", "scenarios", name + ".json")
    return load_json(p) if os.path.exists(p) else None


# ── reading recordings ────────────────────────────────────────────────────────────────────────────────────────
def events_from_log(path, src="gateway", gap_ms=250, route_gap_ms=40):
    """A raw log has no timestamps: events are spaced by gap_ms (route lines by route_gap_ms, other lines by 0)."""
    evs, t = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            ev = parse.parse_line(ln, src)
            if not ev:
                continue
            k = ev["kind"]
            if k == "route":
                t += route_gap_ms
            elif k != "log" and k not in ("hs_offer", "hs_proposed", "hs_locked", "kex_size", "rekey_request"):
                t += gap_ms
            ev["t"] = t
            evs.append(ev)
    return evs


def events_from_jsonl(path):
    evs = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                ev = json.loads(ln)
            except ValueError:
                continue
            if ev.get("kind") == "meta":
                continue
            # a recording is re-parsed from raw so a parser fix applies to old recordings too
            if ev.get("raw") is not None and ev.get("kind") not in ("end",):
                re_ev = parse.parse_line(ev["raw"], ev.get("src", "gateway"))
                if re_ev is None:
                    continue
                re_ev["t"] = ev.get("t", 0)
                ev = re_ev
            evs.append(ev)
    return evs


def load_events(path, src="gateway", gap_ms=250):
    return events_from_jsonl(path) if path.endswith(".jsonl") else events_from_log(path, src, gap_ms)


# ── the player: events -> state + story, with replay controls ─────────────────────────────────────────────────
class Player:
    def __init__(self, topology, scenario=None, live=False, label=""):
        self.topo = topology or {}
        self.scn = scenario or {}
        self.live = live
        self.label = label
        self.lock = threading.RLock()
        self.events = []
        self.tracker = S.HandshakeTracker()
        self.story = ST.Story(self.topo, self.scn)
        self.state = S.initial_state(self.topo)
        self.pos = -1
        self.playing = False
        self.speed = 1.0
        self.pause_at_keys = True
        self.ui_mode = "story"
        self.force_perf = False
        self.max_gap_ms = 4000
        self.listeners = []
        self.dirty = threading.Event()
        self.version = 0

    # loading (replay)
    def load(self, events):
        with self.lock:
            evs = S.annotate(events)
            if evs:
                evs.append({"kind": "end", "src": "bridge", "t": evs[-1].get("t", 0) + 1000, "raw": ""})
            self.events = evs
            for ev in evs:
                self.story.feed(ev)
            self.state = S.initial_state(self.topo)
            self.pos = -1
            first = self.story.keys[0]["i"] if self.story.keys else 0
            self._goto(max(0, first - 1) if evs else -1)

    # adding (live)
    def add(self, ev):
        with self.lock:
            ev = self.tracker.feed(ev)
            self.events.append(ev)
            self.story.feed(ev)
            S.apply(self.state, ev)
            self.pos = len(self.events) - 1
            if ev.get("kind") != "log":
                self.force_perf = False
            self._changed()

    def _goto(self, i):
        i = max(-1, min(i, len(self.events) - 1))
        if i < self.pos:
            self.state = S.build(self.events, self.topo, upto=i)
        else:
            for j in range(self.pos + 1, i + 1):
                S.apply(self.state, self.events[j])
        self.pos = i
        self._changed()

    def _changed(self):
        self.version += 1
        self.dirty.set()

    # controls
    def control(self, msg):
        a = msg.get("action")
        with self.lock:
            if a == "mode":
                self.ui_mode = "eng" if msg.get("value") == "eng" else "story"
            elif a == "pause_at_keys":
                self.pause_at_keys = bool(msg.get("value"))
            elif a == "perf":
                if self.live:
                    self.force_perf = not self.force_perf
                else:
                    self.playing = False
                    self.force_perf = False
                    self._goto(len(self.events) - 1)
            elif self.live:
                pass                                   # a live run cannot be steered
            elif a == "play":
                if self.pos >= len(self.events) - 1:
                    self._goto(-1)
                self.playing = True
            elif a == "pause":
                self.playing = False
            elif a == "toggle":
                return self.control({"action": "pause" if self.playing else "play"})
            elif a == "speed":
                self.speed = max(0.1, min(float(msg.get("value", 1)), 8.0))
            elif a == "next":
                self.playing = False
                nxt = next((k["i"] for k in self.story.keys if k["i"] > self.pos), len(self.events) - 1)
                self._goto(nxt)
            elif a == "back":
                self.playing = False
                prev = [k["i"] for k in self.story.keys if k["i"] < self.pos]
                self._goto(prev[-1] if prev else -1)
            elif a == "seek":
                self.playing = False
                self._goto(int(msg.get("value", 0)))
            elif a == "chapter":
                self.playing = False
                chs = self.story.chapter_list(len(self.events))
                n = int(msg.get("value", 0))
                if 0 <= n < len(chs):
                    tgt = chs[n]["i"]
                    if not chs[n].get("perf"):  # land on the first key moment of the chapter
                        tgt = next((k["i"] for k in self.story.keys if k["i"] >= tgt), tgt)
                    self._goto(tgt)
            elif a == "restart":
                self.playing = False
                self._goto(-1)
            self._changed()
        return True

    def run_clock(self):
        """Replay clock: advances while playing, with the recorded timing (gaps capped), pausing at key moments."""
        while True:
            if not self.playing or self.live:
                time.sleep(0.03)
                continue
            with self.lock:
                if self.pos >= len(self.events) - 1:
                    self.playing = False
                    self._changed()
                    continue
                t0 = self.events[self.pos].get("t", 0) if self.pos >= 0 else self.events[0].get("t", 0)
                t1 = self.events[self.pos + 1].get("t", 0)
            wait = min(max(t1 - t0, 0), self.max_gap_ms) / 1000.0 / self.speed
            end = time.time() + wait
            while time.time() < end and self.playing:
                time.sleep(min(0.02, max(0, end - time.time())))
            if not self.playing:
                continue
            with self.lock:
                nxt = self.pos + 1
                self._goto(nxt)
                if self.pause_at_keys and any(k["i"] == nxt for k in self.story.keys):
                    self.playing = False
                    self._changed()

    # what the page gets
    def snapshot(self):
        with self.lock:
            i = self.pos
            view = self.story.view(i, self.state, self.events, force_perf=self.force_perf) if i >= 0 else \
                self.story.view(-1, self.state, self.events, force_perf=self.force_perf)
            st = dict(self.state)
            st.pop("handshakes", None)               # the spotlight carries the one that matters
            keys = self.story.keys
            ki = self.story.key_index(i)
            chs = self.story.chapter_list(len(self.events))
            ch = 0
            for n, c in enumerate(chs):
                if c.get("perf"):
                    if (i >= c["i"] and i >= 0 and not self.live) or self.force_perf:
                        ch = n
                elif c["i"] <= max(i, 0):
                    ch = n
            t_now = self.events[i].get("t", 0) if i >= 0 else 0
            t_end = self.events[-1].get("t", 0) if self.events else 0
            return {
                "v": self.version,
                "state": st,
                "story": view,
                "ctl": {
                    "source": "LIVE" if self.live else "REPLAY", "label": self.label,
                    "playing": self.playing, "speed": self.speed, "pause_at_keys": self.pause_at_keys,
                    "mode": self.ui_mode, "pos": i, "n": len(self.events), "t": t_now, "t_end": t_end,
                    "keys": [{"i": k["i"], "label": k["label"]} for k in keys], "key_index": ki,
                    "chapters": [{"title": c["title"], "perf": bool(c.get("perf"))} for c in chs], "chapter": ch,
                    "live": self.live, "perf": self.force_perf,
                },
                "topology": self.topo,
            }


# ── recording ─────────────────────────────────────────────────────────────────────────────────────────────────
class Recorder:
    def __init__(self, path, topology):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.f = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.write({"kind": "meta", "t": 0, "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "format": 1})

    def write(self, ev):
        with self.lock:
            self.f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            self.f.flush()


# ── CLI ───────────────────────────────────────────────────────────────────────────────────────────────────────
def _parse_sources(specs, topo):
    """--source NAME=file:PATH | NAME=cmd:COMMAND | NAME=ssh (from topology) ; default: every topology source."""
    from . import sources as SRC
    out = []
    cfgs = (topo.get("sources") or {})
    if not specs:
        specs = [n + "=topology" for n in cfgs]
    for sp in specs:
        name, _, how = sp.partition("=")
        if how in ("topology", "ssh", "") and name in cfgs:
            c = cfgs[name]
            if "_HOST" in str(c.get("host", "")):
                if c.get("optional"):
                    continue
                raise SystemExit("topology.json: fill in the host for source %r (placeholder %s)" % (name, c.get("host")))
            out.append(SRC.from_config(name, c))
        elif how.startswith("file:"):
            out.append(SRC.FileTail(name, how[5:]))
        elif how.startswith("cmd:"):
            out.append(SRC.Command(name, how[4:]))
        elif how.startswith("dir:"):
            p, _, g = how[4:].partition(",")
            out.append(SRC.DirWatch(name, p, g or "*"))
        else:
            raise SystemExit("--source %s: use NAME=file:PATH, NAME=cmd:COMMAND, NAME=dir:PATH,GLOB or a topology name" % sp)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bridge", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["live", "replay", "record"])
    ap.add_argument("target", nargs="?", help="replay: a .jsonl recording or a raw gateway .log; record: the recording name")
    ap.add_argument("--topology", default=os.path.join(ROOT, "config", "topology.json"))
    ap.add_argument("--scenario", help="name in config/scenarios/ or a path")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1", help="address to serve on (127.0.0.1 = this PC only)")
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--no-pause", action="store_true", help="do not pause at key moments")
    ap.add_argument("--max-gap", type=int, default=4000, help="replay: longest wait between two events, ms")
    ap.add_argument("--gap", type=int, default=250, help="raw .log replay: ms between two events")
    ap.add_argument("--src", default="gateway", help="raw .log replay: whose log it is")
    ap.add_argument("--source", action="append", default=[], help="live: NAME=file:PATH | NAME=cmd:CMD | NAME=dir:PATH,GLOB")
    ap.add_argument("--record", help="live: also record to recordings/NAME.jsonl")
    ap.add_argument("--dump", action="store_true", help="replay: print the state as JSON and exit")
    ap.add_argument("--at", type=int, help="with --dump: stop at key moment K (1-based) instead of the end")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):         # JSON and captions contain ρ, →, ✓ (a Windows console is not UTF-8)
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    topo = load_json(a.topology, {}) if a.topology and os.path.exists(a.topology) else {}
    scn = find_scenario(a.scenario) or {}

    if a.mode == "replay":
        if not a.target:
            ap.error("replay needs a recording or a log file")
        pl = Player(topo, scn, live=False, label=os.path.basename(a.target))
        pl.load(load_events(a.target, a.src, a.gap))
        pl.speed, pl.pause_at_keys, pl.max_gap_ms = a.speed, not a.no_pause, a.max_gap
        if a.dump:
            if a.at:
                keys = pl.story.keys
                if not 1 <= a.at <= len(keys):
                    raise SystemExit("--at %d: this recording has %d key moments" % (a.at, len(keys)))
                pl._goto(keys[a.at - 1]["i"])
            else:
                pl._goto(len(pl.events) - 1)
            json.dump(pl.snapshot(), sys.stdout, ensure_ascii=False, indent=1, default=str)
            sys.stdout.write("\n")
            return 0
        return _serve(pl, a)

    # live / record
    if a.mode == "record":
        if not a.target:
            ap.error("record needs a name")
        a.record = a.target
    pl = Player(topo, scn, live=True, label="live")
    rec = Recorder(os.path.join(ROOT, "recordings", a.record + ".jsonl"), topo) if a.record else None
    if rec:
        pl.label = a.record + ".jsonl"
    t0 = time.time()
    lock = threading.Lock()

    def sink(src, line):
        ev = parse.parse_line(line, src)
        if ev is None:
            return
        with lock:
            ev["t"] = int((time.time() - t0) * 1000)
            if rec:
                rec.write(ev)
            pl.add(ev)

    for s in _parse_sources(a.source, topo):
        s.start(sink)
    return _serve(pl, a)


def _serve(pl, a):
    from .server import serve
    threading.Thread(target=pl.run_clock, daemon=True, name="clock").start()
    print("demo UI: http://%s:%d   (%s %s)" % ("localhost" if a.host in ("127.0.0.1", "0.0.0.0") else a.host, a.port,
                                              "LIVE" if pl.live else "REPLAY", pl.label), flush=True)
    serve(pl, a.host, a.port, os.path.join(ROOT, "web"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
