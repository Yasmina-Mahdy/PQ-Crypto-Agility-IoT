"""Demo UI bridge. Standard library only (Python 3.8+).

  python3 -m bridge.bridge live [--scenario live] [--target pc|board] [--var T=build/demo-live] [--source NAME=file:PATH ...]
  python3 -m bridge.bridge live --record NAME            # also write every event to recordings/NAME.jsonl
  python3 -m bridge.bridge replay RECORDING.jsonl|GATEWAY.log [--speed 2] [--dump]     # dev tool: no buttons, no controls

live: tails the log sources, serves the page, and runs the scenario buttons (each starts a real device process or trigger).
replay: feeds a recorded run through the same core at its recorded pace. It exists to develop the page and to write tests.
Run from demo-ui/, open http://localhost:8080 (F11 for full screen). See docs/RUNBOOK.md.
"""
import argparse
import atexit
import json
import os
import sys
import threading
import time

from . import parse
from .live import Live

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


# ── reading recordings (replay only) ──────────────────────────────────────────────────────────────────────────
def events_from_log(path, src="gateway", gap_ms=250):
    """A raw log has no timestamps: events are spaced by gap_ms."""
    evs, t = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            ev = parse.parse_line(ln, src)
            if not ev:
                continue
            if ev["kind"] != "log":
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
            if ev.get("raw") is not None and ev.get("kind") != "end":     # re-parsed, so a parser fix applies to old recordings
                re_ev = parse.parse_line(ev["raw"], ev.get("src", "gateway"))
                if re_ev is None:
                    continue
                re_ev["t"] = ev.get("t", 0)
                ev = re_ev
            evs.append(ev)
    return evs


def load_events(path, src="gateway", gap_ms=250):
    return events_from_jsonl(path) if path.endswith(".jsonl") else events_from_log(path, src, gap_ms)


class Recorder:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.f = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.write({"kind": "meta", "t": 0, "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "format": 1})

    def write(self, ev):
        with self.lock:
            self.f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            self.f.flush()


# ── sources ───────────────────────────────────────────────────────────────────────────────────────────────────
def _parse_sources(specs, topo):
    """--source NAME=file:PATH | NAME=cmd:COMMAND | NAME=dir:PATH,GLOB | NAME=topology ; default: every topology source."""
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
    ap.add_argument("mode", choices=["live", "replay"])
    ap.add_argument("target", nargs="?", help="replay: a .jsonl recording or a raw gateway .log")
    ap.add_argument("--topology", default=os.path.join(ROOT, "config", "topology.json"))
    ap.add_argument("--scenario", default="live", help="live: the scenario buttons, a name in config/scenarios/ or a path; none = no buttons (view only)")
    ap.add_argument("--target", dest="where", default="pc", help="live: which start of each step to use (pc | board)")
    ap.add_argument("--var", action="append", default=[], help="live: KEY=VALUE for the {KEY} placeholders of the scenario file")
    ap.add_argument("--reset-gateway", action="store_true", help="live: Reset also runs the scenario file's gateway.restart command")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1", help="address to serve on (127.0.0.1 = this PC only)")
    ap.add_argument("--speed", type=float, default=1.0, help="replay: speed factor")
    ap.add_argument("--max-gap", type=int, default=4000, help="replay: longest wait between two events, ms")
    ap.add_argument("--gap", type=int, default=250, help="replay of a raw .log: ms between two events")
    ap.add_argument("--src", default="gateway", help="replay of a raw .log: whose log it is")
    ap.add_argument("--source", action="append", default=[], help="live: NAME=file:PATH | NAME=cmd:CMD | NAME=dir:PATH,GLOB")
    ap.add_argument("--record", help="live: also record to recordings/NAME.jsonl")
    ap.add_argument("--dump", action="store_true", help="replay: print the screen state and log as JSON and exit")
    a = ap.parse_args(argv)
    # the replay target positional and the live --target option share a word: argparse keeps them apart (target / where)
    for stream in (sys.stdout, sys.stderr):         # JSON contains ρ, →, ✓ (a Windows console is not UTF-8)
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    topo = load_json(a.topology, {}) if a.topology and os.path.exists(a.topology) else {}

    if a.mode == "replay":
        if not a.target:
            ap.error("replay needs a recording or a log file")
        evs = load_events(a.target, a.src, a.gap)
        live = Live(topo, live=False, label="replay " + os.path.basename(a.target))
        if a.dump:
            for ev in evs:
                live.add(ev)
            snap = live.snapshot()
            snap["log"] = live.log_since(0, 5000)
            json.dump(snap, sys.stdout, ensure_ascii=False, indent=1, default=str)
            sys.stdout.write("\n")
            return 0

        def feeder():
            prev = 0
            for ev in evs:
                gap = min(max(ev.get("t", 0) - prev, 0), a.max_gap) / 1000.0 / a.speed
                prev = ev.get("t", 0)
                time.sleep(gap)
                live.add(ev)
        threading.Thread(target=feeder, daemon=True, name="replay").start()
        return _serve(live, a)

    # live
    import signal
    from .scenarios import Runner, GatewayProbe
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))       # so atexit stops the device processes
    live = Live(topo, live=True, label="live")
    variables = {}
    for kv in a.var:
        k, _, v = kv.partition("=")
        variables[k] = v
    if a.reset_gateway:
        variables["RESTART_GATEWAY"] = "1"
    scn = None if a.scenario == "none" else find_scenario(a.scenario)       # "none": a viewer only, no buttons
    if scn:
        live.runner = Runner(scn, live, target=a.where, variables=variables)
        live.runner.start_ticker()
        atexit.register(live.runner.stop)
        if (scn.get("gateway") or {}).get("probe"):
            live.probe = GatewayProbe(scn["gateway"]["probe"], live, live.runner.vars).start()
    elif a.scenario not in ("live", "none"):
        raise SystemExit("scenario %r not found in config/scenarios/" % a.scenario)
    if a.record:
        live.recorder = Recorder(os.path.join(ROOT, "recordings", a.record + ".jsonl"))
        live.label = a.record + ".jsonl"
    for s in _parse_sources(a.source, topo):
        s.start(live.add_line)
    return _serve(live, a)


def _serve(live, a):
    from .server import serve
    print("demo UI: http://%s:%d   (%s)" % ("localhost" if a.host in ("127.0.0.1", "0.0.0.0") else a.host, a.port, live.label), flush=True)
    serve(live, a.host, a.port, os.path.join(ROOT, "web"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
