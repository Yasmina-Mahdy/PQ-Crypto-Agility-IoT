"""Scenario buttons: each starts a real step (a device process, or a trigger to a board) and is judged by the log.

    runner = Runner(cfg, live, target="pc", variables={"T": "build/demo-live"})
    runner.run(3)            # POST /control {"action": "run", "scenario": 3}
    runner.reset()           # stop every device process
    runner.on_event(ev)      # called by Live for every event (and every derived event)
    runner.snapshot()        # the buttons' state, pushed to the page

A step is "done" when every event listed in its "done" has been seen since it started (the same events the log panel
shows); "failed" when an event in its "fail" list shows up, when its process exits before it is done, when starting it
fails, or when "timeout_s" runs out. The error shown is the real line (or the real exception text). Nothing is
simulated: with the gateway stopped, the step fails with the connection error.

Events match by field equality; "device" also matches the device a session/stream line was attributed to.
Standard library only.
"""
import json
import os
import shlex
import signal
import socket
import subprocess
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the repository root
EXIT_GRACE_S = 2.5        # after a device process exits, how long its last log lines may still be on the way


def match(rule, ev):
    """True when every field of rule equals the event's (device also matches the attributed device)."""
    for k, v in rule.items():
        if k == "device":
            if ev.get("device") != v and ev.get("_dev") != v and ev.get("peer") != v:
                return False
        elif ev.get(k) != v:
            return False
    return True


def describe(rule):
    return " ".join("%s=%s" % (k, v) for k, v in rule.items())


def render(obj, variables):
    """{T} placeholders in strings, recursively."""
    if isinstance(obj, str):
        try:
            return obj.format_map(_Safe(variables))
        except (ValueError, IndexError):
            return obj
    if isinstance(obj, list):
        return [render(x, variables) for x in obj]
    if isinstance(obj, dict):
        return {k: render(v, variables) for k, v in obj.items()}
    return obj


class _Safe(dict):
    def __missing__(self, key):
        return "{" + key + "}"


class GatewayProbe:
    """Is the gateway there? A real connection attempt, once a second. unix-dgram: connect() to the gateway's socket
    file (ECONNREFUSED when nothing listens, even if the file is left over); tcp: connect to host:port."""

    def __init__(self, cfg, live, variables):
        self.cfg = render(cfg or {}, variables)
        if self.cfg.get("path") and not os.path.isabs(self.cfg["path"]):
            self.cfg["path"] = os.path.join(ROOT, self.cfg["path"])        # relative paths are from the repository root
        self.live = live
        self.ok = None
        self.why = "not probed yet"
        self._stop = threading.Event()

    def check(self):
        kind = self.cfg.get("kind")
        try:
            if kind == "unix-dgram":
                s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                try:
                    s.connect(self.cfg["path"])
                finally:
                    s.close()
                return True, "unix socket %s answers" % self.cfg["path"]
            if kind == "tcp":
                socket.create_connection((self.cfg["host"], int(self.cfg["port"])), 1.0).close()
                return True, "%s:%s answers" % (self.cfg["host"], self.cfg["port"])
        except OSError as e:
            return False, "gateway %s: %s" % (self.cfg.get("path") or "%s:%s" % (self.cfg.get("host"), self.cfg.get("port")), e)
        return None, "no probe configured"

    def status(self):
        return self.ok, self.why

    def start(self):
        def loop():
            while not self._stop.is_set():
                ok, why = self.check()
                if (ok, why) != (self.ok, self.why):
                    self.ok, self.why = ok, why
                    self.live.poke()
                self._stop.wait(1.0)
        threading.Thread(target=loop, daemon=True, name="gw-probe").start()
        return self

    def stop(self):
        self._stop.set()


class Runner:
    def __init__(self, cfg, live, target="pc", variables=None, popen=subprocess.Popen, now=time.time):
        self.cfg = cfg or {}
        self.live = live
        self.lock = live.lock
        self.target = target
        self.vars = dict(self.cfg.get("vars") or {})
        self.vars.update(variables or {})
        self.popen = popen
        self.now = now
        self.steps = self.cfg.get("steps") or []
        self.version = 0
        self.procs = {}                         # step id -> subprocess (kept: stdin goes to it for later steps)
        self.rt = {}                            # step id -> runtime state
        self._init_rt()
        self._stop = threading.Event()

    # ── runtime state ──
    def _init_rt(self):
        self.rt = {s["id"]: {"status": "idle", "error": None, "t0": None, "dur_ms": None, "seen": [], "exit": None,
                             "tail": [], "exited_at": None} for s in self.steps}

    def _step(self, n):
        for s in self.steps:
            if s["id"] == n:
                return s
        return None

    def _bump(self):
        self.version += 1
        self.live.poke()

    def start_ticker(self):
        def loop():
            while not self._stop.is_set():
                self.tick()
                self._stop.wait(0.2)
        threading.Thread(target=loop, daemon=True, name="scenario-tick").start()
        return self

    # ── what the page shows ──
    def _alive(self, n):
        p = self.procs.get(n)
        return p is not None and p.poll() is None

    def _blocked(self, step):
        """Why this step cannot start now (None = it can)."""
        for r in step.get("requires") or []:
            rs = self._step(r)
            if self.rt[r]["status"] != "done":
                return "needs step %d first" % r
            spec = ((rs or {}).get("start") or {}).get(self.target) or {}
            if spec.get("kind", "process") == "process" and spec.get("keep") and not self._alive(r):
                return "the session of step %d has ended" % r
        for o in self.steps:
            if o["id"] != step["id"] and self.rt[o["id"]]["status"] == "running" and step.get("exclusive"):
                return "step %d is running" % o["id"]
        return None

    def snapshot(self):
        with self.lock:
            out = []
            for s in self.steps:
                r = self.rt[s["id"]]
                blocked = self._blocked(s) if r["status"] in ("idle", "failed") else None
                dur = r["dur_ms"]
                if r["status"] == "running" and r["t0"]:
                    dur = int((self.now() - r["t0"]) * 1000)
                waiting = None
                if r["status"] == "running":
                    waiting = [describe(d) for i, d in enumerate(s.get("done") or []) if not r["seen"][i]]
                out.append({"id": s["id"], "title": s["title"], "short": s.get("short", ""), "status": r["status"],
                            "enabled": r["status"] in ("idle", "failed") and blocked is None, "blocked": blocked,
                            "error": r["error"], "dur_ms": dur, "waiting_for": waiting, "t0": r["t0"]})
            return {"v": self.version, "target": self.target, "steps": out}

    # ── control ──
    def run(self, n):
        """Start step n. Returns (ok, error)."""
        with self.lock:
            step = self._step(n)
            if step is None:
                return False, "no such scenario: %s" % n
            r = self.rt[n]
            if r["status"] == "running":
                return False, "step %d is already running" % n
            if r["status"] == "done":
                return False, "step %d is done (Reset to run it again)" % n
            blocked = self._blocked(step)
            if blocked:
                return False, blocked
            if r["status"] == "failed":
                self._kill(n)
            r.update(status="running", error=None, t0=self.now(), dur_ms=None, seen=[False] * len(step.get("done") or []),
                     exit=None, tail=[], exited_at=None)
            self._bump()
        err = self._launch(step)         # outside the lock: it may block (an HTTP trigger)
        if err:
            with self.lock:
                self._fail(n, err)
            return False, err
        return True, None

    def reset(self):
        with self.lock:
            for n in list(self.procs):
                self._kill(n)
            self._init_rt()
            self._bump()
            gw = (self.cfg.get("gateway") or {}).get("restart")
        if gw and self.vars.get("RESTART_GATEWAY"):
            subprocess.Popen(render(gw, self.vars), cwd=ROOT)

    def stop(self):
        self._stop.set()
        with self.lock:
            for n in list(self.procs):
                self._kill(n)

    # ── starting a step ──
    def _launch(self, step):
        spec = (step.get("start") or {}).get(self.target)
        if not spec:
            return "step %d has no '%s' start in the scenario file" % (step["id"], self.target)
        spec = render(spec, self.vars)
        for v in json.dumps(spec).split('"'):
            if "_HOST" in v or v.startswith("FILL_"):
                return "fill in the placeholder %r in config/scenarios/live.json for step %d" % (v, step["id"])
        gw = (self.cfg.get("gateway") or {}).get("probe")
        if gw and self.live.probe is not None:
            ok, why = self.live.probe.check()
            if ok is False:
                return why
        kind = spec.get("kind", "process")
        try:
            if kind == "process":
                return self._launch_process(step, spec)
            if kind == "stdin":
                return self._send_stdin(spec)
            if kind == "http":
                return self._send_http(spec)
            if kind == "serial":
                return self._send_serial(spec)
        except Exception as e:             # starting must never take the bridge down
            return "%s: %s" % (type(e).__name__, e)
        return "unknown start kind %r" % kind

    def _launch_process(self, step, spec):
        n = step["id"]
        env = dict(os.environ)
        env.update({k: str(v) for k, v in (spec.get("env") or {}).items()})
        argv = [str(a) for a in spec["argv"]]
        cwd = os.path.join(ROOT, spec["cwd"]) if spec.get("cwd") else ROOT
        try:
            p = self.popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           start_new_session=True)
        except OSError as e:
            return "cannot start %s: %s" % (argv[0], e)
        with self.lock:
            self.procs[n] = p
        src = step.get("src") or "dev-%d" % n
        threading.Thread(target=self._pump, args=(n, p, src), daemon=True, name="dev-" + src).start()
        return None

    def _pump(self, n, p, src):
        """Device output -> the log panel (tagged with its source); the last lines are kept for the error message."""
        try:
            for raw in iter(p.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                with self.lock:
                    if self.procs.get(n) is p:
                        t = self.rt[n]["tail"]
                        t.append(line)
                        del t[:-30]
                self.live.add_line(src, line)
        except (OSError, ValueError):
            pass
        code = p.wait()
        with self.lock:
            if self.procs.get(n) is p:         # a process killed by Reset or a failure no longer speaks for the step
                r = self.rt[n]
                r["exit"] = code
                r["exited_at"] = self.now()
                self._bump()

    def _send_stdin(self, spec):
        to = spec["step"]
        p = self.procs.get(to)
        if p is None or p.poll() is not None:
            return "the device process of step %d is not running" % to
        try:
            p.stdin.write((spec["text"] + "\n").encode())
            p.stdin.flush()
        except (OSError, ValueError) as e:
            return "cannot send the command to the device: %s" % e
        return None

    def _send_http(self, spec):
        req = urllib.request.Request(spec["url"], data=(spec.get("body") or "").encode() if spec.get("method", "POST") != "GET" else None,
                                     method=spec.get("method", "POST"))
        try:
            with urllib.request.urlopen(req, timeout=float(spec.get("timeout_s", 5))) as r:
                r.read(200)
        except Exception as e:
            return "trigger %s: %s" % (spec["url"], getattr(e, "reason", e))
        return None

    def _send_serial(self, spec):
        with open(spec["port"], "w", encoding="utf-8") as f:
            f.write(spec["text"] + "\n")
        return None

    # ── judging ──
    def on_event(self, ev):
        with self.lock:
            changed = False
            for step in self.steps:
                n = step["id"]
                r = self.rt[n]
                if r["status"] != "running":
                    continue
                for rule in step.get("fail") or []:
                    if match(rule["when"], ev):
                        self._fail(n, (ev.get("raw") or "").strip() or rule.get("msg") or describe(rule["when"]), rule.get("msg"))
                        changed = True
                        break
                if r["status"] != "running":
                    continue
                for i, rule in enumerate(step.get("done") or []):
                    if not r["seen"][i] and match(rule, ev):
                        r["seen"][i] = True
                        changed = True
                if r["status"] == "running" and all(r["seen"]):
                    r["status"] = "done"
                    r["dur_ms"] = int((self.now() - r["t0"]) * 1000)
                    changed = True
            if changed:
                self._bump()

    def _fail(self, n, error, hint=None):
        r = self.rt[n]
        if r["status"] == "failed":
            return
        r["status"] = "failed"
        r["error"] = (hint + ": " if hint else "") + error if hint and error != hint else error
        r["dur_ms"] = int((self.now() - r["t0"]) * 1000) if r["t0"] else None
        self._kill(n)
        self._bump()

    def tick(self):
        with self.lock:
            changed = False
            for step in self.steps:
                n = step["id"]
                r = self.rt[n]
                if r["status"] != "running":
                    continue
                if r["t0"] and self.now() - r["t0"] > float(step.get("timeout_s", 30)):
                    wait = [describe(d) for i, d in enumerate(step.get("done") or []) if not r["seen"][i]]
                    self._fail(n, self._why(n, "no %s in the logs after %d s" % (" / ".join(wait), int(step.get("timeout_s", 30)))))
                    changed = True
                elif r["exited_at"] and self.now() - r["exited_at"] > EXIT_GRACE_S:
                    self._fail(n, self._why(n, "the device process exited (code %s) before the logs showed %s" % (
                        r["exit"], " / ".join(describe(d) for i, d in enumerate(step.get("done") or []) if not r["seen"][i]))))
                    changed = True
            if changed:
                self._bump()

    def _why(self, n, text):
        """The real error first: the last error-looking line of the device's output, else the last line."""
        tail = [t for t in self.rt[n]["tail"] if t.strip()]
        bad = [t for t in tail if any(w in t.lower() for w in ("error", "fail", "cannot", "refused", "no such", "denied", "unreachable", "timed out"))]
        line = (bad or tail or [""])[-1].strip()
        return (line + "  (" + text + ")") if line else text

    def _kill(self, n):
        p = self.procs.pop(n, None)
        if p is None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except (OSError, AttributeError):
            try:
                p.terminate()
            except OSError:
                pass
        threading.Timer(2.0, self._hard_kill, args=(p,)).start()

    @staticmethod
    def _hard_kill(p):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (OSError, AttributeError):
                try:
                    p.kill()
                except OSError:
                    pass
