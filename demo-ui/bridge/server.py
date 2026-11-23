"""HTTP server: static files from web/, GET /events (Server-Sent Events), POST /control, GET /api/state.

Standard library only. Each open page gets its own thread that waits for the live core to change and then sends, at
most every 40 ms:
    event: snapshot   the whole screen state (devices, status, metrics, scenario buttons)
    event: log        the raw lines added since the last one (the live log panel); "epoch" changes on Reset
    event: scenario   the buttons' state, the moment a step starts, finishes or fails
A comment line every 15 s keeps an idle connection open.

POST /control:  {"action": "run", "scenario": N}  |  {"action": "reset"}
"""
import json
import threading
import time
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

PUSH_EVERY = 0.04
BACKLOG = 500


def make_handler(live, webroot):
    class H(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=webroot, **kw)

        def log_message(self, fmt, *args):   # quiet
            pass

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def _json(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/events"):
                return self._sse()
            if self.path.startswith("/api/state"):
                snap = json.loads(live.snapshot_json())
                snap["log"] = live.log_since(0, 2000)
                return self._json(200, snap)
            return super().do_GET()

        def do_POST(self):
            if not self.path.startswith("/control"):
                self.send_error(404)
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n) or b"{}")
                a = msg.get("action")
                if a == "run":
                    if not live.runner:
                        return self._json(409, {"ok": False, "error": "this bridge is not running scenarios (replay)"})
                    ok, err = live.runner.run(int(msg.get("scenario")))
                    return self._json(200 if ok else 409, {"ok": ok, "error": err})
                if a == "reset":
                    live.reset()
                    return self._json(200, {"ok": True})
                return self._json(400, {"ok": False, "error": "unknown action %r" % a})
            except Exception as e:
                return self._json(400, {"ok": False, "error": str(e)})

        def _send(self, event, data):
            self.wfile.write(("event: %s\ndata: %s\n\n" % (event, data)).encode("utf-8"))

        def _sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            seen_v, seen_scn, seen_epoch, sent_epoch = -1, -1, None, None
            cursor = max(0, live.log_seq - BACKLOG)
            idle = 0.0
            try:
                while True:
                    v = live.wait_change(seen_v, 1.0)
                    if v == seen_v:
                        idle += 1.0
                        if idle >= 15:
                            self.wfile.write(b": keep-alive\n\n")
                            self.wfile.flush()
                            idle = 0.0
                        continue
                    idle = 0.0
                    seen_v = v
                    with live.lock:
                        if seen_epoch != live.epoch:            # first message, or Reset: start the log again
                            cursor = 0 if seen_epoch is not None else cursor
                            seen_epoch = live.epoch
                        lines = live.log_since(cursor)
                        if lines:
                            cursor = lines[-1]["i"]
                        scn = live.runner.snapshot() if live.runner else None
                        epoch = live.epoch
                    self._send("snapshot", live.snapshot_json())
                    if lines or sent_epoch != epoch:
                        sent_epoch = epoch
                        self._send("log", json.dumps({"epoch": epoch, "lines": lines}, ensure_ascii=False))
                    if scn is not None and scn["v"] != seen_scn:
                        seen_scn = scn["v"]
                        self._send("scenario", json.dumps(scn, ensure_ascii=False))
                    self.wfile.flush()
                    time.sleep(PUSH_EVERY)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass

    return H


def serve(live, host, port, webroot):
    httpd = ThreadingHTTPServer((host, port), make_handler(live, webroot))
    httpd.daemon_threads = True
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
