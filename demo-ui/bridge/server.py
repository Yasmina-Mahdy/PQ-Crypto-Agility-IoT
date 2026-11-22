"""HTTP server: static files from web/, GET /events (Server-Sent Events), POST /control, GET /api/state.

Standard library only. One snapshot (state + story + controls) is pushed to every open page whenever it changes,
at most every 50 ms; a comment line every 15 s keeps idle connections open.
"""
import json
import os
import queue
import threading
import time
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

PUSH_EVERY = 0.05


class Hub:
    def __init__(self, player):
        self.player = player
        self.clients = set()
        self.lock = threading.Lock()
        self.last = None

    def add(self):
        q = queue.Queue(maxsize=4)
        with self.lock:
            self.clients.add(q)
        return q

    def remove(self, q):
        with self.lock:
            self.clients.discard(q)

    def run(self):
        while True:
            self.player.dirty.wait()
            self.player.dirty.clear()
            data = json.dumps(self.player.snapshot(), ensure_ascii=False, default=str)
            self.last = data
            with self.lock:
                for q in list(self.clients):
                    try:
                        q.put_nowait(data)
                    except queue.Full:       # a slow page skips to the newest snapshot
                        try:
                            q.get_nowait()
                            q.put_nowait(data)
                        except (queue.Empty, queue.Full):
                            pass
            time.sleep(PUSH_EVERY)


def make_handler(hub, webroot):
    class H(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=webroot, **kw)

        def log_message(self, fmt, *args):   # quiet
            pass

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def do_GET(self):
            if self.path.startswith("/events"):
                return self._sse()
            if self.path.startswith("/api/state"):
                body = json.dumps(hub.player.snapshot(), ensure_ascii=False, default=str).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            return super().do_GET()

        def do_POST(self):
            if not self.path.startswith("/control"):
                self.send_error(404)
                return
            n = int(self.headers.get("Content-Length") or 0)
            try:
                msg = json.loads(self.rfile.read(n) or b"{}")
                hub.player.control(msg)
                code, body = 200, b'{"ok":true}'
            except Exception as e:
                code, body = 400, json.dumps({"ok": False, "error": str(e)}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q = hub.add()
            try:
                first = json.dumps(hub.player.snapshot(), ensure_ascii=False, default=str)
                self.wfile.write(("data: %s\n\n" % first).encode("utf-8"))
                self.wfile.flush()
                while True:
                    try:
                        data = q.get(timeout=15)
                        self.wfile.write(("data: %s\n\n" % data).encode("utf-8"))
                    except queue.Empty:
                        self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                hub.remove(q)

    return H


def serve(player, host, port, webroot):
    hub = Hub(player)
    threading.Thread(target=hub.run, daemon=True, name="hub").start()
    httpd = ThreadingHTTPServer((host, port), make_handler(hub, webroot))
    httpd.daemon_threads = True
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
