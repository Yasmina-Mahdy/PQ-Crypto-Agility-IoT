#!/usr/bin/env python3
"""
enroll_server.py — enrollment mailbox for devices, run on the CA / gateway host.
Standard library only.  Protocol: trust/include/enroll_proto.h.

  enroll_server.py [--pki-dir pki] [--host 0.0.0.0] [--port 9100] [--sign-on-arrival]
  enroll_server.py --dial HOST:PORT [--pki-dir pki] [--sign-on-arrival]

What it does
  * SUBMIT: a device sends its certificate request. The server checks only that it
    looks like one (size, magic, node name) and queues it as
    <pki>/pending/<node>-<time>-<random>.csr. Nothing is signed.
  * FETCH:  a device asks for its issued certificate; the server returns
    <pki>/<node>_{classical,pq}.crt.der if `ca_tool sign` has produced it.

--dial HOST:PORT: do not listen; connect OUT to a device that is listening (`server_store --enroll-listen
  PORT`) and serve each connection exactly as a listener would. Use this when the device has a public address
  and this CA host does not (NAT / campus network): the CA side always opens the TCP connection, as the
  gateway does for data. It keeps dialing (every --dial-interval seconds when refused) until stopped, so
  start it, then start the device's enrollment.

What it deliberately does NOT do
  * It never touches the CA secret key and never signs. The operator approves each
    request by hand:   ./ca_tool sign <pki>/pending/<file>.csr
    ca_tool verifies the request's proof of possession and shows the key
    fingerprints; compare them with what the device printed. That human check is the
    only thing standing between a request and a certificate — a request from a
    stranger is queued the same as one from your device.
  * It does no authentication. Run it as a user that cannot read the CA key
    (the key is also passphrase-encrypted), and firewall the port to your network.

--sign-on-arrival: as soon as a request is queued, run `ca_tool sign` on it right here in
  this terminal, one request at a time. You still get ca_tool's own prompts — the CA
  passphrase, then the fingerprint check — so the approval stays a human decision; the
  flag only saves you copying the command. Answer anything but the fingerprint to reject.
  It never passes --assume-yes. Needs this to be an interactive terminal.

Abuse limits (the service accepts unauthenticated input): small request cap, short
timeouts, a bounded number of simultaneous connections, a per-address rate limit,
and caps on queued requests overall and per node name. Old queued requests are
deleted after --ttl-hours.
"""
import argparse
import os
import re
import socket
import socketserver
import queue
import struct
import subprocess
import sys
import threading
import time

MAGIC = b"PQE1"
OP_SUBMIT, OP_FETCH = b"S", b"F"
OK, NOT_READY, REJECTED, BUSY = 0, 1, 2, 3

CSR_MAGIC = b"PQIOTCSR"
CSR_VERSION = 1
CSR_NODE_LEN = 16
CSR_MAX = 16384
CERT_MAX = 8192
NODE_RE = re.compile(rb"^[a-z0-9_-]{1,15}$")
MODE_TAG = {0: "classical", 1: "pq"}


class State:
    def __init__(self, args):
        self.pki = os.path.abspath(args.pki_dir)
        self.pending = os.path.join(self.pki, "pending")
        self.max_pending = args.max_pending
        self.max_per_node = args.max_per_node
        self.rate = args.rate_per_minute
        self.ttl = args.ttl_hours * 3600
        self.slots = threading.BoundedSemaphore(args.max_connections)
        self.lock = threading.Lock()
        self.hits = {}                       # ip -> [timestamps of SUBMITs]
        os.makedirs(self.pending, mode=0o750, exist_ok=True)
        self.ca_tool = os.path.abspath(args.ca_tool)
        self.to_sign = queue.Queue() if args.sign_on_arrival else None

    def sign_worker(self):
        """Runs ca_tool sign interactively, one queued request at a time, on this terminal."""
        while True:
            path = self.to_sign.get()
            if not os.path.exists(path):
                continue
            print("\n=== ca_tool sign %s ===" % os.path.basename(path), flush=True)
            try:
                rc = subprocess.run([self.ca_tool, "sign", path, "--pki-dir", self.pki]).returncode
            except OSError as e:
                print("could not run %s: %s" % (self.ca_tool, e), flush=True)
                continue
            print("=== ca_tool sign finished (exit %d) ===\n" % rc, flush=True)

    def expire(self):
        cutoff = time.time() - self.ttl
        for name in os.listdir(self.pending):
            path = os.path.join(self.pending, name)
            try:
                if name.endswith(".csr") and os.path.getmtime(path) < cutoff:
                    os.unlink(path)
            except OSError:
                pass

    def rate_ok(self, ip):
        now = time.time()
        with self.lock:
            recent = [t for t in self.hits.get(ip, []) if now - t < 60]
            if len(recent) >= self.rate:
                self.hits[ip] = recent
                return False
            recent.append(now)
            self.hits[ip] = recent
            return True

    def queue(self, node, data):
        """Returns the saved path, or None if a queue limit is hit."""
        with self.lock:
            self.expire()
            files = [f for f in os.listdir(self.pending) if f.endswith(".csr")]
            if len(files) >= self.max_pending:
                return None
            if sum(1 for f in files if f.startswith(node + "-")) >= self.max_per_node:
                return None
            name = "%s-%d-%s.csr" % (node, int(time.time()), os.urandom(4).hex())
            path = os.path.join(self.pending, name)
            tmp = path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.rename(tmp, path)
            return path


def read_exact(rfile, n):
    data = rfile.read(n)
    if data is None or len(data) != n:
        raise EOFError
    return data


class Handler(socketserver.StreamRequestHandler):
    timeout = 5                                  # seconds per socket operation

    def reply(self, status, body=b""):
        self.wfile.write(bytes([status]) + body)

    def handle(self):
        st = self.server.state
        ip = self.client_address[0]
        if not st.slots.acquire(blocking=False):
            print("%s dropped: too many connections" % ip, flush=True)
            return
        try:
            self.serve(st, ip)
        except EOFError:
            print("%s dropped: connection closed before the whole request arrived" % ip, flush=True)
        except socket.timeout:
            print("%s dropped: timed out waiting for the request" % ip, flush=True)
        except OSError as e:
            print("%s dropped: %s" % (ip, e), flush=True)
        finally:
            st.slots.release()

    def serve(self, st, ip):
        head = read_exact(self.rfile, 5)
        if head[:4] != MAGIC:
            print("%s dropped: not an enrollment request" % ip, flush=True)
            return
        op = head[4:5]
        if op == OP_SUBMIT:
            (n,) = struct.unpack("<I", read_exact(self.rfile, 4))
            if n < 64 or n > CSR_MAX:
                return self.reply(REJECTED)
            if not st.rate_ok(ip):
                print("%s rate-limited" % ip, flush=True)
                return self.reply(BUSY)
            csr = read_exact(self.rfile, n)
            ok = (csr[:8] == CSR_MAGIC and csr[8] == CSR_VERSION)
            node = csr[9:9 + CSR_NODE_LEN].split(b"\0", 1)[0]
            if not ok or not NODE_RE.match(node):
                return self.reply(REJECTED)
            path = st.queue(node.decode(), csr)
            if path is None:
                print("%s queue limit hit for '%s'" % (ip, node.decode()), flush=True)
                return self.reply(BUSY)
            print("%s queued request for '%s' -> %s" % (ip, node.decode(), path), flush=True)
            if st.to_sign is None:
                print("    approve with:  ./ca_tool sign %s --pki-dir %s" % (path, st.pki), flush=True)
            self.reply(OK)                       # answer the device first, then prompt the operator
            if st.to_sign is not None:
                st.to_sign.put(path)
            return
        if op == OP_FETCH:
            body = read_exact(self.rfile, CSR_NODE_LEN + 1)
            node = body[:CSR_NODE_LEN].split(b"\0", 1)[0]
            mode = body[CSR_NODE_LEN]
            if not NODE_RE.match(node) or mode not in MODE_TAG:
                return self.reply(REJECTED)
            path = os.path.join(st.pki, "%s_%s.crt.der" % (node.decode(), MODE_TAG[mode]))
            try:
                with open(path, "rb") as f:
                    der = f.read(CERT_MAX + 1)
            except OSError:
                return self.reply(NOT_READY)
            if not der or len(der) > CERT_MAX:
                return self.reply(NOT_READY)
            print("%s fetched the %s certificate for '%s'" % (ip, MODE_TAG[mode], node.decode()), flush=True)
            return self.reply(OK, struct.pack("<I", len(der)) + der)


class DialHandler(Handler):
    timeout = 20          # the device may sleep between its polls before it sends the next request


class _Shim:
    """What Handler expects of its server object."""
    def __init__(self, state):
        self.state = state


def dial_loop(state, target, interval):
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        sys.exit("--dial needs HOST:PORT")
    shim = _Shim(state)
    print("dialing %s — the device must be waiting (server_store --enroll-listen %s)" % (target, port), flush=True)
    last_err, tries = None, 0
    while True:
        try:
            sock = socket.create_connection((host, int(port)), timeout=5)
        except OSError as e:
            tries += 1
            msg = str(e)
            if msg != last_err or tries % 15 == 0:      # say why, without flooding the terminal
                print("cannot reach %s: %s — retrying every %gs" % (target, msg, interval), flush=True)
                last_err = msg
            time.sleep(interval)
            continue
        if last_err is not None:
            print("connected to %s" % target, flush=True)
        last_err, tries = None, 0
        try:
            DialHandler(sock, (host, int(port)), shim)   # reads the request, answers, closes
        except Exception as e:                           # never let one bad connection stop the loop
            print("connection error: %s" % e, flush=True)
        finally:
            sock.close()
        time.sleep(0.5)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pki-dir", default=os.environ.get("PQ_PKI_DIR", "pki"))
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9100)
    ap.add_argument("--dial", metavar="HOST:PORT",
                    help="connect out to a listening device instead of accepting connections")
    ap.add_argument("--dial-interval", type=float, default=2.0, help="seconds between attempts while --dial is refused")
    ap.add_argument("--max-pending", type=int, default=64, help="queued requests, all nodes")
    ap.add_argument("--max-per-node", type=int, default=3, help="queued requests per node name")
    ap.add_argument("--rate-per-minute", type=int, default=6, help="SUBMITs per source address")
    ap.add_argument("--max-connections", type=int, default=16)
    ap.add_argument("--sign-on-arrival", action="store_true",
                    help="run `ca_tool sign` interactively in this terminal for each queued request")
    ap.add_argument("--ca-tool", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "ca_tool"),
                    help="path to ca_tool (default: the one in the repo root)")
    ap.add_argument("--ttl-hours", type=int, default=24, help="queued requests older than this are deleted")
    args = ap.parse_args()

    if args.sign_on_arrival and not sys.stdin.isatty():
        sys.exit("--sign-on-arrival needs an interactive terminal (ca_tool asks for the passphrase and the fingerprint)")
    state = State(args)
    if state.to_sign is not None:
        threading.Thread(target=state.sign_worker, daemon=True).start()
    if args.dial:
        try:
            dial_loop(state, args.dial, args.dial_interval)
        except KeyboardInterrupt:
            print("bye")
        return 0
    srv = Server((args.host, args.port), Handler)
    srv.state = state
    print("enrollment service on %s:%d — queue: %s" % (args.host, srv.server_address[1], state.pending), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("bye")
        return 0


if __name__ == "__main__":
    sys.exit(main())
