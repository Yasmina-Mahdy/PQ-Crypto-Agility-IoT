#!/usr/bin/env python3
"""
Negative end-to-end tests for the build-time trust (make test-e2e).

Runs the REAL server and gateway binaries against a hand-rolled rogue peer that
speaks the wire protocol (session-management/protocol.h) up to the certificate
step and then presents bad credentials. Each case must end with the real node
rejecting the peer and closing the connection, never "HANDSHAKE COMPLETE".

  server  vs rogue gateway: cert from a foreign CA / wrong CN / bogus CertVerify
  gateway vs rogue server : cert from a foreign CA / wrong CN / bogus CertVerify

usage: test_rogue_peers.py SERVER_BIN GATEWAY_BIN PKI_DIR FOREIGN_PKI_DIR [BASE_PORT]
PKI_DIR holds the legitimate enrolled certs and node keys (the real nodes read
their keys from it); FOREIGN_PKI_DIR holds certs for the same node names issued
by an unrelated CA. Run from the repo root (the gateway reads risk_v2/config/ relative to the cwd).
GATEWAY_ARGS (env): extra gateway arguments, e.g. its --manifest / --manifest-issuer-pk.
"""
import os, pty, select, socket, subprocess, sys, time

if len(sys.argv) < 5:
    sys.exit(__doc__)
SERVER, GATEWAY, PKI, FOREIGN = (os.path.abspath(a) for a in sys.argv[1:5])
BASE = int(sys.argv[5]) if len(sys.argv) > 5 else 19960

# Wire sizes (see protocol.h): frame = type(1) | length(4, LE) | payload.
MSG_GATEWAY_HELLO, MSG_SERVER_HELLO, MSG_CONFIRM_MODE = 1, 2, 3
MSG_KEY_EXCHANGE, MSG_CERT, MSG_CERT_VERIFY = 5, 6, 9
PK_SIZE, CT_SIZE = 1184, 1088
X25519_BASEPOINT = bytes([9]) + bytes(31)          # a valid X25519 public key
KEX = (X25519_BASEPOINT + bytes(PK_SIZE - 32)) + (X25519_BASEPOINT + bytes(CT_SIZE - 32))


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def recv_frame(s):
    hdr = read_exact(s, 5)
    return hdr[0], read_exact(s, int.from_bytes(hdr[1:5], "little"))


def send_frame(s, mtype, payload):
    s.sendall(bytes([mtype]) + len(payload).to_bytes(4, "little") + payload)


def cert_payload(path):
    der = open(path, "rb").read()
    return len(der).to_bytes(4, "little") + der


def bogus_cert_verify():
    return (64).to_bytes(2, "little") + os.urandom(64)


def start(cmd):
    """Runs cmd on a pty so its stdout is line-buffered; returns (proc, master_fd)."""
    master, slave = pty.openpty()
    env = dict(os.environ, PQ_PKI_DIR=PKI)
    proc = subprocess.Popen(cmd, stdout=slave, stderr=slave, stdin=subprocess.DEVNULL, env=env)
    os.close(slave)
    return proc, master


def drain(master, secs=1.0):
    out, end = b"", time.time() + secs
    while time.time() < end:
        if select.select([master], [], [], 0.1)[0]:
            try:
                out += os.read(master, 65536)
            except OSError:
                break
    return out.decode("utf-8", "replace")


def finish(proc, master, sock):
    """After the scenario: did the real node hang up on the rogue peer?
    (Generous timeout: a slow machine may take a while to reject and close.)"""
    sock.settimeout(30)
    try:
        read_exact(sock, 1)
        closed = False
    except (EOFError, ConnectionError):
        closed = True
    except socket.timeout:
        closed = False
    sock.close()
    log = drain(master)
    proc.kill()
    proc.wait()
    os.close(master)
    return closed, log


def rogue_gateway(port, cert, bogus_cv):
    """Real SERVER, rogue GATEWAY connecting to it."""
    proc, master = start([SERVER, str(port)])
    time.sleep(0.7)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        recv_frame(s)                                                    # GatewayHello
        send_frame(s, MSG_SERVER_HELLO, bytes([1]) + bytes(range(16)) + bytes(4) + bytes(4)
                   + os.urandom(32))                                     # propose Classical
        recv_frame(s); recv_frame(s)                                     # ConfirmMode, server KEM key
        send_frame(s, MSG_KEY_EXCHANGE, KEX)
        recv_frame(s)                                                    # server's cert
        send_frame(s, MSG_CERT, cert_payload(cert))
        if bogus_cv:
            recv_frame(s)                                                # server's CertVerify
            send_frame(s, MSG_CERT_VERIFY, bogus_cert_verify())
    except (EOFError, ConnectionError, socket.timeout):
        pass
    return finish(proc, master, s)


def rogue_server(port, cert, bogus_cv):
    """Real GATEWAY connecting to a rogue SERVER."""
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(1)
    proc, master = start([GATEWAY, "127.0.0.1", str(port)] + os.environ.get("GATEWAY_ARGS", "").split())
    ls.settimeout(10)
    s, _ = ls.accept()
    s.settimeout(5)
    try:
        send_frame(s, MSG_GATEWAY_HELLO, bytes([1, 3, 3]) + os.urandom(32))
        _, server_hello = recv_frame(s)
        send_frame(s, MSG_CONFIRM_MODE, server_hello[17:25])             # accept the proposed modes
        send_frame(s, MSG_KEY_EXCHANGE, KEX)
        recv_frame(s)                                                    # gateway's KEM reply
        send_frame(s, MSG_CERT, cert_payload(cert))
        if bogus_cv:
            recv_frame(s)                                                # gateway's cert
            send_frame(s, MSG_CERT_VERIFY, bogus_cert_verify())
    except (EOFError, ConnectionError, socket.timeout):
        pass
    ls.close()
    return finish(proc, master, s)


def check(name, result, must_contain):
    closed, log = result
    ok = closed and "HANDSHAKE COMPLETE" not in log and all(m in log for m in must_contain)
    print(("  PASS  " if ok else "  FAIL  ") + name)
    if not ok:
        for line in log.splitlines()[-12:]:
            print("        | " + line[:110])
    return ok


results = [
    check("server rejects a gateway cert from a foreign CA",
          rogue_gateway(BASE + 0, FOREIGN + "/gateway_classical.crt.der", False),
          ["Gateway certificate REJECTED", "CA signature does not verify"]),
    check("server rejects a cert with the wrong CN (its own cert replayed)",
          rogue_gateway(BASE + 1, PKI + "/server_classical.crt.der", False),
          ["Gateway certificate REJECTED", "subject CN is not"]),
    check("server rejects the real gateway cert with a bogus CertVerify (no key)",
          rogue_gateway(BASE + 2, PKI + "/gateway_classical.crt.der", True),
          ["Gateway CertVerify FAILED"]),
    check("gateway rejects a server cert from a foreign CA",
          rogue_server(BASE + 3, FOREIGN + "/server_classical.crt.der", False),
          ["Server certificate REJECTED", "CA signature does not verify"]),
    check("gateway rejects a cert with the wrong CN (gateway cert as server)",
          rogue_server(BASE + 4, PKI + "/gateway_classical.crt.der", False),
          ["Server certificate REJECTED", "subject CN is not"]),
    check("gateway rejects the real server cert with a bogus CertVerify (no key)",
          rogue_server(BASE + 5, PKI + "/server_classical.crt.der", True),
          ["Server CertVerify FAILED"]),
]
print("\nrogue peers: " + ("ALL REJECTED" if all(results) else "FAILURES"))
sys.exit(0 if all(results) else 1)
