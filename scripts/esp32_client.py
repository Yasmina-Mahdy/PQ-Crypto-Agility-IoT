#!/usr/bin/env python3
"""
Drive the PQ-IoT client over a serial port (ESP32 or any device running
apps/client_console.c). Standard library only (Linux / macOS).

  esp32_client.py PORT selftest
  esp32_client.py PORT info [--full]
  esp32_client.py PORT verify <classical|pq> CERT.der [--cn EXPECTED_CN]

Provisioning a device that makes its own keys:
  esp32_client.py PORT keygen [--force]                  the device generates its keys (secret keys stay on it)
  esp32_client.py PORT csr OUT.csr                       fetch its certificate request (binary, for `ca_tool sign`)
  esp32_client.py PORT install-cert <classical|pq> CERT.der    store the certificate the CA issued
  esp32_client.py PORT wipe                              erase its keys and certificates

PORT is the serial device, e.g. /dev/ttyUSB0 (Linux) or /dev/cu.usbserial-* (macOS).
Opening the port resets most ESP32 dev boards, so the script waits for the boot
banner / prompt first. Close `idf.py monitor` before running it (one program per port).

Exit status: 0 for ACCEPTED / self-test PASSED / info, 1 for REJECTED / FAILED, 2 for
a communication problem.
"""
import argparse
import base64
import os
import select
import sys
import termios
import time

PROMPT = b"> "


def open_port(path, baud):
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
    attrs = termios.tcgetattr(fd)
    speed = getattr(termios, "B%d" % baud)
    attrs[0] = 0                                   # iflag: raw
    attrs[1] = 0                                   # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0                                   # lflag: no echo, non-canonical
    attrs[4] = attrs[5] = speed
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def read_until(fd, marker_fn, timeout):
    """Reads until marker_fn(buffer) is true or the timeout expires; returns the text."""
    buf, end = b"", time.time() + timeout
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            chunk = os.read(fd, 4096)
            if chunk:
                buf += chunk
                if marker_fn(buf):
                    break
    return buf


def at_prompt(buf):
    # The console prompt is "> " at the START of a line. (A bare trailing ">" is not enough:
    # output such as "validity: A -> B" can be cut right after its "->" mid-transfer.)
    return buf == PROMPT or buf.endswith(b"\n" + PROMPT)


def send(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def sync(fd, boot_wait):
    """Wakes the console and waits for its prompt (allowing for a reset on open)."""
    time.sleep(boot_wait)
    send(fd, b"\n")
    buf = read_until(fd, at_prompt, 10)
    if not at_prompt(buf):
        sys.exit("no prompt from the device — wrong port or baud rate, or the firmware isn't running")
    # The device answers our wake-up newline with a second prompt (and may still be printing its
    # boot banner): swallow everything until the line has been quiet, so a stale "> " is never
    # mistaken for the end of the next command's output.
    while read_until(fd, lambda b: False, 0.5):
        pass


def command(fd, line, timeout=30, payload=None, done=None):
    send(fd, line.encode() + b"\n")
    if payload is not None:
        # the device either asks for the certificate, or refuses the command first (e.g. no key yet)
        pre = read_until(fd, lambda b: b"paste the certificate" in b or (at_prompt(b) and b.strip(b"> \r\n") != b""), 10)
        if b"paste the certificate" not in pre:
            return pre.decode("utf-8", "replace")
        send(fd, payload.encode() + b"\n\n")
    # done only at a prompt that follows real output (the echoed command counts), never a bare "> "
    out = read_until(fd, lambda b: at_prompt(b) and b.strip(b"> \r\n") != b"" and (done is None or done(b)), timeout)
    return out.decode("utf-8", "replace")


def timed(fd, line, timeout=600, **kw):
    """Runs a command and reports how long the device took (key generation and signing are slow on a small chip)."""
    t0 = time.time()
    out = command(fd, line, timeout=timeout, **kw)
    return out, time.time() - t0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("port")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--boot-wait", type=float, default=2.0, help="seconds to wait after opening the port")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    p_info = sub.add_parser("info")
    p_info.add_argument("--full", action="store_true")
    p_v = sub.add_parser("verify")
    p_v.add_argument("mode", choices=["classical", "pq"])
    p_v.add_argument("cert")
    p_v.add_argument("--cn")
    p_k = sub.add_parser("keygen")
    p_k.add_argument("--force", action="store_true")
    p_c = sub.add_parser("csr")
    p_c.add_argument("out")
    p_i = sub.add_parser("install-cert")
    p_i.add_argument("mode", choices=["classical", "pq"])
    p_i.add_argument("cert")
    sub.add_parser("wipe")
    a = ap.parse_args()

    fd = open_port(a.port, a.baud)
    sync(fd, a.boot_wait)

    if a.cmd == "selftest":
        out, dt = timed(fd, "selftest")
        print(out)
        print("(took %.1f s)" % dt)
        return 0 if "self-test: PASSED" in out else 1
    if a.cmd == "keygen":
        out, dt = timed(fd, "keygen force" if a.force else "keygen")
        print(out)
        print("(took %.1f s)" % dt)
        return 0 if "keys generated and stored" in out else 1
    if a.cmd == "csr":
        out, dt = timed(fd, "csr")
        begin, end = "-----BEGIN PQIOT CERTIFICATE REQUEST-----", "-----END PQIOT CERTIFICATE REQUEST-----"
        if begin not in out or end not in out:
            print(out)
            return 1
        body = out.split(begin, 1)[1].split(end, 1)[0]
        csr = base64.b64decode("".join(body.split()))
        with open(a.out, "wb") as f:
            f.write(csr)
        print(out.split(begin, 1)[0].strip())
        print("wrote %s (%d bytes, %.1f s on the device)" % (a.out, len(csr), dt))
        return 0
    if a.cmd == "wipe":
        out = command(fd, "wipe yes")
        print(out)
        return 0 if "are gone" in out else 1
    if a.cmd == "install-cert":
        der = open(a.cert, "rb").read()
        if not der or len(der) > 8192:
            sys.exit("%s: empty or larger than 8192 bytes" % a.cert)
        out, dt = timed(fd, "install-cert " + a.mode, payload=der.hex(),
                        done=lambda b: b"INSTALLED" in b or b"REJECTED" in b or b"could not" in b or b"nothing received" in b
                        or b"run keygen" in b or b"stored, but" in b)
        print(out)
        print("(took %.1f s)" % dt)
        return 0 if "INSTALLED" in out else 1
    if a.cmd == "info":
        print(command(fd, "info full" if a.full else "info"))
        return 0
    der = open(a.cert, "rb").read()
    if not der or len(der) > 8192:
        sys.exit("%s: empty or larger than 8192 bytes" % a.cert)
    out = command(fd, "verify %s%s" % (a.mode, " " + a.cn if a.cn else ""), payload=der.hex(),
                  done=lambda b: b"ACCEPTED" in b or b"REJECTED" in b or b"could not" in b or b"nothing received" in b)
    print(out)
    return 0 if "ACCEPTED" in out else 1


if __name__ == "__main__":
    sys.exit(main())
