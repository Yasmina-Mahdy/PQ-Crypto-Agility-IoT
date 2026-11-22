#!/usr/bin/env python3
"""
l2_mitm.py -- an on-path attacker between the real device and the real gateway over the
unix: layer-2 backend (session-management/l2_link.c), for make test-l2-attacks.

    device  --unix:D,R_DEV-->  [ A @ R_DEV | relay | B @ R_GW ]  --unix:G-->  gateway

The device is started with --l2 unix:D,R_DEV (it talks to the relay); the gateway with
--l2 unix:G (it accepts any sender and answers the relay at R_GW). The relay forwards every
frame and, on the targeted one, attacks it. It parses the l2_stream packets

    [type:1][epoch:4 LE][dst:4 LE][seq:2 LE][len:2 LE][data:len]([ctr:4][tag:16] if type & 0x80)

reassembles each direction's byte stream per sender epoch, splits it into protocol messages
([type:1][length:4 LE][payload], session-management/protocol.h), and labels each DATA segment
(by its first transmission) with the messages whose bytes it carries.

usage: l2_mitm.py --dev-sock D --relay-dev R_DEV --relay-gw R_GW --gw-sock G
                  [--dir d2g|g2d] [--at MSGTYPE[:n] | --phase PHASE --after N]
                  [--action none|modify-once|modify-all|forge-data|forge-epoch|drop|replay-old-on-restart]
                  [--count N] [--modify-secs S]

Log lines (stdout, line-buffered; T = wall-clock seconds since the Unix epoch, for the script):
    T=<t> NEW-EPOCH dir=d2g epoch=0x...           a sender's new stream
    T=<t> MSG dir=d2g type=KEY_EXCHANGE n=1 phase=prekey
    T=<t> PHASE <name> (epoch 0x...)
    T=<t> ATTACK <action> dir=.. msg=.. seq=.. ...
"""
import argparse, os, random, select, socket, struct, sys, time

TAGGED, HDR, TRAILER = 0x80, 13, 20
L2S_HELLO, L2S_DATA, L2S_ACK, L2S_FIN, L2S_BUSY = 1, 2, 3, 4, 5
L2_NAMES = {1: "HELLO", 2: "DATA", 3: "ACK", 4: "FIN", 5: "BUSY"}

MSG = {
    0x01: "GATEWAY_HELLO", 0x02: "SERVER_HELLO", 0x03: "CONFIRM_MODE", 0x05: "KEY_EXCHANGE",
    0x06: "SIGNED_CERTIFICATE", 0x07: "FINISHED", 0x09: "CERT_VERIFY", 0x10: "ENCRYPTED_PAYLOAD",
    0x20: "REKEY_REQUEST", 0x21: "REKEY_ACK", 0x22: "REKEY_DONE", 0x23: "HELLO_REQUEST",
}
MSG_BY_NAME = {v: k for k, v in MSG.items()}


def now():
    return "%.3f" % time.time()


def log(*a):
    print("T=" + now(), *a, flush=True)


def parse(b):
    if len(b) < HDR:
        return None
    t = b[0]
    ln = struct.unpack_from("<H", b, 11)[0]
    if len(b) < HDR + ln:
        return None
    return {"type": t & 0x7F, "tagged": bool(t & TAGGED), "epoch": struct.unpack_from("<I", b, 1)[0],
            "dst": struct.unpack_from("<I", b, 5)[0], "seq": struct.unpack_from("<H", b, 9)[0], "len": ln}


def mkframe(ftype, epoch, dst, seq, data=b""):
    """An untagged frame. dst: the receiver's epoch, copied from the real frame (an on-path attacker sees it)."""
    return bytes([ftype]) + struct.pack("<IIHH", epoch, dst, seq, len(data)) + data


class Direction:
    """One direction's reassembly: per sender epoch, the in-order bytes and the messages in them."""

    def __init__(self, name):
        self.name = name
        self.epoch = None
        self.epochs_seen = []
        self.reset()
        self.occ = {}                      # message type -> how many started, over the whole run

    def reset(self):
        self.expected = 0
        self.hdr = b""                     # header bytes of the message being parsed
        self.cur_type = None
        self.remaining = 0
        self.labels = {}                   # seq -> list of [type, n, seg_off, seg_end, n_epoch] of its first transmission
        self.occ_ep = {}                   # message type -> how many started in this epoch
        self.data_segs = 0                 # DATA segments labelled in this epoch while in the data phase

    def segment(self, seq, data):
        """Label a DATA segment the first time it is seen in order. Returns the list of
        (type_name, occurrence, start, end) spans and the messages it COMPLETES."""
        self.first = False
        if seq in self.labels:
            return self.labels[seq], []
        if seq != self.expected:
            return None, []                # out of order / older: not labelled
        spans, done = [], []
        i = 0
        while i < len(data):
            if self.cur_type is None or (self.remaining == 0 and len(self.hdr) == 5):
                self.hdr, self.cur_type, self.remaining = b"", None, 0
            if len(self.hdr) < 5:
                if not self.hdr:
                    t = data[i]
                    self.occ[t] = self.occ.get(t, 0) + 1
                    self.occ_ep[t] = self.occ_ep.get(t, 0) + 1
                    self.cur_type, self.cur_n, self.cur_ne = t, self.occ[t], self.occ_ep[t]
                take = min(5 - len(self.hdr), len(data) - i)
                spans.append([self.cur_type, self.cur_n, i, i + take, self.cur_ne])
                self.hdr += data[i:i + take]
                i += take
                if len(self.hdr) == 5:
                    self.remaining = struct.unpack_from("<I", self.hdr, 1)[0]
                    if self.remaining == 0:
                        done.append((self.cur_type, self.cur_n))
                continue
            take = min(self.remaining, len(data) - i)
            if spans and spans[-1][0] == self.cur_type and spans[-1][1] == self.cur_n and spans[-1][3] == i:
                spans[-1][3] = i + take
            else:
                spans.append([self.cur_type, self.cur_n, i, i + take, self.cur_ne])
            self.remaining -= take
            i += take
            if self.remaining == 0:
                done.append((self.cur_type, self.cur_n))
        self.labels[seq] = spans
        self.first = True
        self.expected = (self.expected + 1) & 0xFFFF
        return spans, done


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev-sock", required=True)
    ap.add_argument("--relay-dev", required=True)
    ap.add_argument("--relay-gw", required=True)
    ap.add_argument("--gw-sock", required=True)
    ap.add_argument("--dir", default="d2g", choices=["d2g", "g2d"])
    ap.add_argument("--at", default=None, help="MSGTYPE[:n]")
    ap.add_argument("--phase", default=None)
    ap.add_argument("--after", type=int, default=1)
    ap.add_argument("--action", default="none",
                    choices=["none", "modify-once", "modify-all", "forge-data", "forge-epoch", "drop",
                             "replay-old-on-restart"])
    ap.add_argument("--count", type=int, default=3, help="drop: transmissions to drop")
    ap.add_argument("--modify-secs", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    random.seed(a.seed)

    tgt_type, tgt_n = None, 1
    if a.at:
        nm, _, n = a.at.partition(":")
        tgt_type = MSG_BY_NAME[nm] if nm in MSG_BY_NAME else int(nm, 0)
        tgt_n = int(n) if n else 1

    for p in (a.relay_dev, a.relay_gw):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    A = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    A.bind(a.relay_dev)
    B = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    B.bind(a.relay_gw)
    log("RELAY up dev=%s gw=%s action=%s dir=%s at=%s phase=%s after=%d"
        % (a.dev_sock, a.gw_sock, a.action, a.dir, a.at, a.phase, a.after))

    dirs = {"d2g": Direction("d2g"), "g2d": Direction("g2d")}
    st = {"phase": "prekey", "kex": set(), "fin": set()}

    # attack state
    target_seq = None            # (dir, epoch, seq) of the targeted segment
    fired = False
    drop_left = a.count
    modify_all_until = None
    modify_all_epoch = None
    old_frames = []              # replay-old-on-restart: d2g frames of the device's first epoch
    first_dev_epoch = None
    replay_moments = set()

    def set_phase(p, ep):
        if st["phase"] != p:
            st["phase"] = p
            log("PHASE %s (epoch 0x%08x)" % (p, ep))

    def flip(frame, start, end):
        b = bytearray(frame)
        pos = HDR + (start + end) // 2
        b[pos] ^= 0x5A
        return bytes(b)

    def forward(dname, frame):
        if dname == "d2g":
            B.sendto(frame, a.gw_sock)
        else:
            A.sendto(frame, a.dev_sock)

    def replay_old(moment):
        if moment in replay_moments or not old_frames:
            return
        replay_moments.add(moment)
        log("ATTACK replay-old-on-restart dir=d2g moment=%s frames=%d epoch=0x%08x"
            % (moment, len(old_frames), first_dev_epoch))
        for f in old_frames:
            B.sendto(f, a.gw_sock)

    while True:
        r, _, _ = select.select([A, B], [], [], 1.0)
        for sock in r:
            try:
                frame, _src = sock.recvfrom(65536)
            except OSError:
                continue
            dname = "d2g" if sock is A else "g2d"
            d = dirs[dname]
            h = parse(frame)
            if h is None:
                forward(dname, frame)
                continue

            if h["epoch"] != d.epoch and h["epoch"] not in d.epochs_seen:
                d.epochs_seen.append(h["epoch"])
                d.epoch = h["epoch"]
                d.reset()
                log("NEW-EPOCH dir=%s epoch=0x%08x" % (dname, h["epoch"]))
                if dname == "d2g":
                    st["phase"], st["kex"], st["fin"] = "prekey", set(), set()
                    log("PHASE prekey (epoch 0x%08x)" % h["epoch"])
                    if first_dev_epoch is None:
                        first_dev_epoch = h["epoch"]
            elif h["epoch"] != d.epoch:
                # a frame of an earlier epoch of this sender (late): just forward
                forward(dname, frame)
                continue

            if a.action == "replay-old-on-restart" and dname == "d2g" and h["epoch"] == first_dev_epoch:
                old_frames.append(frame)

            spans = None
            if h["type"] == L2S_DATA:
                data = frame[HDR:HDR + h["len"]]
                spans, done = d.segment(h["seq"], data)
                for (t, n) in done:
                    name = MSG.get(t, "0x%02x" % t)
                    log("MSG dir=%s type=%s n=%d phase=%s seq=%d" % (dname, name, n, st["phase"], h["seq"]))
                    if t == 0x05 and st["phase"] == "prekey":
                        st["kex"].add(dname)
                        if len(st["kex"]) == 2:
                            set_phase("handshake", dirs["d2g"].epoch)
                    elif t == 0x07 and st["phase"] == "handshake":
                        st["fin"].add(dname)
                        if len(st["fin"]) == 2:
                            set_phase("data", dirs["d2g"].epoch)
                    elif t == 0x20:
                        set_phase("rekey", dirs["d2g"].epoch)
                    elif t == 0x22 and st["phase"] == "rekey":
                        set_phase("data", dirs["d2g"].epoch)
                    if a.action == "replay-old-on-restart" and dname == "d2g" and first_dev_epoch is not None \
                            and d.epoch != first_dev_epoch:
                        if t == 0x05:
                            replay_old("KEY_EXCHANGE")
                        elif t == 0x06:
                            replay_old("SIGNED_CERTIFICATE")
                        elif t == 0x10 and d.occ_ep.get(0x10, 0) >= 3:
                            replay_old("ENCRYPTED_PAYLOAD#3")
                if spans and d.first and st["phase"] == "data":
                    d.data_segs += 1

            # ── choose the target (first transmission of a matching segment) ──
            if (a.action not in ("none", "replay-old-on-restart") and not fired and target_seq is None
                    and dname == a.dir and h["type"] == L2S_DATA and spans):
                hit = None
                if tgt_type is not None:
                    for s in spans:
                        if s[0] == tgt_type and s[1] == tgt_n:
                            hit = s
                            break
                elif a.phase and st["phase"] == a.phase and d.data_segs == a.after:
                    hit = spans[0]
                if hit is not None:
                    target_seq = (dname, h["epoch"], h["seq"], hit)

            # ── act ──
            is_target = (target_seq is not None and h["type"] == L2S_DATA and dname == target_seq[0]
                         and h["epoch"] == target_seq[1] and h["seq"] == target_seq[2])
            label = ""
            if is_target:
                s = target_seq[3]
                label = "msg=%s:%d seq=%d" % (MSG.get(s[0], hex(s[0])), s[1], h["seq"])

            if a.action == "modify-all" and modify_all_until is not None:
                if time.time() < modify_all_until and dname == a.dir and h["type"] == L2S_DATA \
                        and h["epoch"] == modify_all_epoch and h["len"] > 0:
                    log("ATTACK modify-all dir=%s seq=%d" % (dname, h["seq"]))
                    forward(dname, flip(frame, 0, h["len"]))
                    continue

            if is_target and a.action == "modify-once" and not fired:
                fired = True
                s = target_seq[3]
                log("ATTACK modify-once dir=%s %s tagged=%d" % (dname, label, h["tagged"]))
                forward(dname, flip(frame, s[2], s[3]))
                continue
            if is_target and a.action == "modify-all" and not fired:
                fired = True
                modify_all_until = time.time() + a.modify_secs
                modify_all_epoch = h["epoch"]
                log("ATTACK modify-all START dir=%s %s for %.0f s" % (dname, label, a.modify_secs))
                forward(dname, flip(frame, 0, h["len"]))
                continue
            if is_target and a.action == "forge-data" and not fired:
                fired = True
                garbage = bytes(random.randrange(256) for _ in range(h["len"]))
                log("ATTACK forge-data dir=%s %s (untagged, same epoch/seq, %d B garbage, real one follows)"
                    % (dname, label, h["len"]))
                forward(dname, mkframe(L2S_DATA, h["epoch"], h["dst"], h["seq"], garbage))
                forward(dname, frame)
                continue
            if is_target and a.action == "forge-epoch" and not fired:
                fired = True
                ep = random.getrandbits(32)
                log("ATTACK forge-epoch dir=%s %s new-epoch=0x%08x (untagged HELLO)" % (dname, label, ep))
                forward(dname, mkframe(L2S_HELLO, ep, h["dst"], 0))
                forward(dname, frame)
                continue
            if is_target and a.action == "drop" and drop_left > 0:
                drop_left -= 1
                fired = True
                log("ATTACK drop dir=%s %s (%d left)" % (dname, label, drop_left))
                continue

            forward(dname, frame)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
