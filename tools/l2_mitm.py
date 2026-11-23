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

Measurement / stress options (tools/l2stats, make stats-l2-*), all off by default:
    --loss P --dup P --delay-ms D --jitter-ms J [--impair-dir both|d2g|g2d]
        an impaired link: each forwarded frame is lost with P %, duplicated with P %, and held
        D + uniform(0..J) ms (jitter reorders frames).
    --stats-file F
        JSON counters written on exit (and every 2 s): frames / bytes per type and direction,
        retransmissions, bytes per protocol message, and one record per session handshake
        (frames, bytes, duration from the device's first frame to both Finished messages).
    --flood-rate R --flood-kind untagged|badtag|hello|wrongdst [--flood-dir d2g|g2d]
    [--flood-after S] [--flood-secs S] [--flood-len N]
        S seconds after the first data phase, inject R forged frames per second for S seconds,
        impersonating the sender of that direction; logs the rate actually achieved.

Log lines (stdout, line-buffered; T = wall-clock seconds since the Unix epoch, for the script):
    T=<t> NEW-EPOCH dir=d2g epoch=0x...           a sender's new stream
    T=<t> MSG dir=d2g type=KEY_EXCHANGE n=1 phase=prekey
    T=<t> PHASE <name> (epoch 0x...)
    T=<t> ATTACK <action> dir=.. msg=.. seq=.. ...
"""
import argparse, atexit, heapq, json, os, random, select, signal, socket, struct, sys, time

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
        self.msg_lens = []                 # (type, bytes incl. its 5-byte header) of every completed message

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
                    self.cur_len = 5 + self.remaining
                    if self.remaining == 0:
                        done.append((self.cur_type, self.cur_n))
                        self.msg_lens.append((self.cur_type, self.cur_len))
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
                self.msg_lens.append((self.cur_type, self.cur_len))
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
    ap.add_argument("--loss", type=float, default=0.0, help="impairment: %% of frames lost")
    ap.add_argument("--dup", type=float, default=0.0, help="impairment: %% of frames duplicated")
    ap.add_argument("--delay-ms", type=float, default=0.0, help="impairment: fixed one-way delay")
    ap.add_argument("--jitter-ms", type=float, default=0.0, help="impairment: extra uniform 0..J ms per frame")
    ap.add_argument("--impair-dir", default="both", choices=["both", "d2g", "g2d"])
    ap.add_argument("--stats-file", default=None)
    ap.add_argument("--flood-rate", type=float, default=0.0, help="forged frames per second")
    ap.add_argument("--flood-kind", default="badtag", choices=["untagged", "badtag", "hello", "wrongdst"])
    ap.add_argument("--flood-dir", default="d2g", choices=["d2g", "g2d"])
    ap.add_argument("--flood-after", type=float, default=2.0, help="seconds after the first data phase")
    ap.add_argument("--flood-secs", type=float, default=10.0)
    ap.add_argument("--flood-len", type=int, default=64, help="data bytes per forged frame")
    a = ap.parse_args()
    random.seed(a.seed)
    imp_rng = random.Random(a.seed * 7919 + 1)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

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

    # ── measurement: counters ──
    def new_dir_stats():
        return {"frames": 0, "bytes": 0, "tagged": 0, "by_type": {}, "data_first": 0, "data_retx": 0,
                "data_payload_first": 0, "impair_lost": 0, "impair_dup": 0}
    stats = {"d2g": new_dir_stats(), "g2d": new_dir_stats(), "sessions": [], "flood": [],
             "args": {k: v for k, v in vars(a).items()}}
    seen_data = {"d2g": set(), "g2d": set()}
    sess = {"epoch": None, "t0": None, "snap": None}

    def snap():
        return {dn: {k: stats[dn][k] for k in ("frames", "bytes", "tagged", "data_first", "data_retx")}
                for dn in ("d2g", "g2d")}

    def write_stats():
        if not a.stats_file:
            return
        out = dict(stats)
        out["messages"] = {dn: [[MSG.get(t, "0x%02x" % t), ln] for t, ln in dirs[dn].msg_lens] for dn in dirs}
        tmp = a.stats_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f)
        os.replace(tmp, a.stats_file)
    atexit.register(write_stats)
    last_write = [time.time()]

    def count(dname, h, frame):
        ds = stats[dname]
        ds["frames"] += 1
        ds["bytes"] += len(frame)
        ds["tagged"] += 1 if h["tagged"] else 0
        tn = L2_NAMES.get(h["type"], str(h["type"]))
        bt = ds["by_type"].setdefault(tn, [0, 0])
        bt[0] += 1
        bt[1] += len(frame)
        if h["type"] == L2S_DATA:
            key = (h["epoch"], h["seq"])
            if key in seen_data[dname]:
                ds["data_retx"] += 1
            else:
                seen_data[dname].add(key)
                ds["data_first"] += 1
                ds["data_payload_first"] += h["len"]

    # ── impairment: every forwarded frame goes through this scheduler ──
    pending = []                 # heap of (due, n, sock, frame, dest)
    pend_n = [0]
    impairing = a.loss > 0 or a.dup > 0 or a.delay_ms > 0 or a.jitter_ms > 0

    trace = bool(os.environ.get("L2_MITM_TRACE"))

    def emit(dname, frame):
        # An endpoint that is gone (a device process that exited) or full: the frame is lost, as on a
        # real link -- never a reason for the relay itself to stop.
        if trace:                # debugging: every frame delivered, one line each (env L2_MITM_TRACE=1)
            h = parse(frame)
            if h:
                log("FRAME %s %s%s ep=0x%08x dst=0x%08x seq=%d len=%d" % (
                    dname, L2_NAMES.get(h["type"], h["type"]), "+tag" if h["tagged"] else "",
                    h["epoch"], h["dst"], h["seq"], h["len"]))
        try:
            if dname == "d2g":
                B.sendto(frame, a.gw_sock)
            else:
                A.sendto(frame, a.dev_sock)
        except (ConnectionRefusedError, FileNotFoundError, BlockingIOError):
            stats[dname]["send_errors"] = stats[dname].get("send_errors", 0) + 1

    # ── flood ──
    flood = {"start": None, "sent": 0, "done": False, "t_first_data": None}
    last_hdr = {"d2g": None, "g2d": None}   # latest header seen from each direction's sender

    def set_phase(p, ep):
        if st["phase"] != p:
            if p == "data" and st["phase"] == "handshake" and sess["snap"] is not None:
                now_t = time.time()
                s0, s1 = sess["snap"], snap()
                rec = {"epoch": "0x%08x" % ep, "t_first_frame": sess["t0"], "t_complete": now_t,
                       "duration_s": now_t - sess["t0"]}
                for dn in ("d2g", "g2d"):
                    rec[dn] = {k: s1[dn][k] - s0[dn][k] for k in s1[dn]}
                stats["sessions"].append(rec)
                if flood["t_first_data"] is None:
                    flood["t_first_data"] = now_t
            st["phase"] = p
            log("PHASE %s (epoch 0x%08x)" % (p, ep))

    def flip(frame, start, end):
        b = bytearray(frame)
        pos = HDR + (start + end) // 2
        b[pos] ^= 0x5A
        return bytes(b)

    def forward(dname, frame):
        if not impairing or (a.impair_dir != "both" and a.impair_dir != dname):
            emit(dname, frame)
            return
        if imp_rng.random() * 100 < a.loss:
            stats[dname]["impair_lost"] += 1
            return
        copies = 2 if imp_rng.random() * 100 < a.dup else 1
        if copies == 2:
            stats[dname]["impair_dup"] += 1
        for _ in range(copies):
            d_ms = a.delay_ms + (imp_rng.random() * a.jitter_ms if a.jitter_ms else 0)
            if d_ms <= 0:
                emit(dname, frame)
            else:
                pend_n[0] += 1
                heapq.heappush(pending, (time.time() + d_ms / 1000.0, pend_n[0], dname, frame))

    def flood_frame():
        h = last_hdr[a.flood_dir]
        if h is None:
            return None
        payload = os.urandom(a.flood_len)
        nxt = (h["lastseq"] + 1) & 0xFFFF
        if a.flood_kind == "hello":
            return mkframe(L2S_HELLO, random.getrandbits(32), h["dst"], 0)
        if a.flood_kind == "untagged":
            return mkframe(L2S_DATA, h["epoch"], h["dst"], nxt, payload)
        if a.flood_kind == "wrongdst":
            return mkframe(L2S_DATA, h["epoch"], h["dst"] ^ 0x5A5A5A5A, nxt, payload)
        # badtag: a tagged DATA frame with a fresh counter and a random tag -- the receiver must run HMAC
        flood["ctr"] = flood.get("ctr", 0x40000000) + 1
        return (bytes([L2S_DATA | TAGGED]) + struct.pack("<IIHH", h["epoch"], h["dst"], nxt, len(payload)) +
                payload + struct.pack("<I", flood["ctr"]) + os.urandom(16))

    def flood_step(now):
        if a.flood_rate <= 0 or flood["done"] or flood["t_first_data"] is None:
            return
        if flood["start"] is None:
            if now < flood["t_first_data"] + a.flood_after:
                return
            flood["start"] = now
            log("FLOOD START kind=%s dir=%s rate=%.0f/s len=%d for %.0f s"
                % (a.flood_kind, a.flood_dir, a.flood_rate, a.flood_len, a.flood_secs))
        el = now - flood["start"]
        if el >= a.flood_secs:
            flood["done"] = True
            ach = flood["sent"] / max(el, 1e-6)
            log("FLOOD STOP sent=%d in %.2f s achieved=%.0f/s (target %.0f/s)" % (flood["sent"], el, ach, a.flood_rate))
            stats["flood"].append({"kind": a.flood_kind, "target_rate": a.flood_rate, "sent": flood["sent"],
                                   "seconds": el, "achieved_rate": ach})
            return
        owed = int(a.flood_rate * el) - flood["sent"]
        for _ in range(min(owed, 5000)):
            fr = flood_frame()
            if fr is None:
                return
            try:
                emit(a.flood_dir, fr)
            except (BlockingIOError, OSError):
                break
            flood["sent"] += 1

    def replay_old(moment):
        if moment in replay_moments or not old_frames:
            return
        replay_moments.add(moment)
        log("ATTACK replay-old-on-restart dir=d2g moment=%s frames=%d epoch=0x%08x"
            % (moment, len(old_frames), first_dev_epoch))
        for f in old_frames:
            B.sendto(f, a.gw_sock)

    while True:
        now = time.time()
        while pending and pending[0][0] <= now:
            _, _, dn, fr = heapq.heappop(pending)
            emit(dn, fr)
        flood_step(now)
        if a.stats_file and now - last_write[0] > 2.0:
            last_write[0] = now
            write_stats()
        tmo = 1.0
        if pending:
            tmo = max(0.0, min(tmo, pending[0][0] - now))
        if a.flood_rate > 0 and not flood["done"] and flood["t_first_data"] is not None:
            tmo = min(tmo, 0.0005)
        r, _, _ = select.select([A, B], [], [], tmo)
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
            count(dname, h, frame)
            if h["type"] == L2S_DATA:
                h["lastseq"] = h["seq"]
            elif last_hdr[dname] is not None:
                h["lastseq"] = last_hdr[dname]["lastseq"]
            else:
                h["lastseq"] = 0
            last_hdr[dname] = h

            if h["epoch"] != d.epoch and h["epoch"] not in d.epochs_seen:
                d.epochs_seen.append(h["epoch"])
                d.epoch = h["epoch"]
                d.reset()
                log("NEW-EPOCH dir=%s epoch=0x%08x" % (dname, h["epoch"]))
                if dname == "d2g":
                    sess["epoch"], sess["t0"], sess["snap"] = h["epoch"], time.time(), snap()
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

            # ── choose the target: the first transmission of a matching segment that the receiver will
            # actually take. A DATA frame with dst = 0 (its sender has not heard from the receiver yet) is
            # never accepted -- the receiver answers with a HELLO and the sender resends it with dst set
            # (l2_stream.h) -- so attacking that copy would test nothing. ──
            if (a.action not in ("none", "replay-old-on-restart") and not fired and target_seq is None
                    and dname == a.dir and h["type"] == L2S_DATA and spans and h["dst"] != 0):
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
