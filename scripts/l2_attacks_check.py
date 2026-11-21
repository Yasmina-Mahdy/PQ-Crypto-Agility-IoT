#!/usr/bin/env python3
"""
Assertions for one case of scripts/test_l2_attacks.sh (make test-l2-attacks).

usage: l2_attacks_check.py LOGDIR NAME KIND
  KIND: control | prekey | survive | dies | rekey | restart

Reads LOGDIR/NAME.gw.log, NAME.dev.log (every line prefixed with a wall-clock timestamp),
NAME.mitm.log (T=<time> lines from tools/l2_mitm.py) and, for restart, NAME.events.
Prints PASS/FAIL lines and appends one row to LOGDIR/summary.tsv. Exit 1 on any FAIL.
"""
import os, re, sys

d, name, kind = sys.argv[1:4]
fails = 0


def ok(c, msg):
    global fails
    print("  %s  %s %s" % ("PASS" if c else "FAIL", name.upper(), msg))
    if not c:
        fails += 1
    return c


def lines(path):
    out = []
    if not os.path.exists(path):
        return out
    for l in open(path, errors="replace"):
        m = re.match(r"^(?:T=)?(\d+\.\d+) (.*)$", l.rstrip("\n"))
        if m:
            out.append((float(m.group(1)), m.group(2)))
    return out


gw = lines(os.path.join(d, name + ".gw.log"))
dev = lines(os.path.join(d, name + ".dev.log"))
mitm = lines(os.path.join(d, name + ".mitm.log"))
ev = lines(os.path.join(d, name + ".events"))


def times(log, pat):
    return [t for t, l in log if re.search(pat, l)]


hc = times(gw, r"HANDSHAKE COMPLETE")
recs = times(gw, r"\[GW\] ← stream \d+ \(seq=")
ends = times(gw, r"Reconnecting in")
aead = len(times(gw, "aead_decrypt failed")) + len(times(dev, "aead_decrypt failed"))
replay = len(times(gw, r"record seq != expected")) + len(times(dev, r"record seq != expected"))
attacks = [(t, l) for t, l in mitm if l.startswith("ATTACK")]
t_att = attacks[0][0] if attacks else None
rekeyed = times(gw, r"New session keys active")

# every HANDSHAKE COMPLETE comes after a "frames authenticated" line of the same attempt
authed_ok = True
last_auth = None
prev_hc = 0.0
for t, l in gw:
    if "Layer-2 frames authenticated before the handshake completed" in l:
        last_auth = t
    if "HANDSHAKE COMPLETE" in l:
        if last_auth is None or last_auth < prev_hc:
            authed_ok = False
        prev_hc = t

recovery = ""
what = ""

ok(len(hc) >= 1, "at least one handshake completed (%d)" % len(hc))
ok(authed_ok, "every completed handshake was layer-2 authenticated before it completed")
ok(aead == 0, "0 aead_decrypt failures (gateway + device: tampered records never reach AES-GCM) (%d)" % aead)
if kind != "control":
    ok(bool(attacks), "the attack fired (%d ATTACK lines): %s" % (len(attacks), attacks[0][1] if attacks else "-"))
    what = attacks[0][1] if attacks else "attack did not fire"

if kind == "control":
    what = "no attack"
    ok(len(hc) == 1 and not ends, "one handshake, the session never ended")
    ok(len(recs) >= 5, "records flow (%d)" % len(recs))
    ok(replay == 0, "0 record seq errors (%d)" % replay)

elif kind == "prekey":
    first_end = ends[0] if ends else None
    ok(first_end is not None and hc and first_end < hc[0],
       "the attacked attempt failed before any HANDSHAKE COMPLETE (session ended at %s, first handshake at %s)"
       % ("%.1f s after the attack" % (first_end - t_att) if first_end and t_att else "-",
          "%.1f s after the attack" % (hc[0] - t_att) if hc and t_att else "-"))
    ok(first_end is not None and not [t for t in recs if t < first_end],
       "the failed attempt delivered 0 records")
    ok(hc and len([t for t in recs if t > hc[-1]]) >= 3, "a later handshake completed and records flow after it (%d)"
       % (len([t for t in recs if hc and t > hc[-1]])))
    if hc and t_att:
        recovery = "%.1f" % (hc[0] - t_att)

elif kind == "survive":
    ok(len(hc) == 1 and not ends, "exactly one handshake, the session never ended (handshakes %d, ends %d)" % (len(hc), len(ends)))
    after = [t for t in recs if t_att and t > t_att]
    ok(len(after) >= 3, "records keep arriving after the attack (%d)" % len(after))
    ok(replay == 0, "0 record seq errors (%d)" % replay)
    if t_att:
        gap = [t for t in recs if t > t_att]
        recovery = "%.1f" % (gap[0] - t_att) if gap else ""

elif kind == "dies":
    end_after = [t for t in ends if t_att and t > t_att]
    ok(bool(end_after), "the session ends (L2 dead) after the attack (%s)"
       % ("%.1f s" % (end_after[0] - t_att) if end_after else "never"))
    if end_after:
        between = [t for t in recs if t_att + 0.1 < t < end_after[0]]
        ok(not between, "no record delivered between the attack start and the session end (%d)" % len(between))
        hc2 = [t for t in hc if t > end_after[0]]
        ok(bool(hc2), "a new handshake completes afterwards")
        ok(hc2 and len([t for t in recs if t > hc2[0]]) >= 3, "records flow in the new session")
        if hc2:
            recovery = "%.1f" % (hc2[0] - t_att)

elif kind == "rekey":
    ok(bool(rekeyed), "the live rekey to PQ completed ('New session keys active')")
    ok(len(hc) == 1 and not ends, "exactly one handshake, the session never ended (handshakes %d, ends %d)" % (len(hc), len(ends)))
    ok(rekeyed and len([t for t in recs if t > rekeyed[0]]) >= 2,
       "records after the rekey (%d)" % len([t for t in recs if rekeyed and t > rekeyed[0]]))
    ok(replay == 0, "0 record seq errors (%d)" % replay)
    if rekeyed and t_att:
        recovery = "%.1f" % (rekeyed[0] - t_att)

elif kind == "restart":
    rs = [t for t, l in ev if "RESTART" in l]
    t_rs = rs[0] if rs else None
    ok(t_rs is not None, "the device was killed and restarted")
    hc2 = [t for t in hc if t_rs and t > t_rs]
    ok(bool(hc2), "run 2's handshake completed")
    replays = [l for t, l in attacks if "replay-old-on-restart" in l]
    ok(len(replays) >= 2, "old-run frames were replayed into run 2 (%d moments: %s)"
       % (len(replays), ", ".join(re.sub(r".*moment=(\S+).*", r"\1", l) for l in replays)))
    what = "kill -9 + restart; replayed %d x the old run's frames" % len(replays)
    if hc2:
        ok(not [t for t in ends if t > hc2[0]], "no session ended after run 2 started (replayed frames ended nothing)")
        ok(len([t for t in recs if t > hc2[0]]) >= 3, "records flow in run 2 (%d)" % len([t for t in recs if t > hc2[0]]))
        recovery = "%.1f" % (hc2[0] - t_rs)
        print("      restart -> run 2 HANDSHAKE COMPLETE: %.1f s" % (hc2[0] - t_rs))
    ok(replay == 0, "0 record seq errors (%d)" % replay)

with open(os.path.join(d, "summary.tsv"), "a") as f:
    f.write("\t".join([name.upper(), "PASS" if not fails else "FAIL", str(len(hc)), str(len(recs)),
                       str(aead + replay), recovery or "-", what]) + "\n")
sys.exit(1 if fails else 0)
