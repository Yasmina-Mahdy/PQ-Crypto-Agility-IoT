"""
#1 Overhead: what the layer-2 stream costs on the wire.

Through a counting relay (no impairment), for each device-hop mode (classical, pq):
  a) K handshakes (connect, handshake, disconnect): frames and bytes per handshake and direction,
     DATA retransmissions, bytes per protocol message type, and the stream overhead
     (wire bytes / protocol bytes);
  b) M records for each application payload size: wire bytes and frames per record.
"Wire bytes" are layer-2 payloads (our header + data + tag). "+Ethernet" adds 14 B header, 4 B FCS
and padding to 46 B, i.e. what a wired link would carry; Wi-Fi adds more.
The CPU cost of the tags is measured by the C bench (make stats-l2-bench, B4/B5).
"""
import time
from common import Results, Rig, relay, relay_stats, summarize, log, device_metrics, fmt

HDR, TRAILER = 13, 20


def eth(nbytes, frames):
    return nbytes + frames * 18      # + padding is per frame; approximated below where frame sizes are known


def run(a):
    R = Results("overhead")
    rig = Rig()
    rig.build(1)
    K = 5 if a.quick else a.reps or 30
    M = 20 if a.quick else 100
    sizes = [16, 64, 128, 240]
    hs_rows, msg_rows, rec_rows = [], [], []
    for mode in ("classical", "pq"):
        out = "%s/%s" % (R.logs, mode)
        rig.start(out, mode)
        # a) handshakes
        rl = relay(out, rig.dev_sock(1), rig.G, [], tag="relay_hs")
        ups = 0
        for k in range(K):
            d = rig.device(1, ["--count", "0", "--stay", "0"], via=rl.rd, tag="hs%03d" % k)
            d.wait(60)
            ups += 1 if device_metrics(d)["up"] else 0
            d.kill()
            time.sleep(0.2)
        rl.kill()
        st = relay_stats(rl)
        ses = st.get("sessions", [])
        per = {}
        for s in ses:
            for dn in ("d2g", "g2d"):
                for k2 in ("frames", "bytes", "tagged", "data_first", "data_retx"):
                    per.setdefault("%s_%s" % (dn, k2), []).append(s[dn][k2])
        # protocol bytes per handshake = bytes of handshake messages / sessions
        hs_types = {"GATEWAY_HELLO", "SERVER_HELLO", "CONFIRM_MODE", "KEY_EXCHANGE", "SIGNED_CERTIFICATE",
                    "CERT_VERIFY", "FINISHED"}
        proto = {"d2g": 0, "g2d": 0}
        by_type = {}
        for dn in ("d2g", "g2d"):
            for t, ln in st.get("messages", {}).get(dn, []):
                if t in hs_types:
                    proto[dn] += ln
                    by_type.setdefault((dn, t), []).append(ln)
        n = max(len(ses), 1)
        wire = sum(summarize(per.get("%s_bytes" % dn, [0]))["mean"] for dn in ("d2g", "g2d"))
        frames = sum(summarize(per.get("%s_frames" % dn, [0]))["mean"] for dn in ("d2g", "g2d"))
        pbytes = (proto["d2g"] + proto["g2d"]) / n
        row = {"mode": mode, "handshakes": len(ses), "device_ok": ups, "attempts": K,
               "proto_bytes": pbytes, "wire_bytes": wire, "wire_plus_eth": wire + frames * 18,
               "frames": frames, "overhead_ratio": wire / pbytes if pbytes else None,
               "dur_ms_p50": summarize([s["duration_s"] * 1000 for s in ses]).get("p50")}
        for k2, v in per.items():
            row[k2 + "_mean"] = summarize(v)["mean"]
        hs_rows.append(row)
        for (dn, t), lens in sorted(by_type.items()):
            msg_rows.append({"mode": mode, "dir": dn, "message": t, "count_per_handshake": len(lens) / n,
                             "bytes": summarize(lens)["p50"], "segments": -(-summarize(lens)["p50"] // 1200)})
        log("%s handshake: %.0f protocol bytes -> %.0f wire bytes in %.1f frames (x%.2f)" %
            (mode, pbytes, wire, frames, wire / pbytes if pbytes else 0))

        # b) records of several sizes
        for size in sizes:
            text = ("x" * size)[: max(1, size - 4)]          # the client appends " #<n>"
            rl = relay(out, rig.dev_sock(1), rig.G, [], tag="relay_rec%d" % size)
            d = rig.device(1, ["--to", "server-1", "--count", str(M), "--interval", "30", "--stay", "2",
                               "--text", text], via=rl.rd, tag="rec%d" % size)
            d.wait(120)
            m = device_metrics(d)
            d.kill()
            time.sleep(0.3)
            rl.kill()
            st = relay_stats(rl)
            hs = st.get("sessions", [{}])[0] if st.get("sessions") else None
            if not hs:
                continue
            app = len(text) + 2 + len(str(M // 2))           # " #n"
            r = {"mode": mode, "app_bytes": app, "records": m["sent"], "echoed": m["echoed"]}
            for dn in ("d2g", "g2d"):
                tot_b, tot_f = st[dn]["bytes"], st[dn]["frames"]
                r[dn + "_wire_per_record"] = (tot_b - hs[dn]["bytes"]) / max(m["sent"], 1)
                r[dn + "_frames_per_record"] = (tot_f - hs[dn]["frames"]) / max(m["sent"], 1)
            r["d2g_overhead_ratio"] = r["d2g_wire_per_record"] / app
            rec_rows.append(r)
            log("%s record %3d B: %.0f wire B device->gateway (x%.1f), %.1f frames" %
                (mode, app, r["d2g_wire_per_record"], r["d2g_overhead_ratio"], r["d2g_frames_per_record"]))
        rig.stop()

    R.csv("handshake_overhead.csv", hs_rows)
    R.csv("handshake_messages.csv", msg_rows)
    R.csv("record_overhead.csv", rec_rows)
    R.tex("handshake_overhead.tex", "Layer-2 cost of one handshake (mean over %d handshakes per mode)." % K,
          ["Mode", "Protocol B", "Wire B", "+Ethernet B", "Frames", "Wire/protocol", "Retx d2g", "Retx g2d"],
          [[r["mode"], r["proto_bytes"], r["wire_bytes"], r["wire_plus_eth"], r["frames"], r["overhead_ratio"],
            r.get("d2g_data_retx_mean"), r.get("g2d_data_retx_mean")] for r in hs_rows], label="tab:l2-ovh-hs")
    R.tex("record_overhead.tex", "Layer-2 cost per record, device to gateway (%d records per size)." % M,
          ["Mode", "App bytes", "Wire B d2g", "Frames d2g", "Wire/app", "Frames g2d"],
          [[r["mode"], r["app_bytes"], r["d2g_wire_per_record"], r["d2g_frames_per_record"], r["d2g_overhead_ratio"],
            r["g2d_frames_per_record"]] for r in rec_rows], label="tab:l2-ovh-rec")
    R.summary.update({"handshakes": hs_rows, "records": rec_rows})
    R.finish()
