"""Reducer: (state, event) -> state. Pure, standard library only.

    s = initial_state(topology)
    s = reduce(s, ev)            # returns a new state; the input is not changed
    s = build(events, topology)  # fold from the start (used for Back / seek)

Plus the handshake attribution pass (HandshakeTracker / annotate): the gateway's handshake step lines carry no peer
name, so each one is tagged with the handshake it belongs to ("hs") and, once the certificate names it, the peer.

Rules from the system (brief section 6), never invented here:
- a device's session mode is the highest mode of its streams and never goes down (escalation_done / rekey_done);
- a stream needing PQ on a Classical session is held until the escalation completes, then accepted;
- an "undefined" stream is parked (stream_pending) until JEV labels it (then the engine decides it) or it is refused;
- server links: one Classical and one PQ connection per server; a route line names the link it used.
"""
import copy

HS_STEPS_DEVICE = {1, 2, 3, 4, 6, 7, 9, 10, 11, 12, 13, 14, 15}


def initial_state(topology=None):
    topo = topology or {}
    s = {
        "n": 0, "t": 0, "mode": "", "ended": False,
        "devices": {}, "device_order": [],
        "sessions": {},
        "servers": {}, "server_order": [],
        "gateway": {"aes_backend": "", "keccak_backend": "", "fpga_design": "", "records_on": ""},
        "jev": {"on": None, "status": "idle", "labelled": 0, "jobs": {}, "last": None, "added": []},
        "handshakes": {},
        "metrics": {"hal": {}, "traffic": {}, "traffic_hist": {}, "total_hist": [], "handshakes": [],
                    "timing": None, "hs_bench": None, "routes": {}, "rekeys": [],
                    "link_hs_ms": {}, "pq_on_classical": 0, "dropped": 0},
        "registry": {"policy": "", "version": ""},
        "alerts": [],
        "last": None,
    }
    # Nothing is pre-created from the topology file: a device appears when the gateway logs its handshake, a server
    # when the gateway logs it as configured. The topology only supplies display names.
    return s


def _device(s, name):
    if not name:
        return None
    d = s["devices"].get(name)
    if d is None:
        d = {"name": name, "status": "offline", "kem": "", "sig": "", "sess": None, "cls": "", "device_pq": None,
             "streams": {}, "stream_order": [], "rekey": None, "rekey_ms": None, "refused": None,
             "hs": None, "up": 0, "down": 0, "first_up_t": None, "ever_pq": False}
        s["devices"][name] = d
        s["device_order"].append(name)
    return d


def _server(s, name):
    if not name:
        return None
    v = s["servers"].get(name)
    if v is None:
        v = {"name": name, "links": {"classical": "down", "pq": "down"}, "rx": {"classical": 0, "pq": 0},
             "tx": {"classical": 0, "pq": 0}}
        s["servers"][name] = v
        s["server_order"].append(name)
    return v


def _dev_by_sess(s, sess):
    name = s["sessions"].get(str(sess))
    return s["devices"].get(name) if name else None


def _stream(d, sid, typ=""):
    k = str(sid)
    st = d["streams"].get(k)
    if st is None:
        st = {"id": sid, "type": typ, "status": "deciding", "mode": "", "rho": None, "tier": "", "L": None,
              "p_q": None, "q": None, "f_now": None, "f_nowL": None, "reason": "", "reason_code": "", "proposed": "",
              "jev": False}
        d["streams"][k] = st
        d["stream_order"].append(k)
    if typ:
        st["type"] = typ
    return st


def _raise_mode(d, mode):
    """Session mode never goes down."""
    if mode == "pq":
        d["kem"] = "pq"
        d["ever_pq"] = True
        if d["status"] in ("classical", "rekey", "handshake", "deciding"):
            d["status"] = "pq"
    elif mode == "classical" and not d["kem"]:
        d["kem"] = "classical"


def _accept_held(d):
    for st in d["streams"].values():
        if st["status"] == "held":
            st["status"] = "accepted"


# ── handshake attribution ─────────────────────────────────────────────────────────────────────────────────────
HS_KINDS = {"hs_begin", "handshake_step", "hs_offer", "hs_recommend", "hs_proposed", "hs_locked", "hs_peer",
            "hs_peer_bad", "handshake_done", "hs_refused", "hs_failed", "timing", "rekey_request", "rekey_ack",
            "rekey_keys", "session_decision", "risk_refuse", "sig_size"}


class HandshakeTracker:
    """Tags gateway handshake lines with the handshake they belong to. Feed events in order (live or replay).

    - hs_begin opens a handshake; if a server link was just being opened, the handshake is that link's.
    - other handshake lines go to the newest open handshake, or (no handshake open) to the device being rekeyed.
    - hs_peer names the oldest open handshake that has no name yet; handshake_done closes the oldest named one.
    Exact while devices join one at a time (the demo); best effort when handshakes overlap.
    """

    def __init__(self):
        self.next_id = 1
        self.open = []          # [{id, peer, server}]
        self.pending_links = []  # [(server, link)]
        self.rekeying = []      # device names with a rekey in progress
        self.names = {}         # hs id -> peer

    def feed(self, ev):
        k = ev.get("kind")
        if k == "link_opening":
            self.pending_links.append((ev.get("server"), ev.get("link")))
            return ev
        if k in ("rekey_start", "rekey_begin"):
            dev = ev.get("device")
            if dev and dev not in self.rekeying:
                self.rekeying.append(dev)
            return ev
        if k in ("rekey_done", "rekey_failed"):
            dev = ev.get("device")
            if dev in self.rekeying:
                self.rekeying.remove(dev)
            return ev
        if k not in HS_KINDS:
            return ev
        if k == "hs_begin":
            h = {"id": self.next_id, "peer": None, "server": None, "link": None}
            self.next_id += 1
            if self.pending_links:
                h["server"], h["link"] = self.pending_links.pop(0)
                h["peer"] = h["server"]
                self.names[h["id"]] = h["server"]
            self.open.append(h)
            ev["hs"] = h["id"]
            if h["server"]:
                ev["peer"] = h["server"]
                ev["server_link"] = h["link"]
            return ev
        if k == "session_decision" or k == "risk_refuse":
            # names the device of the handshake that just finished (or is ending)
            name = ev.get("device")
            if name:
                for h in self.open:
                    if h["peer"] == name:
                        ev["hs"] = h["id"]
            return ev
        if not self.open:
            if self.rekeying and k in ("handshake_step", "rekey_request", "rekey_ack", "rekey_keys", "hs_locked", "sig_size"):
                ev["rekey_of"] = self.rekeying[-1]
                ev["peer"] = self.rekeying[-1]
            return ev
        if k == "hs_peer":
            target = next((h for h in self.open if h["peer"] is None), self.open[-1])
            target["peer"] = ev.get("peer")
            self.names[target["id"]] = target["peer"]
            ev["hs"] = target["id"]
            return ev
        if k in ("handshake_done", "hs_failed", "hs_refused", "timing"):
            target = next((h for h in self.open if h["peer"] and not h["server"]), None) or self.open[0]
            if k != "timing":
                self.open.remove(target)
            ev["hs"] = target["id"]
            if target["peer"]:
                ev["peer"] = target["peer"]
            if target["server"]:
                ev["server_link"] = target["link"]
            return ev
        h = self.open[-1]
        ev["hs"] = h["id"]
        if h["peer"]:
            ev["peer"] = h["peer"]
        if h["server"]:
            ev["server_link"] = h["link"]
        return ev


def annotate(events):
    """Tag every handshake line (in a complete list) and backfill the peer name into lines before the certificate."""
    tr = HandshakeTracker()
    out = [tr.feed(dict(e)) for e in events]
    for e in out:
        if "hs" in e and not e.get("peer") and e["hs"] in tr.names:
            e["peer"] = tr.names[e["hs"]]
    return out


# ── reducer ───────────────────────────────────────────────────────────────────────────────────────────────────
def reduce(state, ev):
    s = copy.deepcopy(state)
    apply(s, ev)
    return s


def build(events, topology=None, upto=None):
    s = initial_state(topology)
    for i, ev in enumerate(events):
        if upto is not None and i > upto:
            break
        apply(s, ev)
    return s


def _hs_device(s, ev):
    """The device a handshake line belongs to (None for a server link or an unnamed handshake)."""
    if ev.get("server_link"):
        return None
    peer = ev.get("peer")
    if peer and peer not in s["servers"]:
        return _device(s, peer)
    return None


SIGNIFICANT = None  # every kind except "log" updates "last"


def apply(s, ev):
    """Apply one event to s in place."""
    k = ev.get("kind", "log")
    s["n"] += 1
    if isinstance(ev.get("t"), (int, float)):
        s["t"] = ev["t"]
    fn = _H.get(k)
    if fn:
        fn(s, ev)
    if k != "log":
        s["last"] = {key: ev[key] for key in ev if key != "raw"}
    return s


def _h_gw_start(s, ev):
    s["mode"] = ev.get("mode", "router")


def _h_engine_start(s, ev):
    s["registry"]["policy"] = ev.get("policy", "")
    s["registry"]["version"] = ev.get("registry", "")


def _h_reload_ok(s, ev):
    s["registry"]["policy"] = ev.get("policy", s["registry"]["policy"])
    s["registry"]["version"] = ev.get("registry", s["registry"]["version"])


def _h_jev_config(s, ev):
    s["jev"]["on"] = bool(ev.get("on"))


def _h_server_cfg(s, ev):
    _server(s, ev.get("server"))


def _h_fpga(s, ev):
    g = s["gateway"]
    if ev.get("design"):
        g["fpga_design"] = ev["design"]
    if ev.get("records_on"):                 # "the AES-GCM accelerator" / "software until AES-GCM is loaded" / ...
        ro = ev["records_on"]
        g["records_on"] = ro
        g["aes_backend"] = "software" if ro.startswith("software") else ("hardware" if "AES" in ro or "accelerator" in ro else "")
    if ev.get("keccak_on"):
        ko = ev["keccak_on"]
        g["keccak_backend"] = "software" if ko.startswith("software") else ("FPGA" if "Keccak" in ko or "FPGA" in ko else "")


def _h_keccak_backend(s, ev):
    s["gateway"]["keccak_backend"] = ev.get("backend", "")


def _h_aes_backend(s, ev):
    s["gateway"]["aes_backend"] = ev.get("backend", "")


def _h_hs_bench(s, ev):
    s["metrics"]["hs_bench"] = {"classical_ms": ev.get("classical_ms"), "pq_ms": ev.get("pq_ms")}


def _hs_rec(s, ev):
    hid = ev.get("hs")
    if hid is None:
        return None
    h = s["handshakes"].get(str(hid))
    if h is None:
        h = {"id": hid, "peer": None, "server": None, "link": None, "step": 0, "name": "", "steps": [],
             "offers": {}, "recommend": "", "why": "", "locked": {}, "done": False, "failed": None}
        s["handshakes"][str(hid)] = h
    if ev.get("peer"):
        h["peer"] = ev["peer"]
    if ev.get("server_link"):
        h["server"] = ev.get("peer")
        h["link"] = ev["server_link"]
    return h


def _h_hs_begin(s, ev):
    h = _hs_rec(s, ev)
    d = _hs_device(s, ev)
    if d and d["status"] in ("offline", "closed"):
        d["status"] = "handshake"
        d["refused"] = None
    if d:
        d["hs"] = ev.get("hs")
    if h and h["server"]:
        v = _server(s, h["server"])
        if v["links"].get(h["link"]) != "up":
            v["links"][h["link"]] = "opening"


def _h_handshake_step(s, ev):
    if ev.get("rekey_of"):
        d = _device(s, ev["rekey_of"])
        if d and d["rekey"]:
            d["rekey"]["step"] = ev.get("step")
        return
    h = _hs_rec(s, ev)
    if h:
        h["step"] = ev.get("step", 0)
        h["name"] = ev.get("name", "")
        h["steps"].append(h["step"])
    d = _hs_device(s, ev)
    if d:
        d["hs"] = ev.get("hs")
        if d["status"] in ("offline", "closed"):
            d["status"] = "handshake"
        if d["status"] == "handshake" and ev.get("step") == 2:
            d["status"] = "deciding"
        elif d["status"] == "deciding" and ev.get("step", 0) > 2:
            d["status"] = "handshake"


def _h_hs_offer(s, ev):
    h = _hs_rec(s, ev)
    if h:
        h["offers"][ev.get("what")] = {"classical": ev.get("classical"), "pq": ev.get("pq")}
    d = _hs_device(s, ev)
    if d and ev.get("what") == "kem":
        d["device_pq"] = bool(ev.get("pq"))


def _h_hs_recommend(s, ev):
    h = _hs_rec(s, ev)
    if h:
        h["recommend"] = ev.get("kem", "")
        h["why"] = ev.get("why", "")


def _h_hs_locked(s, ev):
    if ev.get("rekey_of"):
        return
    h = _hs_rec(s, ev)
    if h:
        h["locked"][ev.get("what")] = ev.get("mode")


def _h_hs_peer(s, ev):
    _hs_rec(s, ev)
    d = _hs_device(s, ev)
    if d and d["status"] in ("offline", "closed"):
        d["status"] = "handshake"
    if d:
        d["hs"] = ev.get("hs")


def _h_handshake_done(s, ev):
    h = _hs_rec(s, ev)
    if h:
        h["done"] = True
        h["step"] = 16


def _h_hs_refused(s, ev):
    h = _hs_rec(s, ev)
    if h:
        h["failed"] = ev.get("code")
    d = _hs_device(s, ev)
    if d:
        d["status"] = "refused"
        d["refused"] = {"code": ev.get("code"), "need_kem": ev.get("need_kem"), "stage": "handshake"}
        d["device_pq"] = bool((ev.get("peer_kem_caps") or 0) & 0x02) if ev.get("peer_kem_caps") is not None else d["device_pq"]


def _h_hs_failed(s, ev):
    h = _hs_rec(s, ev)
    if h:
        h["failed"] = ev.get("code") or "failed"
    d = _hs_device(s, ev)
    if d and d["status"] != "refused":
        d["status"] = "refused" if ev.get("code") else "offline"
        if ev.get("code"):
            d["refused"] = {"code": ev.get("code"), "stage": "handshake"}


def _h_risk_refuse(s, ev):
    claimed = ev.get("claimed")
    if claimed and claimed != ev.get("device") and claimed in s["devices"]:
        c = s["devices"][claimed]       # the engine opened a session under the manifest's name: not a real device
        if not c.get("topo") and not c["stream_order"]:
            del s["devices"][claimed]
            s["device_order"].remove(claimed)
            for k in [k for k, v in s["sessions"].items() if v == claimed]:
                s["sessions"][k] = ev.get("device")
    d = _device(s, ev.get("device")) if ev.get("device") else None
    if d:
        d["status"] = "refused"
        d["refused"] = {"code": ev.get("reason"), "stage": "session"}


def _h_session_refused(s, ev):
    d = _device(s, ev.get("device"))
    if d:
        d["status"] = "refused"
        d["refused"] = {"code": ev.get("reason_code"), "stage": "session"}


def _h_device_refused(s, ev):
    d = _device(s, ev.get("device"))
    if d:
        d["status"] = "refused"
        if not d["refused"]:
            d["refused"] = {"code": "risk_engine", "stage": "session"}


def _h_session_open(s, ev):
    d = _device(s, ev.get("device"))
    s["sessions"][str(ev.get("sess"))] = d["name"]
    d["sess"] = ev.get("sess")
    d["cls"] = ev.get("class", "")
    d["device_pq"] = bool(ev.get("device_pq"))
    d["refused"] = None
    if d["status"] in ("offline", "closed", "handshake", "deciding", "refused"):
        d["status"] = "classical"
    d["streams"], d["stream_order"] = {}, []


def _h_session_decision(s, ev):
    d = _device(s, ev.get("device"))
    if d:
        if ev.get("kem"):
            d["kem"] = ev["kem"]
        if d["kem"] == "pq":
            _raise_mode(d, "pq")


def _h_device_connected(s, ev):
    d = _device(s, ev.get("device"))
    d["kem"] = d["kem"] if d["kem"] == "pq" else ev.get("kem", "")
    d["sig"] = ev.get("sig", "")
    if d["status"] not in ("pq", "refused"):
        d["status"] = "pq" if d["kem"] == "pq" else "classical"
    if d["kem"] == "pq":
        d["ever_pq"] = True


def _h_device_disconnected(s, ev):
    d = _device(s, ev.get("device"))
    if d["status"] != "refused":
        d["status"] = "closed"
    for st in d["streams"].values():
        if st["status"] in ("accepted", "held", "deciding", "jev"):
            st["status"] = "closed"


def _h_session_close(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if d and d["status"] not in ("refused",):
        d["status"] = "closed"
    s["sessions"].pop(str(ev.get("sess")), None)


def _h_stream_open(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if not d:
        return
    st = _stream(d, ev.get("stream"), ev.get("type", ""))
    for f in ("tier", "L", "f_now", "f_nowL", "p_q", "q", "rho", "mode", "reason", "action"):
        if f in ev:
            st[f] = ev[f]
    act = ev.get("action", "none")
    if act == "escalate":
        st["status"] = "held"
    elif act == "refuse":
        st["status"] = "refused"
    else:
        st["status"] = "accepted"
    if ev.get("reason") == "label_ready":
        st["jev"] = True
    if ev.get("initial") and ev.get("mode") == "pq":
        _raise_mode(d, "pq")


def _h_stream_pending(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if not d:
        return
    st = _stream(d, ev.get("stream"), ev.get("type", ""))
    st["status"] = "jev"
    st["proposed"] = ev.get("type", "")
    st["jev"] = True


def _h_stream_refused(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if not d:
        return
    st = _stream(d, ev.get("stream"), ev.get("type", "") if ev.get("type") != "-" else "")
    st["status"] = "refused"
    st["reason_code"] = ev.get("reason_code", "")
    if st["reason_code"] == "peer_cannot_pq":
        st["mode"] = "pq"
    # a device whose every stream was refused shows as refused
    if d["stream_order"] and all(d["streams"][k]["status"] == "refused" for k in d["stream_order"]):
        d["status"] = "refused"
        d["refused"] = {"code": st["reason_code"], "stage": "stream", "type": st["type"]}


def _h_stream_close(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if not d:
        return
    st = d["streams"].get(str(ev.get("stream")))
    if st and st["status"] != "refused":
        st["status"] = "closed"


def _h_escalation_done(s, ev):
    d = _dev_by_sess(s, ev.get("sess"))
    if not d:
        return
    if ev.get("ok") == 1 and ev.get("session_mode") == "pq":
        _raise_mode(d, "pq")
        d["status"] = "pq" if d["status"] in ("classical", "rekey", "pq") else d["status"]
        _accept_held(d)
        if d["rekey"]:
            d["rekey"]["done"] = True


def _only_session_device(s):
    """Single-session gateway (not router mode): rekey lines name no device; it is the one with a session."""
    live = [s["devices"][n] for n in s["device_order"] if s["devices"][n]["sess"] is not None
            and s["devices"][n]["status"] not in ("closed", "offline", "refused")]
    return live[0] if len(live) == 1 else None


def _h_rekey_keys(s, ev):
    if s["mode"] == "router":
        return                      # router mode reports the rekey with its own line (rekey_done)
    d = _only_session_device(s)
    if d and d["rekey"] and not d["rekey"].get("done"):
        d["rekey"]["done"] = True
        if d["rekey"].get("kem") == "pq":
            _raise_mode(d, "pq")
        if d["status"] == "rekey":
            d["status"] = "pq" if d["kem"] == "pq" else "classical"


def _h_rekey_request(s, ev):
    if s["mode"] == "router":
        return
    d = _only_session_device(s)
    if d and d["rekey"]:
        d["rekey"]["kem"] = ev.get("kem")
        d["rekey"]["sig"] = ev.get("sig")


def _h_rekey_start(s, ev):
    d = _device(s, ev.get("device")) if ev.get("device") else _only_session_device(s)
    if d:
        d["rekey"] = {"reason": ev.get("reason"), "kem": "pq" if ev.get("reason") != "wear" else d["kem"], "step": 0,
                      "done": False, "ms": None}
        if ev.get("reason") != "wear" and d["status"] == "classical":
            d["status"] = "rekey"


def _h_rekey_begin(s, ev):
    d = _device(s, ev.get("device"))
    if d:
        if not d["rekey"] or d["rekey"].get("done"):
            d["rekey"] = {"reason": "manual", "step": 0, "done": False, "ms": None}
        d["rekey"].update({"kem_from": ev.get("kem_from"), "kem": ev.get("kem"), "sig": ev.get("sig")})
        if ev.get("kem") == "pq" and ev.get("kem_from") != "pq" and d["status"] == "classical":
            d["status"] = "rekey"


def _h_rekey_done(s, ev):
    d = _device(s, ev.get("device"))
    if not d:
        return
    d["rekey_ms"] = ev.get("ms")
    if d["rekey"]:
        d["rekey"]["done"] = True
        d["rekey"]["ms"] = ev.get("ms")
    if ev.get("sig"):
        d["sig"] = ev["sig"]
    if ev.get("kem") == "pq":
        _raise_mode(d, "pq")
        if d["status"] == "rekey":
            d["status"] = "pq"
    elif d["status"] == "rekey":
        d["status"] = "classical"
    s["metrics"]["rekeys"].append({"device": d["name"], "ms": ev.get("ms"), "kem": ev.get("kem")})


def _h_rekey_failed(s, ev):
    d = _device(s, ev.get("device"))
    if d and d["status"] == "rekey":
        d["status"] = "classical"
    if d and d["rekey"]:
        d["rekey"]["failed"] = True


def _find_jev_stream(s, stream_id, proposed=None):
    for name in s["device_order"]:
        d = s["devices"][name]
        st = d["streams"].get(str(stream_id))
        if st and st["status"] == "jev" and (proposed is None or st["proposed"] == proposed or st["type"] == proposed):
            return d, st
    return None, None


def _h_jev_start(s, ev):
    j = s["jev"]
    j["status"] = "labelling"
    d, st = _find_jev_stream(s, ev.get("stream"), ev.get("proposed"))
    key = (d["name"] if d else "?") + ":" + str(ev.get("stream"))
    j["jobs"][key] = {"device": d["name"] if d else None, "stream": ev.get("stream"), "proposed": ev.get("proposed"),
                      "status": "labelling", "t0": ev.get("t")}
    j["last"] = j["jobs"][key]


def _jev_finish(s, ev, status):
    j = s["jev"]
    job = None
    for k, v in j["jobs"].items():
        if v["stream"] == ev.get("stream") and v["status"] == "labelling":
            job = v
            break
    if job:
        job["status"] = status
        if isinstance(ev.get("t"), (int, float)) and isinstance(job.get("t0"), (int, float)):
            job["ms"] = ev["t"] - job["t0"]
        j["last"] = job
    if not any(v["status"] == "labelling" for v in j["jobs"].values()):
        j["status"] = "down" if status == "down" else "idle"
    return job


def _h_jev_done(s, ev):
    job = _jev_finish(s, ev, "labelled" if ev.get("result") == "ready" else "unusable")
    if ev.get("result") == "ready":
        s["jev"]["labelled"] += 1
        if job and job.get("proposed") and job["proposed"] not in s["jev"]["added"]:
            s["jev"]["added"].append(job["proposed"])


def _h_jev_down(s, ev):
    _jev_finish(s, ev, "down")
    s["jev"]["status"] = "down"


def _h_jev_bg_done(s, ev):
    if ev.get("result") == "ready":
        s["jev"]["labelled"] += 1
        s["jev"]["status"] = "idle"
        if ev.get("type") and ev["type"] not in s["jev"]["added"]:
            s["jev"]["added"].append(ev["type"])


def _h_alert(s, ev):
    s["alerts"] = (s["alerts"] + [{k: ev.get(k) for k in ("code", "sess", "stream", "type")}])[-8:]


def _h_link_opening(s, ev):
    v = _server(s, ev.get("server"))
    if v["links"][ev.get("link", "classical")] != "up":
        v["links"][ev.get("link", "classical")] = "opening"


def _h_link_up(s, ev):
    v = _server(s, ev.get("server"))
    v["links"][ev.get("link", "classical")] = "up"
    s["metrics"]["link_hs_ms"][ev.get("server") + "/" + ev.get("link", "")] = ev.get("hs_ms")


def _h_link_down(s, ev):
    v = _server(s, ev.get("server"))
    v["links"][ev.get("link", "classical")] = "down"


def _h_route(s, ev):
    d = _device(s, ev.get("device"))
    v = _server(s, ev.get("server"))
    link = ev.get("link", "classical")
    if ev.get("dir") == "up":
        d["up"] += 1
        v["rx"][link] = v["rx"].get(link, 0) + 1
        if d["first_up_t"] is None:
            d["first_up_t"] = s["t"]
    else:
        d["down"] += 1
        v["tx"][link] = v["tx"].get(link, 0) + 1
    v["links"][link] = "up"
    if ev.get("dir") == "up" and ev.get("hop") == "pq" and link == "classical":   # device data that needs PQ
        s["metrics"]["pq_on_classical"] += 1
    r = s["metrics"]["routes"].setdefault(d["name"], {"up": 0, "down": 0})
    r["up" if ev.get("dir") == "up" else "down"] += 1


def _h_timing(s, ev):
    s["metrics"]["timing"] = {k: ev.get(k) for k in ("ok", "wall_ms", "cpu_ms", "keccak_backend", "hw_calls", "sw_calls")}
    if ev.get("ok") and isinstance(ev.get("wall_ms"), (int, float)):      # single-session gateway: [TIMING] is the handshake time
        s["metrics"]["handshakes"].append({"peer": ev.get("peer"), "kem": "", "sig": "", "ms": ev["wall_ms"], "t": s["t"]})
    if ev.get("keccak_backend"):
        s["gateway"]["keccak_backend"] = "FPGA" if ev["keccak_backend"] == "FPGA" else "software"


def _h_hal_stats(s, ev):
    key = "%s/%s" % (ev.get("engine", "?"), ev.get("backend", "?"))
    s["metrics"]["hal"][key] = {k: ev.get(k) for k in ("engine", "backend", "calls", "bytes", "p50_us", "p95_us", "fallback", "t")}
    s["metrics"]["hal"][key]["t"] = s["t"]


HIST_MS = 60000          # sparkline window: the last 60 s of the run clock


def _h_traffic(s, ev):
    """[STATS] traffic: running totals per stream; the rate is the difference between two consecutive lines of the same
    stream and direction, over the time between them (the bridge's clock for the lines: they come once a second)."""
    m = s["metrics"]
    key = "%s/%s/%s" % (ev.get("sess"), ev.get("stream"), ev.get("dir"))
    prev = m["traffic"].get(key)
    rec = {k: ev.get(k) for k in ("sess", "stream", "type", "dir", "bytes", "records")}
    rec["t"] = s["t"]
    d = _dev_by_sess(s, ev.get("sess"))
    rec["device"] = d["name"] if d else None
    rec["rate"] = rec["rate_rec"] = None
    if prev and isinstance(prev.get("bytes"), int) and isinstance(rec["bytes"], int) and s["t"] > prev["t"]:
        dt = (s["t"] - prev["t"]) / 1000.0
        rec["rate"] = (rec["bytes"] - prev["bytes"]) / dt
        rec["rate_rec"] = (rec["records"] - prev["records"]) / dt if isinstance(rec["records"], int) and isinstance(prev.get("records"), int) else None
        h = m["traffic_hist"].setdefault(key, [])
        h.append([s["t"], rec["rate"], rec["rate_rec"]])
        while h and h[0][0] < s["t"] - HIST_MS:
            h.pop(0)
    elif prev:
        rec["rate"], rec["rate_rec"] = prev.get("rate"), prev.get("rate_rec")
    m["traffic"][key] = rec
    if rec["rate"] is not None:       # total over every stream and both directions, at this moment
        tot = sum(v["rate"] or 0 for v in m["traffic"].values())
        tot_rec = sum(v.get("rate_rec") or 0 for v in m["traffic"].values())
        th = m["total_hist"]
        th.append([s["t"], tot, tot_rec])
        while th and th[0][0] < s["t"] - HIST_MS:
            th.pop(0)


def _h_hs_time(s, ev):
    """[STATS] handshake: how long the gateway took for one device's handshake (gateway's own clock)."""
    if not isinstance(ev.get("wall_ms"), (int, float)):
        return
    rec = {"peer": ev.get("peer"), "kem": ev.get("kem"), "sig": ev.get("sig"), "ms": ev["wall_ms"], "t": s["t"]}
    s["metrics"]["handshakes"].append(rec)
    d = s["devices"].get(ev.get("peer"))
    if d:
        d["hs_ms"] = ev["wall_ms"]


def _h_sig_size(s, ev):
    """The peer's CertVerify signature size (64 B Ed25519, 3309 B ML-DSA-65), on its handshake or rekey."""
    if ev.get("rekey_of"):
        d = _device(s, ev["rekey_of"])
        if d and d["rekey"] is not None:
            d["rekey"]["sig_bytes"] = ev.get("bytes")
        return
    h = _hs_rec(s, ev)
    if h:
        h["sig_bytes"] = ev.get("bytes")


def _h_jev_label(s, ev):
    lab = {k: ev.get(k) for k in ("stream_type", "horizon", "reversibility", "aggregation", "tier", "rho", "mode", "cached")}
    s["jev"]["labels"] = (s["jev"].get("labels", []) + [lab])[-8:]
    for job in s["jev"]["jobs"].values():
        if job.get("proposed") == lab.get("stream_type"):
            job["label"] = lab


def _h_dev_open_undefined(s, ev):
    s["jev"].setdefault("declared", {})[ev.get("proposed")] = {"n_fields": ev.get("n_fields"), "device": ev.get("src")}


def _h_dropped(s, ev):
    s["metrics"]["dropped"] = s["metrics"].get("dropped", 0) + 1


def _h_end(s, ev):
    s["ended"] = True


_H = {
    "gw_start": _h_gw_start, "engine_start": _h_engine_start, "reload_ok": _h_reload_ok, "jev_config": _h_jev_config,
    "server_cfg": _h_server_cfg, "fpga": _h_fpga, "keccak_backend": _h_keccak_backend, "aes_backend": _h_aes_backend,
    "hs_bench": _h_hs_bench,
    "hs_begin": _h_hs_begin, "handshake_step": _h_handshake_step, "hs_offer": _h_hs_offer,
    "hs_recommend": _h_hs_recommend, "hs_locked": _h_hs_locked, "hs_peer": _h_hs_peer,
    "handshake_done": _h_handshake_done, "hs_refused": _h_hs_refused, "hs_failed": _h_hs_failed,
    "risk_refuse": _h_risk_refuse, "session_refused": _h_session_refused, "device_refused": _h_device_refused,
    "session_open": _h_session_open, "session_decision": _h_session_decision,
    "device_connected": _h_device_connected, "device_disconnected": _h_device_disconnected,
    "session_close": _h_session_close,
    "stream_open": _h_stream_open, "stream_pending": _h_stream_pending, "stream_refused": _h_stream_refused,
    "stream_close": _h_stream_close, "escalation_done": _h_escalation_done,
    "rekey_start": _h_rekey_start, "rekey_begin": _h_rekey_begin, "rekey_done": _h_rekey_done,
    "rekey_failed": _h_rekey_failed, "rekey_keys": _h_rekey_keys, "rekey_request": _h_rekey_request,
    "jev_start": _h_jev_start, "jev_done": _h_jev_done, "jev_down": _h_jev_down, "jev_bg_done": _h_jev_bg_done,
    "alert": _h_alert,
    "link_opening": _h_link_opening, "link_up": _h_link_up, "link_down": _h_link_down, "route": _h_route,
    "timing": _h_timing, "hal_stats": _h_hal_stats, "traffic": _h_traffic, "hs_time": _h_hs_time, "end": _h_end,
    "sig_size": _h_sig_size, "jev_label": _h_jev_label, "dev_open_undefined": _h_dev_open_undefined,
    "dropped": _h_dropped,
}
