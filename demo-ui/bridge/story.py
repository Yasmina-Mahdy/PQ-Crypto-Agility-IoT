"""Key moments, captions and spotlight choice, from events (brief section 6). Standard library only.

    st = Story(topology, scenario)
    st.feed(ev)                       # in order, once per event (live or replay); ev must already be applied to state
    st.view(i, state, events)         # what the page shows for position i

A key moment is where Play pauses (when "pause at key moments" is on) and what Next/Back jump between. A candidate
(hello, handshake done, first records, a stream decision, rekey start/done, JEV start, a refusal, the end) is a key
moment the first time its *variant* appears: e.g. the first Classical decision, the first PQ decision, the first
JEV-labelled decision. So a second device going through the same steps does not add moments. A scenario can set
"key_moments": "all" to make every candidate a key moment.
"""

PQ_KEM = "ML-KEM-768"
CL_KEM = "X25519"


def _tname(topo, t):
    return (topo.get("types") or {}).get(t) or (t or "").replace("-", " ")


def _dname(topo, cert):
    for d in topo.get("devices", []):
        if d.get("cert") == cert:
            return d.get("display") or cert
    for v in topo.get("servers", []):
        if v.get("cert") == cert:
            return v.get("display") or cert
    return cert or "a device"


def _drole(topo, cert):
    for d in topo.get("devices", []):
        if d.get("cert") == cert:
            return d.get("role", "")
    return ""


def _a(word):
    """Indefinite article: 'an ECG waveform', 'a heartbeat'."""
    w = (word or "").strip()
    return "an" if w[:1].lower() in "aeiou" or w[:2] in ("SpO",) else "a"


def fmt_rho(x):
    if x is None:
        return "—"
    try:
        x = float(x)
    except (TypeError, ValueError):
        return str(x)
    if x >= 10:
        return "%.1f" % x
    if x >= 0.1:
        return "%.2f" % x
    if x == 0:
        return "0"
    return "%.2g" % x


def fmt_years(L):
    try:
        L = float(L)
    except (TypeError, ValueError):
        return "—"
    days = L * 365.25
    if L >= 1:
        return "%g years" % round(L, 1)
    if days >= 1:
        return "about %d days" % round(days)
    return "under a day"


def fmt_pct(p):
    try:
        p = float(p) * 100
    except (TypeError, ValueError):
        return "—"
    if p >= 10:
        return "%d%%" % round(p)
    if p >= 0.1:
        return "%.1f%%" % p
    return "%.2g%%" % p


def fmt_ms(ms):
    ms = int(ms or 0) // 1000
    return "%02d:%02d" % (ms // 60, ms % 60)


def hw_used(s):
    """True / False when the run shows which backend did the crypto, None when it says nothing."""
    hal = list((s.get("metrics") or {}).get("hal", {}).values())
    g = s.get("gateway") or {}
    if any(h.get("backend") not in ("software", None) and (h.get("calls") or 0) > 0 for h in hal) or \
            g.get("aes_backend") in ("hardware", "axi-lite") or g.get("keccak_backend") == "FPGA":
        return True
    if hal or g.get("aes_backend") == "software":
        return False
    return None


def _crypto_word(s):
    used = hw_used(s)
    return "crypto hardware" if used else ("crypto API (software on this machine)" if used is False else "crypto engine")


REFUSE_KINDS = ("stream_refused", "session_refused", "risk_refuse", "hs_refused", "device_refused")


class Story:
    def __init__(self, topology=None, scenario=None):
        self.topo = topology or {}
        self.scn = scenario or {}
        self.all_keys = self.scn.get("key_moments") == "all"
        self.keys = []            # [{"i", "t", "kind", "label", "device"}]
        self.anchor = []          # anchor[i] = index of the spotlight event at position i (or -1)
        self.seen = set()
        self.first_up = set()     # devices whose first record was seen
        self.refused = set()
        self.chapters = []        # [{"title", "i"}]
        self.pending_chapters = list(self.scn.get("chapters", []))
        self.ev_kind = []         # kind per index (cheap lookups)
        self.sess_dev = {}        # session id -> device (from session_open)
        self.stream_dev = {}      # "stream:type" of a parked stream -> device (for jev_start, which names no session)
        self.last_dev = None      # the device of the newest session (single-session gateway lines name none)

    # ── incremental ──
    def feed(self, ev):
        i = len(self.anchor)
        k = ev.get("kind")
        self.ev_kind.append(k)
        if k == "session_open":
            self.sess_dev[str(ev.get("sess"))] = ev.get("device")
            self.last_dev = ev.get("device")
        if not ev.get("_device"):
            d = self._resolve(ev)
            if d:
                ev["_device"] = d
        if k == "stream_pending":
            self.stream_dev["%s:%s" % (ev.get("stream"), ev.get("type"))] = ev.get("_device")
        rel = self._spot_relevant(ev)
        self.anchor.append(i if rel else (self.anchor[-1] if self.anchor else -1))
        key = self._key_variant(ev)
        if key and (self.all_keys or key[0] not in self.seen):
            self.seen.add(key[0])
            self.keys.append({"i": i, "t": ev.get("t", 0), "kind": ev.get("kind"), "label": key[1],
                              "device": self._ev_device(ev)})
        for ch in list(self.pending_chapters):
            if ch.get("perf"):
                continue
            if self._match(ch.get("starts_at") or {}, ev):
                self.chapters.append({"title": ch["title"], "i": i})
                self.pending_chapters.remove(ch)

    @staticmethod
    def _match(rule, ev):
        return bool(rule) and all(str(ev.get(k)) == str(v) for k, v in rule.items())

    def _resolve(self, ev):
        """The device an event is about, from its own fields or what the story has seen so far."""
        d = ev.get("device") or ev.get("peer") or ev.get("rekey_of")
        if d:
            return d
        if ev.get("sess") is not None and str(ev.get("sess")) in self.sess_dev:
            return self.sess_dev[str(ev.get("sess"))]
        if ev.get("kind") in ("jev_start", "jev_done", "jev_down"):
            for key, dev in self.stream_dev.items():
                if key.startswith("%s:" % ev.get("stream")) and (not ev.get("proposed") or key.endswith(":" + ev["proposed"])):
                    return dev
        if ev.get("kind") in ("rekey_start", "rekey_request", "rekey_ack", "rekey_keys") and self.last_dev:
            return self.last_dev
        return None

    def _ev_device(self, ev):
        return ev.get("device") or ev.get("peer") or ev.get("rekey_of") or ev.get("_device")

    def _spot_relevant(self, ev):
        k = ev.get("kind")
        if k in ("hs_begin", "handshake_step", "hs_offer", "hs_recommend", "hs_locked", "hs_peer", "handshake_done",
                 "sig_size"):
            return not ev.get("server_link") and not (ev.get("peer") and self._is_server(ev.get("peer")))
        if k == "route":
            dev = ev.get("device")
            if ev.get("dir") == "up" and dev not in self.first_up:
                self.first_up.add(dev)
                return True
            return False
        return k in ("stream_open", "stream_pending", "jev_start", "jev_done", "jev_down", "jev_label",
                     "rekey_start", "rekey_begin", "rekey_ack", "rekey_keys", "rekey_done", "escalation_done",
                     "end", "perf") + REFUSE_KINDS

    def _is_server(self, name):
        return any(v.get("cert") == name for v in self.topo.get("servers", [])) or (name or "").startswith("server")

    def _key_variant(self, ev):
        """(variant, label) when ev is a key-moment candidate."""
        k = ev.get("kind")
        dev = _dname(self.topo, self._ev_device(ev))
        if k == "hs_offer" and ev.get("what") == "kem" and not ev.get("server_link") and not self._is_server(ev.get("peer")):
            return ("hello", "%s says hello" % dev)
        if k == "handshake_done" and not ev.get("server_link") and not self._is_server(ev.get("peer")):
            return ("hs_done", "%s: keys and identities" % dev)
        if k == "route" and ev.get("dir") == "up" and self.anchor and self.anchor[-1] == len(self.anchor) - 1:
            return ("records", "%s: first readings" % dev)
        if k == "stream_open":
            v = "decide:%s:%s" % (ev.get("mode"), "label" if ev.get("reason") == "label_ready" else "known")
            return (v, "%s → %s" % (_tname(self.topo, ev.get("type")), "PQ" if ev.get("mode") == "pq" else "Classical"))
        if k == "rekey_start" and ev.get("reason") != "wear":
            return ("rekey", "upgrading %s" % dev)
        if k == "escalation_done" and ev.get("ok") == 1:
            return ("rekey_done", "post-quantum")
        if k == "jev_start":
            return ("jev", "unknown type → JEV")
        if k == "jev_down":
            return ("jev_down", "JEV down")
        if k in REFUSE_KINDS:
            d = self._ev_device(ev) or ev.get("sess")
            if d in self.refused:
                return None
            self.refused.add(d)
            return ("refuse:%s" % d, "refused")
        if k == "end":
            return ("end", "performance")
        return None

    # ── view for position i ──
    def key_index(self, i):
        """Index in self.keys of the last key moment at or before i (-1 if none)."""
        j = -1
        for n, k in enumerate(self.keys):
            if k["i"] <= i:
                j = n
            else:
                break
        return j

    def chapter_list(self, n_events):
        """Chapters found so far, in order, plus the Performance chapter (always there, jumps to the end)."""
        title = next((c["title"] for c in self.scn.get("chapters", []) if c.get("perf")), "Performance")
        return sorted(self.chapters, key=lambda c: c["i"]) + [{"title": title, "i": max(0, n_events - 1), "perf": True}]

    def view(self, i, state, events, force_perf=False):
        a = self.anchor[i] if 0 <= i < len(self.anchor) else -1
        ev = events[a] if a >= 0 else {}
        if force_perf:
            ev = {"kind": "perf"}
        k = ev.get("kind", "")
        sp = self._spotlight(ev, state, events, a)
        return {
            "anchor": a,
            "caption": self._caption(ev, state),
            "spotlight": sp,
            "focus": sp.get("device"),
            "modules": self._modules(ev, state),
            "toast": self._toast(ev, state),
            "log": self._log_tail(events, i),
            "anchor_raw": ev.get("raw", ""),
        }

    # ── captions (Story mode: one plain sentence) ──
    def _caption(self, ev, s):
        T = self.topo
        k = ev.get("kind", "")
        dev = self._ev_device(ev)
        D = _dname(T, dev)
        role = _drole(T, dev)
        Dr = "%s, %s," % (D, role[0].lower() + role[1:]) if role else D
        if not k:
            return "Waiting for the first device to join the gateway."
        if ev.get("rekey_of"):
            return "The gateway upgrades the session on the fly to %s, without hanging up." % PQ_KEM
        if k in ("hs_begin", "handshake_step", "hs_offer", "hs_recommend", "hs_locked", "hs_peer", "sig_size"):
            h = (s["handshakes"].get(str(ev.get("hs"))) or {}) if ev.get("hs") is not None else {}
            step = h.get("step", 0)
            if step <= 1 or k == "hs_offer":
                offers = (h.get("offers") or {}).get("kem") or {}
                can = "Classical and post-quantum" if offers.get("pq") and offers.get("classical") else \
                    "Classical only" if offers.get("classical") else "its modes"
                return "%s joins the network. It says hello and lists what it can do: %s." % (Dr if dev else "A device", can)
            if step == 2:
                return "Before agreeing on anything, the gateway asks its risk engine which protection this session needs."
            if step <= 9:
                return "The two sides agree the mode and swap %s keys." % ("post-quantum" if h.get("locked", {}).get("kem") == "pq" else "small, fast Classical")
            return "Both sides prove who they are with certificates signed by the gateway’s CA."
        if k == "handshake_done":
            return "%s is connected: keys swapped and identities proved." % D
        if k == "route":
            return "The session is live. Every reading from %s is encrypted by the gateway’s %s." % (D, _crypto_word(s))
        if k == "stream_open":
            t = _tname(T, ev.get("type"))
            if ev.get("reason") == "label_ready":
                return "JEV’s description goes into the registry, and the same ρ rule decides: %s." % (
                    "post-quantum" if ev.get("mode") == "pq" else "Classical is enough")
            if ev.get("mode") == "pq":
                held = " The stream waits until the session is upgraded." if ev.get("action") == "escalate" else ""
                return "%s opens %s %s stream. That data stays sensitive for %s, so it needs post-quantum.%s" % (
                    D, _a(t), t, fmt_years(ev.get("L")), held)
            return "%s opens %s %s stream. It is low-risk (ρ %s), so Classical is enough." % (D, _a(t), t, fmt_rho(ev.get("rho")))
        if k == "stream_pending" or k == "jev_start":
            name = ev.get("proposed") or ev.get("type")
            return "%s sends a kind of data the gateway has never seen (%s). It holds the stream and asks JEV, our AI labeller, to describe it." % (
                D if dev else "A device", name)
        if k == "jev_label" or (k == "jev_done" and ev.get("result") == "ready"):
            return "JEV has described the new type. It goes into the registry and the risk engine decides."
        if k == "jev_done":
            return "JEV’s answer could not be used, so the stream is refused rather than guessed."
        if k == "jev_down":
            pol = ev.get("policy")
            return {"pq": "JEV is not answering, so the stream gets post-quantum for now and the job is queued.",
                    "hold": "JEV is not answering, so the stream is held, with no data, until JEV is back."}.get(
                pol, "JEV is not answering, so the stream is refused for now and the labelling job is queued.")
        if k in ("rekey_start", "rekey_begin", "rekey_ack", "rekey_keys"):
            return "The gateway upgrades the session on the fly to %s, without hanging up." % PQ_KEM
        if k == "rekey_done":
            return "New post-quantum keys are active on %s’s session." % D
        if k == "escalation_done":
            d = s["devices"].get(s["sessions"].get(str(ev.get("sess")), ""), {})
            lost = s["metrics"].get("dropped", 0)
            return "Done. Same connection for %s, now quantum-safe%s." % (
                _dname(T, d.get("name")), ", and not a single reading was lost" if lost == 0 else " (%d message(s) dropped)" % lost)
        if k in REFUSE_KINDS:
            d = self._refused_device(ev, s)
            dd = s["devices"].get(d) or {}
            if dd.get("device_pq") is False or ev.get("reason_code") == "peer_cannot_pq" or ev.get("code") == "GW_ERR_PEER_KEM_CAP":
                return "%s’s data needs post-quantum, but it can only do Classical. The gateway refuses it rather than weaken protection." % _dname(T, d)
            return "The gateway refuses %s (%s). It fails closed." % (_dname(T, d), (ev.get("reason_code") or ev.get("reason") or ev.get("code") or "risk engine").replace("_", " "))
        if k in ("end", "perf"):
            n_pq = sum(1 for d in s["devices"].values() if d["ever_pq"])
            n_ref = sum(1 for d in s["devices"].values() if d["status"] == "refused")
            parts = ["%d session%s quantum-safe" % (n_pq, "" if n_pq == 1 else "s")]
            if n_ref:
                parts.append("%d refused" % n_ref)
            return "%s. The gateway’s %s carried the work for every session at the same time." % (", ".join(parts).capitalize(), _crypto_word(s))
        return ""

    def _refused_device(self, ev, s):
        dev = self._ev_device(ev)
        if not dev and ev.get("sess") is not None:
            dev = s["sessions"].get(str(ev.get("sess")))
        return dev

    # ── spotlight ──
    def _spotlight(self, ev, s, events, a):
        T = self.topo
        k = ev.get("kind", "")
        dev = self._ev_device(ev)
        if ev.get("rekey_of"):
            d = s["devices"].get(ev["rekey_of"]) or {}
            return {"k": "rekey", "device": d.get("name"), "rekey": d.get("rekey"), "done": False}
        if k in ("hs_begin", "handshake_step", "hs_offer", "hs_recommend", "hs_locked", "hs_peer", "handshake_done", "sig_size"):
            h = s["handshakes"].get(str(ev.get("hs"))) or {}
            return {"k": "hs", "device": h.get("peer") or dev, "hs": h}
        if k == "stream_open":
            d = s["sessions"].get(str(ev.get("sess")))
            f = {x: ev.get(x) for x in ("type", "tier", "L", "p_q", "q", "rho", "mode", "action", "reason", "stream")}
            return {"k": "risk", "device": d, "ev": f, "registry": s["registry"]}
        if k in ("stream_pending", "jev_start", "jev_done", "jev_down", "jev_label"):
            j = s["jev"]
            job = j.get("last") or {}
            dev = job.get("device") or (s["sessions"].get(str(ev.get("sess"))) if ev.get("sess") is not None else None)
            decl = (j.get("declared") or {}).get(job.get("proposed") or ev.get("type") or "")
            return {"k": "jev", "device": dev, "job": job, "status": j["status"], "declared": decl,
                    "label": job.get("label") or ((j.get("labels") or [None])[-1] if k == "jev_label" else None)}
        if k in ("rekey_start", "rekey_begin", "rekey_ack", "rekey_keys", "rekey_done") or ev.get("rekey_of"):
            d = s["devices"].get(dev) if dev else None
            if not d:
                d = next((x for x in s["devices"].values() if x.get("rekey") and not x["rekey"].get("done")), None)
            return {"k": "rekey", "device": d["name"] if d else None, "rekey": (d or {}).get("rekey"),
                    "done": k == "rekey_done"}
        if k == "escalation_done":
            name = s["sessions"].get(str(ev.get("sess")))
            d = s["devices"].get(name) or {}
            srv_pq = [n for n in s["server_order"] if s["servers"][n]["links"].get("pq") == "up"]
            return {"k": "up", "device": name, "rekey_ms": d.get("rekey_ms"), "dropped": s["metrics"].get("dropped", 0),
                    "reconnects": 0, "servers_pq": srv_pq}
        if k == "route":
            return {"k": "crypto", "device": dev, "gateway": s["gateway"], "hal": s["metrics"]["hal"],
                    "reference": T.get("reference") or {}}
        if k in REFUSE_KINDS:
            d = self._refused_device(ev, s)
            dd = s["devices"].get(d) or {}
            st_type = ev.get("type") if ev.get("type") not in (None, "-") else (dd.get("refused") or {}).get("type")
            return {"k": "ref", "device": d, "type": st_type, "reason": ev.get("reason_code") or ev.get("reason") or ev.get("code"),
                    "device_pq": dd.get("device_pq"), "stage": (dd.get("refused") or {}).get("stage")}
        if k in ("end", "perf"):
            return {"k": "perf", "device": None, "metrics": s["metrics"], "gateway": s["gateway"],
                    "reference": T.get("reference") or {}}
        return {"k": "idle", "device": None}

    # ── gateway modules ──
    def _modules(self, ev, s):
        k = ev.get("kind", "")
        T = self.topo
        dev = _dname(T, self._ev_device(ev))
        m = {"sess": None, "risk": None, "hal": None, "aes": False, "kec": False, "sw": False}
        if ev.get("rekey_of"):
            m["sess"] = "live rekey to %s" % PQ_KEM
            m["kec"] = True
        elif k in ("hs_begin", "hs_offer", "handshake_step", "hs_peer", "hs_locked", "sig_size", "handshake_done"):
            h = s["handshakes"].get(str(ev.get("hs"))) or {}
            m["sess"] = "%s says hello" % dev if h.get("step", 0) <= 1 else ("keys + certificates" if not h.get("done") else "connected")
            if h.get("step") == 2:
                m["risk"] = "which mode for this session?"
            if (h.get("locked") or {}).get("kem") == "pq":
                m["kec"] = True
        elif k == "hs_recommend":
            m["risk"] = "starts %s" % ("PQ" if ev.get("kem") == "pq" else "Classical")
        elif k == "stream_open":
            m["risk"] = "%s: ρ %s → %s" % (_tname(T, ev.get("type")), fmt_rho(ev.get("rho")), "PQ" if ev.get("mode") == "pq" else "Classical")
            if ev.get("reason") == "label_ready":
                m["risk"] = "new type: ρ %s → %s" % (fmt_rho(ev.get("rho")), "PQ" if ev.get("mode") == "pq" else "Classical")
        elif k in ("stream_pending", "jev_start"):
            m["risk"] = "unknown type → asking JEV"
        elif k in ("jev_done", "jev_label", "jev_down"):
            m["risk"] = "registry updated" if k != "jev_down" else "JEV down → policy"
        elif k in ("rekey_start", "rekey_begin", "rekey_ack", "rekey_keys", "rekey_done") or ev.get("rekey_of"):
            m["sess"] = "live rekey to %s" % PQ_KEM
            m["kec"] = True
        elif k == "escalation_done":
            m["sess"] = "session now post-quantum"
            m["hal"] = "records under new keys"
            m["aes"] = True
        elif k == "route":
            m["hal"] = "records → crypto API"
            m["aes"] = True
        elif k in REFUSE_KINDS:
            m["sess"] = "refused: needs PQ, device can’t" if ev.get("reason_code") == "peer_cannot_pq" or ev.get("code") == "GW_ERR_PEER_KEM_CAP" else "refused"
            m["risk"] = "decision stands"
        elif k in ("end", "perf"):
            n = sum(1 for d in s["devices"].values() if d["status"] in ("classical", "pq", "rekey"))
            m["hal"] = "%d session%s sharing the %s" % (n, "" if n == 1 else "s", "accelerator" if hw_used(s) else "crypto API")
            m["aes"] = True
            m["kec"] = True
            m["sw"] = any((v.get("fallback") or 0) > 0 or v.get("backend") == "software" for v in s["metrics"]["hal"].values())
        return m

    def _toast(self, ev, s):
        k = ev.get("kind", "")
        T = self.topo
        if k == "escalation_done" and ev.get("ok") == 1:
            name = s["sessions"].get(str(ev.get("sess")))
            lost = s["metrics"].get("dropped", 0)
            return {"text": "%s upgraded to post-quantum · %d message%s lost" % (_dname(T, name), lost, "" if lost == 1 else "s"), "tone": "pq"}
        if k == "stream_open" and ev.get("reason") == "label_ready":
            name = s["sessions"].get(str(ev.get("sess")))
            return {"text": "%s · new data type learned → %s" % (_dname(T, name), "PQ" if ev.get("mode") == "pq" else "Classical"), "tone": "pq"}
        if k in REFUSE_KINDS:
            return {"text": "%s refused · never downgraded" % _dname(T, self._refused_device(ev, s)), "tone": "ref"}
        return None

    @staticmethod
    def _log_tail(events, i, n=4):
        out = []
        j = i
        while j >= 0 and len(out) < n:
            e = events[j]
            if e.get("kind") != "log" or not e.get("detail"):
                r = (e.get("raw") or "").strip()
                if r and e.get("kind") not in ("route",) or (e.get("kind") == "route" and not out):
                    out.append(r)
            j -= 1
        return list(reversed(out))
