"""Facts, not narration: one plain line per event, built only from the event's own fields. Standard library only.

    fact(ev, state, topo)   -> "ESP32-01 stream 3 ecg-waveform-stream: ρ=0.71 → PQ" (or None: not a key event)
    modules(ev, state)      -> which gateway modules the event touches, with the numbers it carried
    log_class(ev)           -> colour class of a raw log line: hs | risk | rekey | jev | refuse | error | stats | link | ""

Nothing here invents a value: a field the line did not carry is left out, never replaced.
"""

REFUSE_KINDS = ("stream_refused", "session_refused", "risk_refuse", "hs_refused", "device_refused")


def dname(topo, cert):
    for d in (topo or {}).get("devices", []):
        if d.get("cert") == cert:
            return d.get("display") or cert
    for v in (topo or {}).get("servers", []):
        if v.get("cert") == cert:
            return v.get("display") or cert
    return cert or "?"


def fmt_rho(x):
    if x is None:
        return None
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


def _mode(m):
    return {"pq": "PQ", "classical": "Classical"}.get(m, m or "?")


def _dev(ev, s):
    d = ev.get("device") or ev.get("_dev") or ev.get("peer") or ev.get("rekey_of")
    if not d and ev.get("sess") is not None:
        d = s["sessions"].get(str(ev.get("sess")))
    return d


def fact(ev, s, topo):
    """The one-line factual summary of a key event, or None."""
    k = ev.get("kind")
    d = _dev(ev, s)
    D = dname(topo, d) if d else None
    if k == "session_open":
        return "%s: session open, class %s, device PQ-capable: %s" % (D, ev.get("class", "?"), "yes" if ev.get("device_pq") else "no")
    if k == "stream_open":
        rho = fmt_rho(ev.get("rho"))
        out = "%s stream %s %s:" % (D or "?", ev.get("stream"), ev.get("type", "?"))
        if rho is not None:
            out += " ρ=%s" % rho
        out += " → %s" % _mode(ev.get("mode"))
        if ev.get("action") == "escalate":
            out += ", held for rekey"
        if ev.get("reason") == "label_ready":
            out += " (JEV label)"
        return out
    if k == "stream_pending":
        return "%s stream %s %s: undefined, parked for JEV" % (D or "?", ev.get("stream"), ev.get("type", "?"))
    if k == "stream_refused":
        return "%s stream %s %s: refused (%s)" % (D or "?", ev.get("stream"), ev.get("type") if ev.get("type") not in (None, "-") else "?",
                                                  ev.get("reason_code", "?"))
    if k == "stream_accept":
        return "%s stream %s %s: accepted on %s session" % (D or "?", ev.get("stream"), ev.get("type", "?"), _mode(ev.get("session_mode")))
    if k == "rekey_start":
        return "%s: rekey to PQ started (%s)" % (D or "?", ev.get("reason", "?"))
    if k == "rekey_done":
        return "%s: rekeyed to %s in %s ms" % (D, _mode(ev.get("kem")), ev.get("ms"))
    if k == "escalation_done":
        return "%s: escalation %s, session mode %s" % (D or "?", "done" if ev.get("ok") == 1 else "FAILED", _mode(ev.get("session_mode")))
    if k == "rekey_failed":
        return "%s: rekey FAILED" % (D or "?")
    if k == "jev_start":
        return "JEV: labelling '%s' (stream %s)" % (ev.get("proposed"), ev.get("stream"))
    if k == "jev_done":
        return "JEV: stream %s %s" % (ev.get("stream"), "labelled, registry updated" if ev.get("result") == "ready" else "label unusable")
    if k == "jev_down":
        return "JEV: not answering (stream %s, policy %s)" % (ev.get("stream"), ev.get("policy"))
    if k == "device_connected":
        return "%s connected: KEM=%s SIG=%s, %s device(s) online" % (D, _mode(ev.get("kem")), _mode(ev.get("sig")), ev.get("online"))
    if k == "device_disconnected":
        return "%s disconnected" % D
    if k == "hs_time":
        return "%s: handshake %.1f ms (%s)" % (dname(topo, ev.get("peer")), ev.get("wall_ms", 0), _mode(ev.get("kem")))
    if k == "hs_refused":
        return "%s: %s (needs %s, peer cannot)" % (D or "peer", ev.get("code"), _mode(ev.get("need_kem")))
    if k == "hs_failed":
        return "handshake failed%s" % (" (%s)" % ev["code"] if ev.get("code") else "")
    if k == "risk_refuse":
        return "%s refused: %s" % (D or "device", ev.get("reason"))
    if k in ("session_refused", "device_refused"):
        return "%s refused%s" % (D or "device", " (%s)" % ev["reason_code"] if ev.get("reason_code") else "")
    return None


def modules(ev, s, topo):
    """What each gateway module is doing, from the newest event (None = the event does not touch it)."""
    k = ev.get("kind", "")
    d = _dev(ev, s)
    D = dname(topo, d) if d else ""
    m = {"sess": None, "risk": None, "hal": None, "aes": False, "kec": False, "sw": False}
    if ev.get("rekey_of") or k in ("rekey_start", "rekey_begin", "rekey_ack", "rekey_keys", "rekey_request"):
        m["sess"] = "%s: rekey" % D if D else "rekey"
        m["kec"] = True
    elif k in ("hs_begin", "hs_offer", "handshake_step", "hs_peer", "hs_locked", "sig_size", "handshake_done"):
        m["sess"] = ("%s: handshake step %s" % (D, ev["step"])) if ev.get("step") and D else ("%s: handshake" % D if D else "handshake")
        if k == "hs_locked" and ev.get("mode") == "pq":
            m["kec"] = True
    elif k == "hs_recommend":
        m["risk"] = "recommends %s" % _mode(ev.get("kem"))
    elif k == "session_decision":
        m["risk"] = "%s: %s" % (D, _mode(ev.get("decided")))
    elif k == "stream_open":
        rho = fmt_rho(ev.get("rho"))
        m["risk"] = "%s %s: ρ=%s → %s" % (D, ev.get("type", ""), rho if rho is not None else "?", _mode(ev.get("mode")))
    elif k in ("stream_pending", "jev_start"):
        m["risk"] = "undefined type, asking JEV"
    elif k == "jev_done":
        m["risk"] = "registry updated" if ev.get("result") == "ready" else "label unusable"
    elif k == "jev_down":
        m["risk"] = "JEV down, policy %s" % ev.get("policy")
    elif k == "escalation_done":
        m["sess"] = "%s: session mode %s" % (D, _mode(ev.get("session_mode")))
    elif k == "route":
        up = ev.get("dir") == "up"
        m["hal"] = "%s %s %s" % (ev.get("device") if up else ev.get("server"), "→", ev.get("server") if up else ev.get("device"))
        m["aes"] = True
    elif k in REFUSE_KINDS:
        m["sess"] = "%s refused" % D if D else "refused"
        m["risk"] = ev.get("reason_code") or ev.get("reason") or ev.get("code") or None
    return m


_CLS = [
    (("stream_refused", "session_refused", "risk_refuse", "hs_refused", "device_refused", "device_hs_failed", "hs_failed"), "refuse"),
    (("rekey_failed", "jev_down", "dropped", "link_down"), "error"),
    (("rekey_start", "rekey_begin", "rekey_request", "rekey_ack", "rekey_keys", "rekey_done", "escalation_done"), "rekey"),
    (("jev_start", "jev_done", "jev_label", "jev_bg_done", "stream_pending", "jev_config"), "jev"),
    (("stream_open", "session_decision", "hs_recommend", "stream_accept", "dev_accept"), "risk"),
    (("hs_begin", "handshake_step", "hs_offer", "hs_proposed", "hs_locked", "hs_peer", "handshake_done", "sig_size",
      "session_open", "device_connected", "device_disconnected", "hs_time", "timing"), "hs"),
    (("hal_stats", "traffic"), "stats"),
    (("link_opening", "link_up", "route", "route_queued", "srv_rx"), "link"),
]


def log_class(ev):
    k = ev.get("kind", "log")
    for kinds, cls in _CLS:
        if k in kinds:
            return cls
    raw = (ev.get("raw") or "").lower()
    if k == "log" and any(w in raw for w in ("error", "failed", "fail:", "cannot", "refused", "no such file", "denied")):
        return "error"
    return ""
