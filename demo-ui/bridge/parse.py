"""Raw log line -> event dict (or None).

Pure functions, standard library only. One rule per line kind; every format is copied from the source and listed
with its file:line in demo-ui/docs/LOG_FORMATS.md. The parser never throws: a line it does not know becomes
{"kind": "log"} (shown only in Engineer mode), and a line that carries key material is dropped (None).

    parse_line(line, src="gateway") -> dict | None

The returned dict has "kind", the fields of that kind, "src" and "raw" (the line with secrets redacted). The caller
adds "t" (ms since run start).
"""
import re

__all__ = ["parse_line", "redact", "is_secret", "kv_fields"]

# ── safety: never forward key material, certificates' private data or the JEV URL ─────────────────────────────────
_SECRET = re.compile(r"\[HEX\]|secret key|private key|\.sk\b|shared secret|AES key|IV seed", re.I)
_URL = re.compile(r"(JEV_URL=)\S+?(?=[),\s]|$)|https?://\S+")


def is_secret(line):
    """True for lines that carry (or name) key bytes: [HEX] dumps of keys, shared secrets, nonces."""
    return bool(_SECRET.search(line))


def redact(line):
    """The line with URLs (the JEV endpoint has no authentication) replaced."""
    return _URL.sub(lambda m: (m.group(1) or "") + "[redacted]", line)


# ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────────
_KV = re.compile(r"(\w+)=(\S*)")


def _num(v):
    try:
        if re.fullmatch(r"-?\d+", v):
            return int(v)
        return float(v)
    except (ValueError, TypeError):
        return v


def kv_fields(text):
    """'a=1 b=x c=0.5' -> {'a': 1, 'b': 'x', 'c': 0.5}. A 'text=' field takes the rest of the line."""
    out = {}
    m = re.search(r"\btext=(.*)$", text)
    if m:
        out["text"] = m.group(1)
        text = text[: m.start()]
    for k, v in _KV.findall(text):
        out[k] = _num(v)
    return out


def _mode(s):
    s = (s or "").strip().lower()
    return "pq" if s in ("pq", "ml-kem-768", "kyber-768") else "classical" if s else ""


# ── rules: (compiled regex, builder(match) -> dict) ───────────────────────────────────────────────────────────────
# [RV2] risk-engine events: gateway.c:360 prints "  [RV2] %s"; the body is rv2_engine.c:52 "rv2 seq=%llu t=%.5f %s".
_RV2 = re.compile(r"\[RV2\] rv2 seq=(\d+) t=([\d.]+) ev=(\w+)\s*(.*)$")
_RV2_KIND = {"stream_open": "stream_open", "session_stream": "stream_open"}


def _rv2(m):
    ev = m.group(3)
    f = kv_fields(m.group(4))
    f["seq"] = int(m.group(1))
    f["days"] = float(m.group(2))
    f["ev"] = ev
    kind = _RV2_KIND.get(ev, ev)
    if ev == "session_stream":
        f["initial"] = True
    return dict(kind=kind, **f)


_RULES = [
    (_RV2, _rv2),

    # ── start-up ──
    # gateway.c:3230 (router) / :3366 (single session: layer 2, TCP server or client)
    (re.compile(r"║\s+GATEWAY\s+[–-]\s+(.+?)\s*║"),
     lambda m: dict(kind="gw_start", mode="router" if m.group(1).startswith("router") else "gateway", how=m.group(1))),
    # gateway.c:482 (URL redacted by redact())
    (re.compile(r"\[GW\]\s+JEV labelling on:"), lambda m: dict(kind="jev_config", on=True)),
    # gateway.c:484
    (re.compile(r"risk: JEV labelling is off"), lambda m: dict(kind="jev_config", on=False)),
    # gateway.c:3258 "server %s at %s:%d (connections opened when first needed%s)"
    (re.compile(r"\[ROUTER\] server (\S+) at \S+ \(connections opened"), lambda m: dict(kind="server_cfg", server=m.group(1))),
    # gateway.c:3265
    (re.compile(r"\[ROUTER\] listening for devices on"), lambda m: dict(kind="listening")),
    # gateway.c:3248
    (re.compile(r"\[ROUTER\] handshake crypto on this machine: classical ([\d.]+) ms, PQ ([\d.]+) ms"),
     lambda m: dict(kind="hs_bench", classical_ms=float(m.group(1)), pq_ms=float(m.group(2)))),
    # gateway.c:3111 "FPGA: %s loaded; records on %s; PQ handshakes' SHA-3 on %s"
    (re.compile(r"\[ROUTER\] FPGA: (.+?) loaded; records on (.+?); PQ handshakes' SHA-3 on (.+)$"),
     lambda m: dict(kind="fpga", design=m.group(1), records_on=m.group(2), keccak_on=m.group(3))),
    # gateway.c:3104
    (re.compile(r"\[ROUTER\] FPGA: records on (.+?); PQ handshakes' SHA-3 on the Keccak accelerator"),
     lambda m: dict(kind="fpga", design="combined", records_on=m.group(1), keccak_on="Keccak accelerator")),
    # gateway.c:2924-2926, 3117 and other "FPGA:" router lines
    (re.compile(r"\[ROUTER\] FPGA: (.*)$"), lambda m: dict(kind="fpga", text=m.group(1))),
    # hal_keccak.c:140 / :105 / :238 / :245
    (re.compile(r"hal_keccak: FPGA unavailable"), lambda m: dict(kind="keccak_backend", backend="software")),
    (re.compile(r"hal_keccak: FPGA available again"), lambda m: dict(kind="keccak_backend", backend="FPGA")),
    (re.compile(r"hal_keccak: FPGA (?:error .* falling back to software|disabled after)"),
     lambda m: dict(kind="keccak_backend", backend="software")),
    # hal.c:106/376, :230, :267/:269, :405
    (re.compile(r"hal: .*(?:AES-GCM design is not loaded|hardware backend failed)"),
     lambda m: dict(kind="aes_backend", backend="software")),
    (re.compile(r"hal: AES-GCM hardware is back"), lambda m: dict(kind="aes_backend", backend="hardware")),
    (re.compile(r"hal: DMA backend unavailable"), lambda m: dict(kind="aes_backend", backend="axi-lite")),
    # fpga_state.h:59 and the like
    (re.compile(r"^fpga_state: (.*)$"), lambda m: dict(kind="fpga", text=m.group(1))),

    # ── handshake (gateway side). Lines carry no peer name: the reducer attributes them (state.py). ──
    # gateway.c:1766
    (re.compile(r"\[GW\]\s+Session created at"), lambda m: dict(kind="hs_begin")),
    # gateway.c:353 "  GATEWAY  Step %-3d : %s"
    (re.compile(r"^\s*GATEWAY\s+Step (\d+)\s*: (.*?)\s*(?:\[(.*?)\])?\s*(?:\(.*\))?\s*$"),
     lambda m: dict(kind="handshake_step", step=int(m.group(1)), name=m.group(2).strip(), dir=m.group(3) or "")),
    # gateway.c:687 / :690
    (re.compile(r"^\s+supported (KEM|SIG) :(.*)$"),
     lambda m: dict(kind="hs_offer", what=m.group(1).lower(), classical="Classical" in m.group(2), pq="PQ" in m.group(2))),
    # gateway.c:790 "[GW]  Risk engine recommends KEM=%s  (%s)" ; gateway.c:1612 (no reason)
    (re.compile(r"\[GW\]\s+Risk engine recommends KEM=(\w+)(?:\s+\((.*)\))?"),
     lambda m: dict(kind="hs_recommend", kem=_mode(m.group(1)), why=m.group(2) or "")),
    # gateway.c:829 / :855-856
    (re.compile(r"^\s+proposed (KEM|SIG) : (\w+)"), lambda m: dict(kind="hs_proposed", what=m.group(1).lower(), mode=_mode(m.group(2)))),
    (re.compile(r"^\s+locked (KEM|SIG) : (\w+)"), lambda m: dict(kind="hs_locked", what=m.group(1).lower(), mode=_mode(m.group(2)))),
    # trust_verify.c:232 / :226
    (re.compile(r"3\. subject\s+: ✓ CN=(\S+) — the peer we expect"), lambda m: dict(kind="hs_peer", peer=m.group(1))),
    (re.compile(r"3\. subject\s+: ✗ CN=(\S+), expected CN=(\S+)"), lambda m: dict(kind="hs_peer_bad", peer=m.group(1), expected=m.group(2))),
    # gateway.c:1783
    (re.compile(r"HANDSHAKE COMPLETE"), lambda m: dict(kind="handshake_done")),
    # CertVerify box (gateway.c, "checking the peer's proof"): "    │  signature      : %zu bytes received"
    (re.compile(r"│  signature\s+: (\d+) bytes received"), lambda m: dict(kind="sig_size", bytes=int(m.group(1)))),
    # gateway.c:722 (stderr) "%s: peer %s (%s) cannot satisfy the required mode — recommended KEM=%s SIG=%s, peer offers ..."
    (re.compile(r"(GW_ERR_\w+): peer (\S+) \((.*?)\) cannot satisfy the required mode — recommended KEM=(\w+) SIG=(\w+), "
                r"peer offers KEM caps (0x[0-9a-f]+) SIG caps (0x[0-9a-f]+)"),
     lambda m: dict(kind="hs_refused", code=m.group(1), need_kem=_mode(m.group(4)), need_sig=_mode(m.group(5)),
                    peer_kem_caps=int(m.group(6), 16), peer_sig_caps=int(m.group(7), 16))),
    # gateway.c:1841 / :1844
    (re.compile(r"Handshake failed \((\w+)\)"), lambda m: dict(kind="hs_failed", code=m.group(1))),
    (re.compile(r"Handshake failed – closing"), lambda m: dict(kind="hs_failed", code="")),
    # gateway.c:576, :547, :588, :1349, :765
    (re.compile(r"risk: this peer cannot do PQ but may send data that needs it"),
     lambda m: dict(kind="risk_refuse", reason="peer_cannot_pq")),
    (re.compile(r"risk: manifest of '(\S+)' rejected \((\w+)\)"), lambda m: dict(kind="risk_refuse", device=m.group(1), reason=m.group(2))),
    (re.compile(r"risk: manifest is for '(\S+)' but the certificate proved '(\S+)'"),
     lambda m: dict(kind="risk_refuse", device=m.group(2), reason="manifest_mismatch", claimed=m.group(1))),
    (re.compile(r"risk: no usable manifest for '(\S+)'"), lambda m: dict(kind="risk_refuse", device=m.group(1), reason="no_manifest")),
    # gateway.c:1361 "[GW]  Risk decision for %s: %s (session runs KEM=%s)"
    (re.compile(r"\[GW\]\s+Risk decision for (\S+): (\w+) \(session runs KEM=(\w+)\)"),
     lambda m: dict(kind="session_decision", device=m.group(1), decided=_mode(m.group(2)), kem=_mode(m.group(3)))),
    # [TIMING] gateway.c:1828 / :1834 (classic gateway, not router mode)
    (re.compile(r"\[TIMING\] handshake (\w+): wall=([\d.]+) ms\s+gateway-cpu=([\d.]+) ms\s+keccak backend=(\S+)"
                r"(?: hw_calls=(\d+) hw_fail=(\d+) sw_calls=(\d+))?"),
     lambda m: dict(kind="timing", ok=m.group(1) == "ok", wall_ms=float(m.group(2)), cpu_ms=float(m.group(3)),
                    keccak_backend=m.group(4), hw_calls=int(m.group(5) or 0), hw_fail=int(m.group(6) or 0),
                    sw_calls=int(m.group(7) or 0))),

    # ── router: devices ──
    # gateway.c:2428 "device %s connected from %s (%s) -- KEM=%s SIG=%s -- %d device(s) online"
    (re.compile(r"\[ROUTER\] device (\S+) connected from .*? -- KEM=(\w+) SIG=(\w+) -- (\d+) device"),
     lambda m: dict(kind="device_connected", device=m.group(1), kem=_mode(m.group(2)), sig=_mode(m.group(3)), online=int(m.group(4)))),
    # gateway.c:2440
    (re.compile(r"\[ROUTER\] device (\S+) disconnected"), lambda m: dict(kind="device_disconnected", device=m.group(1))),
    # gateway.c:2397
    (re.compile(r"\[ROUTER\] (\S+): refused by the risk engine"), lambda m: dict(kind="device_refused", device=m.group(1))),
    # gateway.c:2387
    (re.compile(r"\[ROUTER\] (.+?) (did not answer / handshake failed|.*handshake failed.*)$"),
     lambda m: dict(kind="device_hs_failed", where=m.group(1))),

    # ── rekey / escalation ──
    # gateway.c:2604 / :1320 / :1525
    (re.compile(r"\[ROUTER\] (\S+): a stream needs PQ -- escalating"), lambda m: dict(kind="rekey_start", device=m.group(1), reason="stream")),
    (re.compile(r"\[GW\]\s+risk: (?:a stream|.*) needs PQ — escalating"), lambda m: dict(kind="rekey_start", device="", reason="stream")),
    # gateway.c:2873
    (re.compile(r"\[ROUTER\] risk engine: device (\S+) now needs PQ"), lambda m: dict(kind="rekey_start", device=m.group(1), reason="policy")),
    # gateway.c:2596
    (re.compile(r"\[ROUTER\] (\S+): key wear limit reached -- rekeying"), lambda m: dict(kind="rekey_start", device=m.group(1), reason="wear")),
    # gateway.c:2638 "%s: rekeying (KEM %s -> %s, SIG %s -> %s)"
    (re.compile(r"\[ROUTER\] (\S+): rekeying \(KEM (\w+) -> (\w+), SIG (\w+) -> (\w+)\)"),
     lambda m: dict(kind="rekey_begin", device=m.group(1), kem_from=_mode(m.group(2)), kem=_mode(m.group(3)),
                    sig_from=_mode(m.group(4)), sig=_mode(m.group(5)))),
    # gateway.c:1282 "│  Rekey request sent → KEM=%s, SIG=%s"
    (re.compile(r"Rekey request sent → KEM=(\w+), SIG=(\w+)"), lambda m: dict(kind="rekey_request", kem=_mode(m.group(1)), sig=_mode(m.group(2)))),
    # gateway.c:1289
    (re.compile(r"\[GW\]\s+Rekey acknowledged by server"), lambda m: dict(kind="rekey_ack")),
    # gateway.c:1309
    (re.compile(r"\[GW\]\s+New session keys active"), lambda m: dict(kind="rekey_keys")),
    # gateway.c:2657 "%s: rekeyed in %llu ms -- KEM=%s SIG=%s, new keys active"
    (re.compile(r"\[ROUTER\] (\S+): rekeyed in (\d+) ms -- KEM=(\w+) SIG=(\w+)"),
     lambda m: dict(kind="rekey_done", device=m.group(1), ms=int(m.group(2)), kem=_mode(m.group(3)), sig=_mode(m.group(4)))),
    # gateway.c:2650 / :2607
    (re.compile(r"\[ROUTER\] (\S+): (?:rekey FAILED|escalation failed)"), lambda m: dict(kind="rekey_failed", device=m.group(1))),
    # gateway.c:2634
    (re.compile(r"\[ROUTER\] (\S+): cannot rekey to KEM (\w+)"), lambda m: dict(kind="rekey_failed", device=m.group(1), reason="not_offered")),

    # ── JEV ──
    # gateway.c:1438 "stream %u (\"undefined\", proposed '%s') -> JEV for labelling%s"
    (re.compile(r"\[GW\]\s+stream (\d+) \(\"undefined\", proposed '(.*?)'\) -> JEV for labelling( \(retry\))?"),
     lambda m: dict(kind="jev_start", stream=int(m.group(1)), proposed=m.group(2), retry=bool(m.group(3)))),
    # gateway.c:1420-1423
    (re.compile(r"\[GW\]\s+stream (\d+): labelled, registry updated"), lambda m: dict(kind="jev_done", stream=int(m.group(1)), result="ready")),
    (re.compile(r"\[GW\]\s+stream (\d+): JEV unavailable — stream held"), lambda m: dict(kind="jev_down", stream=int(m.group(1)), policy="hold")),
    (re.compile(r"\[GW\]\s+stream (\d+): label unusable"), lambda m: dict(kind="jev_done", stream=int(m.group(1)), result="unusable")),
    # gateway.c:1413 / :1416
    (re.compile(r"\[GW\]\s+stream (\d+): JEV down — PQ for now"), lambda m: dict(kind="jev_down", stream=int(m.group(1)), policy="pq")),
    (re.compile(r"\[GW\]\s+stream (\d+): JEV down — stream refused"), lambda m: dict(kind="jev_down", stream=int(m.group(1)), policy="queue")),
    # gateway.c:1453 / :1458
    (re.compile(r"\[GW\]\s+queued job '(.*?)': JEV is back"), lambda m: dict(kind="jev_bg_done", type=m.group(1), result="ready")),
    (re.compile(r"\[GW\]\s+queued job '(.*?)': label unusable"), lambda m: dict(kind="jev_bg_done", type=m.group(1), result="unusable")),

    # ── router: server links ──
    # gateway.c:2262 "opening the %s connection to %s (%s:%d)"
    (re.compile(r"\[ROUTER\] opening the (PQ|classical) connection to (\S+)"),
     lambda m: dict(kind="link_opening", server=m.group(2), link=_mode(m.group(1)))),
    # gateway.c:2323 / :2326 / :2329
    (re.compile(r"\[ROUTER\] (\S+) (PQ|classical) connection up(?: again)? \(handshake (\d+) ms\)"),
     lambda m: dict(kind="link_up", server=m.group(1), link=_mode(m.group(2)), hs_ms=int(m.group(3)))),
    # gateway.c:2344
    (re.compile(r"\[ROUTER\] (\S+) (PQ|classical) connection lost"), lambda m: dict(kind="link_down", server=m.group(1), link=_mode(m.group(2)), why="lost")),
    # gateway.c:2737 "%s %s connection idle %.1f s >= timeout %.1f s -- closing"
    (re.compile(r"\[ROUTER\] (\S+) (PQ|classical) connection idle [\d.]+ s >= timeout"),
     lambda m: dict(kind="link_down", server=m.group(1), link=_mode(m.group(2)), why="idle")),
    # gateway.c:2246
    (re.compile(r"\[ROUTER\] (\S+) (PQ|classical) connection: (.*?) -- retry"),
     lambda m: dict(kind="link_down", server=m.group(1), link=_mode(m.group(2)), why=m.group(3))),
    # gateway.c:2209 "%s -> %s over the PQ connection (device hop %s%s)" ; :2217
    (re.compile(r"\[ROUTER\] (\S+) -> (\S+) over the (PQ|classical) connection \(device hop (\w+)(; upgraded to PQ)?\)"),
     lambda m: dict(kind="route", dir="up", device=m.group(1), server=m.group(2), link=_mode(m.group(3)), hop=_mode(m.group(4)),
                    upgraded=bool(m.group(5)))),
    # gateway.c:2213 / :2220
    (re.compile(r"\[ROUTER\] (\S+) -> (\S+): (PQ connection not up|queued while the classical)"),
     lambda m: dict(kind="route_queued", dir="up", device=m.group(1), server=m.group(2),
                    link="pq" if m.group(3).startswith("PQ") else "classical")),
    # gateway.c:2527 "%s -> %s (arrived on the %s connection; device hop %s)"
    (re.compile(r"\[ROUTER\] (\S+) -> (\S+) \(arrived on the (PQ|classical) connection; device hop (\w+)\)"),
     lambda m: dict(kind="route", dir="down", server=m.group(1), device=m.group(2), link=_mode(m.group(3)), hop=_mode(m.group(4)))),

    # ── section 7 instrumentation (PQ_STATS=1) ──
    # "[STATS] hal engine=aes backend=dma calls=N bytes=N p50_us=X p95_us=X fallback=N"
    (re.compile(r"\[STATS\] hal (.*)$"), lambda m: dict(kind="hal_stats", **kv_fields(m.group(1)))),
    # "[STATS] traffic sess=S stream=I type=T dir=rx bytes=N records=N"
    (re.compile(r"\[STATS\] traffic (.*)$"), lambda m: dict(kind="traffic", **kv_fields(m.group(1)))),
    # "[STATS] handshake peer=NAME kem=pq|classical sig=pq|classical wall_ms=X" (gateway.c, router device sessions)
    (re.compile(r"\[STATS\] handshake (.*)$"), lambda m: dict(kind="hs_time", **kv_fields(m.group(1)))),

    # ── JEV work dir (label-N.log, written by tools/risk_v2/jev/enroll_type.py): JEV's answer as one JSON line ──
    (re.compile(r'^\{"stream_type":'), lambda m: dict(kind="jev_label")),

    # ── router: drops (gateway.c:2002, :2047, :2082, :2499, :2523, :2577, :2715) ──
    (re.compile(r"\[ROUTER\] .*(?:-- dropped|were dropped)"), lambda m: dict(kind="dropped")),

    # ── device side (server.c in its --l2 device role, device_pc) ──
    # server.c:630 "  [SRV] → STREAM_OPEN id=%u type=undefined (proposed '%s', %zu field(s), declaration attached)"
    (re.compile(r"STREAM_OPEN id=(\d+) type=undefined \(proposed '(.*?)', (\d+) field\(s\)"),
     lambda m: dict(kind="dev_open_undefined", stream=int(m.group(1)), proposed=m.group(2), n_fields=int(m.group(3)))),

    # server.c "  [SRV] ←  STREAM_ACCEPT id=%u (%llu ms after OPEN)": the device's own measure of open -> accept
    (re.compile(r"STREAM_ACCEPT id=(\d+) \((\d+) ms after OPEN\)"),
     lambda m: dict(kind="dev_accept", stream=int(m.group(1)), ms=int(m.group(2)))),

    # ── server side (server.c) ──
    # server.c:1348 "<- from %s (device hop %s; via gateway %s, %s connection): %.*s"
    (re.compile(r"<- from (\S+) \(device hop (\w+); via gateway (\S+), (PQ|classical) connection\)"),
     lambda m: dict(kind="srv_rx", device=m.group(1), hop=_mode(m.group(2)), gateway=m.group(3), link=_mode(m.group(4)))),
]

# Lines that are only decoration: box rules, separators, blank.
_DECOR = re.compile(r"^\s*$|^\s*[═╔╚║─]+\s*$|^\s*[╔╚][═]+[╗╝]\s*$")
_DETAIL = re.compile(r"^\s*[│┌└├]|^\s{4,}\S|^\s*[→←]")


def _json_fields(line):
    import json
    try:
        obj = json.loads(line)
    except ValueError:
        return {}
    keep = ("stream_type", "horizon", "reversibility", "aggregation", "tier", "rho", "mode", "cached")
    return {k: obj.get(k) for k in keep if k in obj}


# Kinds a source other than the gateway may produce (its own view: receipts, declarations, JEV's answer).
OTHER_SRC_KINDS = {"srv_rx", "dev_open_undefined", "jev_label", "dev_accept"}


def parse_line(line, src="gateway"):
    """One raw line -> event dict, or None for blank/decoration lines and lines that carry key material."""
    try:
        line = line.rstrip("\r\n")
        if _DECOR.match(line):
            return None
        if is_secret(line):
            return None
        safe = redact(line)
        for rx, build in _RULES:
            m = rx.search(line)
            if m:
                ev = build(m)
                if src != "gateway" and ev["kind"] not in OTHER_SRC_KINDS:
                    # a server or device prints the same handshake / [STATS] / hal lines about ITS side: never mix them
                    # into the gateway's state
                    ev = {"kind": "log", "detail": True, "src": src, "raw": safe}
                    return ev
                if ev.get("kind") == "jev_label":
                    ev.update(_json_fields(line))
                ev["src"] = src
                ev["raw"] = safe
                return ev
        ev = {"kind": "log", "src": src, "raw": safe}
        if _DETAIL.match(line):
            ev["detail"] = True   # boxed / indented detail of a step: kept, but not in the Engineer log tail
        return ev
    except Exception:  # never throw on a bad line
        return {"kind": "log", "src": src, "raw": redact(str(line))[:500]}
