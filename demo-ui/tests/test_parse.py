"""parse.py: every line format in docs/LOG_FORMATS.md, garbage lines, and the safety rules."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bridge.parse import parse_line, redact, is_secret  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def P(line, src="gateway"):
    return parse_line(line, src)


class Formats(unittest.TestCase):
    def k(self, line, kind, **fields):
        ev = P(line)
        self.assertIsNotNone(ev, line)
        self.assertEqual(ev["kind"], kind, line)
        for f, v in fields.items():
            self.assertEqual(ev.get(f), v, "%s: %s" % (line, f))
        return ev

    # [RV2]
    def test_rv2_stream_open(self):
        ev = self.k("  [RV2] rv2 seq=13 t=20779.65367 ev=stream_open sess=2 stream=2 type=ecg-waveform-stream tier=high L=50 "
                    "f_now=0.000835407 f_nowL=0.9855 p_q=0.985488 q=0.05 rho=19.7098 mode=pq action=escalate reason=stream_open "
                    "policy=2026-10-30-literature-fit registry=2026-10-29-proposed entry_v=1",
                    "stream_open", sess=2, stream=2, type="ecg-waveform-stream", tier="high", L=50, mode="pq", action="escalate")
        self.assertAlmostEqual(ev["rho"], 19.7098)
        self.assertAlmostEqual(ev["p_q"], 0.985488)
        self.assertEqual(ev["seq"], 13)

    def test_rv2_session_stream_is_stream_open(self):
        self.k("  [RV2] rv2 seq=4 t=1.0 ev=session_stream sess=1 stream=1 type=device-heartbeat tier=moderate L=0.02 "
               "f_now=0.1 f_nowL=0.1 p_q=0.0002 q=0.2 rho=0.001 mode=classical action=none reason=session_open policy=p registry=r entry_v=1",
               "stream_open", initial=True, mode="classical")

    def test_rv2_other_events(self):
        self.k("  [RV2] rv2 seq=3 t=1 ev=session_open sess=1 device=device-03 class=bedside-monitor device_pq=1 upstream_pq=1",
               "session_open", sess=1, device="device-03", device_pq=1)
        self.k("  [RV2] rv2 seq=5 t=1 ev=stream_pending sess=1 stream=2 type=oxygen-saturation-trend", "stream_pending", stream=2)
        self.k("  [RV2] rv2 seq=9 t=1 ev=stream_refused sess=3 stream=1 type=infusion-pump-status reason_code=peer_cannot_pq",
               "stream_refused", sess=3, reason_code="peer_cannot_pq")
        self.k("  [RV2] rv2 seq=19 t=1 ev=escalation_done sess=2 ok=1 trigger=2 session_mode=pq", "escalation_done", ok=1, session_mode="pq")
        self.k("  [RV2] rv2 seq=2 t=1 ev=session_refused device=device-09 reason_code=manifest_expired", "session_refused", device="device-09")
        self.k("  [RV2] rv2 seq=6 t=1 ev=stream_close sess=1 stream=1 type=x pending=1", "stream_close", pending=1)
        self.k("  [RV2] rv2 seq=7 t=1 ev=session_close sess=1", "session_close", sess=1)
        self.k("  [RV2] rv2 seq=1 t=1 ev=policy_warning text=the arrival curve's last point F=0.98 is below x", "policy_warning",
               text="the arrival curve's last point F=0.98 is below x")

    # handshake
    def test_handshake_lines(self):
        self.k("  GATEWAY  Step 1   : Receive GatewayHello  [Server → Gateway]", "handshake_step", step=1,
               name="Receive GatewayHello", dir="Server → Gateway")
        self.k("  GATEWAY  Step 12  : Send own certificate  [Gateway → Server]  (baked-in, CA-issued)", "handshake_step", step=12)
        self.k("    supported KEM :  Classical (X25519)  PQ (Kyber-768)", "hs_offer", what="kem", classical=True, pq=True)
        self.k("    supported KEM :  Classical (X25519)", "hs_offer", what="kem", classical=True, pq=False)
        self.k("  [GW]  Risk engine recommends KEM=Classical  (stream-layer peer: starts Classical, each stream is decided when it opens)",
               "hs_recommend", kem="classical")
        self.k("    locked KEM : PQ", "hs_locked", what="kem", mode="pq")
        self.k("    │  3. subject    : ✓ CN=device-03 — the peer we expect", "hs_peer", peer="device-03")
        self.k("  ║   HANDSHAKE COMPLETE ✓               ║", "handshake_done")
        self.k("  [GW]  Session created at 2026-11-22 17:41:17", "hs_begin")
        self.k("    │  signature      : 3309 bytes received", "sig_size", bytes=3309)
        self.k("║   GATEWAY  –  router                 ║", "gw_start", mode="router")
        self.k("║   GATEWAY  –  layer 2 (accepts)      ║", "gw_start", mode="gateway")

    def test_refusals(self):
        self.k("  [GW ERROR]  GW_ERR_PEER_KEM_CAP: peer server-x (unix:a) cannot satisfy the required mode — recommended KEM=PQ SIG=PQ, "
               "peer offers KEM caps 0x01 SIG caps 0x01 — rejecting the session", "hs_refused", code="GW_ERR_PEER_KEM_CAP",
               need_kem="pq", peer_kem_caps=1)
        self.k("  [GW ERROR]  Handshake failed (GW_ERR_PEER_KEM_CAP) – closing", "hs_failed", code="GW_ERR_PEER_KEM_CAP")
        self.k("  [GW ERROR]  risk: manifest is for 'device-someone-else' but the certificate proved 'Client-Node-01' — refusing",
               "risk_refuse", device="Client-Node-01", claimed="device-someone-else", reason="manifest_mismatch")
        self.k("  [ROUTER] device-03: refused by the risk engine (see above)", "device_refused", device="device-03")

    def test_timing(self):
        self.k("  [TIMING] handshake ok: wall=12.4 ms  gateway-cpu=9.0 ms  keccak backend=FPGA hw_calls=120 hw_fail=0 sw_calls=3",
               "timing", ok=True, wall_ms=12.4, keccak_backend="FPGA", hw_calls=120, sw_calls=3)
        self.k("  [TIMING] handshake ok: wall=2.2 ms  gateway-cpu=1.2 ms  keccak backend=liboqs-software", "timing", keccak_backend="liboqs-software")

    # router
    def test_router(self):
        self.k("  [ROUTER] device device-03 connected from unix:x (it contacted us) -- KEM=classical SIG=classical -- 1 device(s) online",
               "device_connected", device="device-03", kem="classical", online=1)
        self.k("  [ROUTER] device device-02 disconnected", "device_disconnected", device="device-02")
        self.k("  [ROUTER] device-02: a stream needs PQ -- escalating this device hop", "rekey_start", device="device-02", reason="stream")
        self.k("  [ROUTER] device-02: rekeying (KEM classical -> PQ, SIG classical -> classical)", "rekey_begin",
               device="device-02", kem_from="classical", kem="pq")
        self.k("  [ROUTER] device-04: rekeyed in 6 ms -- KEM=PQ SIG=classical, new keys active", "rekey_done", device="device-04", ms=6, kem="pq")
        self.k("  [ROUTER] opening the PQ connection to server-a (127.0.0.1:19980)", "link_opening", server="server-a", link="pq")
        self.k("  [ROUTER] server-a PQ connection up (handshake 3 ms) -- idle timeout 30.0 s (30.0 s x 1.00 handshake-cost ratio)",
               "link_up", server="server-a", link="pq", hs_ms=3)
        self.k("  [ROUTER] server-a classical connection up again (handshake 4 ms) -- idle timeout 30.0 s", "link_up", link="classical")
        self.k("  [ROUTER] server-a classical connection idle 30.0 s >= timeout 30.0 s -- closing (idle timeout)", "link_down", why="idle")
        self.k("  [ROUTER] server-b PQ connection lost", "link_down", server="server-b", link="pq")
        self.k("  [ROUTER] device-01 -> server-a over the PQ connection (device hop classical; upgraded to PQ)", "route",
               dir="up", device="device-01", server="server-a", link="pq", hop="classical", upgraded=True)
        self.k("  [ROUTER] device-02 -> server-a over the classical connection (device hop classical)", "route", link="classical")
        self.k("  [ROUTER] server-a -> device-04 (arrived on the classical connection; device hop PQ)", "route",
               dir="down", server="server-a", device="device-04", hop="pq")
        self.k("  [ROUTER] device-02 -> server-a: PQ connection not up -- queued while it opens (PQ data never goes over classical)",
               "route_queued", link="pq")
        self.k("  [ROUTER] server server-a at 127.0.0.1:19980 (connections opened when first needed)", "server_cfg", server="server-a")
        self.k("  [ROUTER] a message for device-09 waited 30 s -- dropped, sender told", "dropped")

    # JEV
    def test_jev(self):
        self.k("  [GW]  stream 2 (\"undefined\", proposed 'oxygen-saturation-trend') -> JEV for labelling", "jev_start",
               stream=2, proposed="oxygen-saturation-trend", retry=False)
        self.k("  [GW]  stream 2 (\"undefined\", proposed 'x') -> JEV for labelling (retry)", "jev_start", retry=True)
        self.k("  [GW]  stream 2: labelled, registry updated — rho decides", "jev_done", stream=2, result="ready")
        self.k("  [GW]  stream 2: label unusable — stream refused", "jev_done", result="unusable")
        self.k("  [GW]  stream 1: JEV down — stream refused, labelling job queued", "jev_down", policy="queue")
        self.k("  [GW]  stream 1: JEV down — PQ for now (PQ-required until JEV is back), labelling job queued", "jev_down", policy="pq")
        self.k("  [GW]  stream 1: JEV unavailable — stream held, request queued for a retry", "jev_down", policy="hold")
        self.k("  [GW]  queued job 'infusion-dose-trend': JEV is back — labelled, registry updated (the next OPEN is decided by rho)",
               "jev_bg_done", type="infusion-dose-trend", result="ready")
        ev = self.k('{"stream_type": "oxygen-saturation-trend", "horizon": "permanent", "reversibility": "irreversible", '
                    '"tier": "high", "rho": 19.7, "mode": "pq"}', "jev_label", tier="high", horizon="permanent")
        self.assertEqual(ev["stream_type"], "oxygen-saturation-trend")

    # hardware
    def test_hardware(self):
        self.k("hal_keccak: FPGA unavailable (-1): open /dev/mem: Permission denied (run as root?) - using software, will retry",
               "keccak_backend", backend="software")
        self.k("hal: build/x says the AES-GCM design is not loaded - using the software backend", "aes_backend", backend="software")
        self.k("  [ROUTER] FPGA: combined loaded; records on AES-GCM; PQ handshakes' SHA-3 on Keccak", "fpga", design="combined")

    # section 7 instrumentation
    def test_stats_lines(self):
        self.k("[STATS] hal engine=aes backend=dma calls=812 bytes=207872 p50_us=20.1 p95_us=24.3 fallback=0", "hal_stats",
               engine="aes", backend="dma", calls=812, p50_us=20.1, fallback=0)
        self.k("[STATS] traffic sess=2 stream=2 type=ecg-waveform-stream dir=rx bytes=40960 records=160", "traffic",
               sess=2, stream=2, dir="rx", bytes=40960)

    def test_other_sources_never_feed_gateway_kinds(self):
        """A server prints the same certificate check and [STATS] lines about its own side."""
        for ln in ("    │  3. subject    : ✓ CN=Gateway-Node-01 — the peer we expect",
                   "[STATS] hal engine=aes backend=software calls=5 bytes=9 p50_us=1.0 p95_us=2.0 fallback=0",
                   "  ║   HANDSHAKE COMPLETE ✓               ║"):
            self.assertEqual(P(ln, "server-a")["kind"], "log", ln)
            self.assertNotEqual(P(ln, "gateway")["kind"], "log", ln)

    def test_fpga_software_until_loaded(self):
        from bridge import state as S
        ev = self.k("  [ROUTER] FPGA: none loaded; records on software until AES-GCM is loaded; PQ handshakes' SHA-3 on software",
                    "fpga", design="none")
        s = S.build([ev])
        self.assertEqual(s["gateway"]["aes_backend"], "software")
        self.assertEqual(s["gateway"]["keccak_backend"], "software")

    def test_server_and_device_lines(self):
        self.k("  [SRV] <- from device-04 (device hop classical; via gateway Gateway-Node-01, classical connection): hello #0",
               "srv_rx", device="device-04", hop="classical", link="classical")
        self.k("  [SRV] → STREAM_OPEN id=2 type=undefined (proposed 'oxygen-saturation-trend', 3 field(s), declaration attached)",
               "dev_open_undefined", stream=2, n_fields=3)


class Safety(unittest.TestCase):
    def test_key_material_dropped(self):
        for ln in ("  [HEX] AES key (enc) (32 bytes): 17 F3 39 3A A9 02 89 65 ...",
                   "  [HEX] Shared secret (derived) (32 bytes): 41 3E F2 BC ...",
                   "  [HEX] IV seed (dec) (12 bytes): 7C EB 94 F3 ...",
                   "  [HEX] Server PK received (1184 bytes): 68 6F BB 84 ...",
                   "  │  own secret key : 64 B, loaded from its 0600 file — NOT logged, never leaves this node"):
            self.assertIsNone(P(ln), ln)
            self.assertTrue(is_secret(ln))

    def test_jev_url_redacted(self):
        ev = P("  [GW]  JEV labelling on: tools/risk_v2/jev/enroll_type.py (JEV_URL=http://10.0.0.9:8791/v1/systemone), work dir w")
        self.assertEqual(ev["kind"], "jev_config")
        self.assertNotIn("10.0.0.9", ev["raw"])
        self.assertNotIn("http", redact("see http://a.b/c and https://x"))

    def test_fixtures_never_leak(self):
        for f in sorted(os.listdir(FIX)):
            if not f.endswith(".log"):
                continue
            with open(os.path.join(FIX, f), encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    ev = P(ln)
                    if ev:
                        self.assertNotIn("[HEX]", ev["raw"], f)
                        self.assertNotIn("http://", ev["raw"], f)


class LiveUiLines(unittest.TestCase):
    """Lines the live control panel adds (formats copied from gateway.c / server.c)."""

    def test_handshake_time_line(self):
        ev = P("[STATS] handshake peer=device-01 kem=pq sig=classical wall_ms=38.2")
        self.assertEqual((ev["kind"], ev["peer"], ev["kem"], ev["sig"], ev["wall_ms"]), ("hs_time", "device-01", "pq", "classical", 38.2))

    def test_device_stream_accept_line(self):
        ev = P("  [SRV] ←  STREAM_ACCEPT id=3 (87 ms after OPEN)", src="dev-1")
        self.assertEqual((ev["kind"], ev["stream"], ev["ms"], ev["src"]), ("dev_accept", 3, 87, "dev-1"))

    def test_other_sources_do_not_feed_the_gateway_handshake_state(self):
        self.assertEqual(P("[STATS] handshake peer=x kem=pq sig=pq wall_ms=1.0", src="dev-1")["kind"], "log")

    def test_device_cmd_line_is_plain_log(self):
        self.assertEqual(P("  [SRV] cmd: opening stream time-sync", src="dev-1")["kind"], "log")


class Garbage(unittest.TestCase):
    def test_never_throws(self):
        for ln in ("", "\n", "   ", "══════", "\x00\x01\x02", "[RV2] rv2 seq=x t=y ev=", "[RV2] rv2 seq=1 t=2 ev=stream_open rho=",
                   "GATEWAY  Step", "[ROUTER] device  connected", "{\"stream_type\": broken", "ü" * 5000, "[STATS] hal",
                   "  [ROUTER] -> -> over the PQ connection (device hop"):
            ev = P(ln)
            self.assertTrue(ev is None or isinstance(ev, dict), repr(ln[:40]))

    def test_unknown_is_log(self):
        ev = P("  [GW]  something nobody parses")
        self.assertEqual(ev["kind"], "log")
        self.assertEqual(P("    │  role label     : \"bench\"")["detail"], True)

    def test_blank_and_rules_dropped(self):
        self.assertIsNone(P(""))
        self.assertIsNone(P("══════════════════════════════════════"))


if __name__ == "__main__":
    unittest.main()
