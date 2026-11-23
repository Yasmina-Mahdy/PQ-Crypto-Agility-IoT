# Log formats the demo UI reads

Every rule in `bridge/parse.py` is copied from the `printf`/log call listed here. Line numbers are from the
`staging` working tree of 2026-11-22. Re-check them after a gateway change: `grep -n` the quoted text.
Examples are real lines from the fixtures in `tests/fixtures/`.

Capture the gateway with **stdout and stderr together** (`2>&1`): refusals (`[GW ERROR]`), `hal:` and
`hal_keccak:` lines go to stderr.

## 0. Things the format forces on the UI

- **Handshake step lines carry no peer name.** `GATEWAY  Step N` (gateway.c:353) and the lines under it are the same
  for every connection. The peer is first named by the certificate check (trust_verify.c:232, step 11). The bridge
  tags each line with the handshake it belongs to (`state.HandshakeTracker`). This is exact while devices join one at a
  time, which is how the demo runs. When handshakes overlap (the `test-router-streams` fixture starts 4 at once), the
  step lines are best effort, but every *outcome* line (`[RV2]`, `[ROUTER]`) names its device or session.
- **Rekeys print handshake steps too** (steps 6–15 run again after `Rekey acknowledged`), with no `Session created`
  before them. The tracker gives them to the device whose rekey is in progress.
- **`PQ_LOG_BRIEF=1` does not stop key dumps.** `[HEX] AES key (enc)`, `IV seed`, `Shared secret (derived)` are still
  printed (gateway.c `hex_dump`). The parser drops every line matching `[HEX]|secret key|private key|shared secret|AES
  key|IV seed` before anything is stored or sent (`parse.is_secret`). Those lines never reach a recording.
- **The `[HEX]` sizes of the key exchange are buffer sizes, not key sizes.** `[HEX] Server PK received (1184 bytes)`
  is printed for a Classical (X25519, 32 B) exchange too, so the UI does not show them. It shows the KEM sizes as
  FIPS 203 / RFC 7748 constants (labelled), and the signature size from `sig_size`, which is exact.
- **The JEV URL is printed** at start-up (gateway.c:482). `parse.redact` replaces every URL with `[redacted]` in `raw`.
- **Router mode prints no `[TIMING]` line.** `[TIMING]` (gateway.c:1828) exists only on the single-session path
  (`run_session`). In router mode, the timing lines are `rekeyed in N ms` (gateway.c:2657) and
  `connection up (handshake N ms)` (gateway.c:2323).
- **A Classical-only device is refused per stream in router mode, not per session.** With `--manifest-dir` and a
  stream-layer device, the session starts Classical and each stream is decided when it opens. A stream that needs PQ
  on a device that cannot do PQ gives `ev=stream_refused ... reason_code=peer_cannot_pq` (rv2_engine.c:105, from
  `admit` at :120). `GW_ERR_PEER_KEM_CAP` (gateway.c:722) appears only when the mode is fixed before the handshake
  (`--manifest` with declared PQ streams, or a peer without the stream layer). The UI handles both.
- **No per-record line.** In router mode, each relayed message prints one route line (gateway.c:2209/2217/2527). That
  is the only traffic signal without `PQ_STATS=1` (brief section 7).

## 1. Risk engine (`[RV2]`)

Printed by gateway.c:360 `"  [RV2] %s\n"`. Body: rv2_engine.c:52 `rv2 seq=%llu t=%.5f %s` (t = days since the engine
clock's epoch). Every `ev=` line is parsed generically into `key=value` fields (numbers converted, `text=` takes the
rest of the line). The event kind is the `ev` name, except that `session_stream` becomes `stream_open` with
`initial: true`.

| ev (kind) | rv2_engine.c | fields | example |
|---|---|---|---|
| `engine_start` | :234 | decidable, policy, registry | `ev=engine_start decidable=1 policy=2026-10-30-literature-fit registry=2026-10-29-proposed` |
| `policy_warning` | :233, :524 | text | `ev=policy_warning text=the arrival curve's last point ...` |
| `session_open` | :271 | sess, device, class, device_pq, upstream_pq | `ev=session_open sess=1 device=device-03 class=bedside-monitor device_pq=1 upstream_pq=1` |
| `session_refused` | :261 | device, reason_code | (no fixture) |
| `stream_open` / `session_stream` | :96 via :133 | sess, stream, type, tier, L, f_now, f_nowL, p_q, q, rho, mode, action (none/escalate/refuse), reason (stream_open / label_ready / reeval / policy_reload), policy, registry, entry_v | `ev=stream_open sess=2 stream=2 type=ecg-waveform-stream tier=high L=50 f_now=0.000835407 f_nowL=0.9855 p_q=0.985488 q=0.05 rho=19.7098 mode=pq action=escalate reason=stream_open ...` |
| `stream_pending` | :304 | sess, stream, type (the proposed name) | `ev=stream_pending sess=1 stream=2 type=oxygen-saturation-trend` |
| `stream_refused` | :105, :411 | sess, stream, type, reason_code (peer_cannot_pq, escalation_failed, type_not_in_manifest, ...; names at rv2_registry.c:170) | (no fixture; produced by the demo's ESP32-03) |
| `stream_close` | :378, :379 | sess, stream, type, session_mode or pending=1 | `ev=stream_close sess=1 stream=1 type=infusion-dose-trend pending=1` |
| `session_close` | :392 | sess | `ev=session_close sess=1` |
| `escalation_done` | :405, :407 | sess, ok, trigger, session_mode | `ev=escalation_done sess=1 ok=1 trigger=2 session_mode=pq` |
| `rekeyed` | :574 | sess, session_mode | `ev=rekeyed sess=1 session_mode=classical` |
| `alert` | :57 | code, sess, stream, type | `ev=alert code=unknown_type_pending sess=1 stream=2 type=oxygen-saturation-trend` |
| `reload_ok` / `reload_failed` | :531 / :519, :522 | policy, registry / what | `ev=reload_ok policy=... registry=jev-enrolled-ad14661d` |
| `enrolled_for_added` | :151 | device, type | `ev=enrolled_for_added device=device-03 type=oxygen-saturation-trend` |
| `admitted`, `capability`, `rekey_request`, `wear_limit`, `reeval_truncated` | :207, :546, :561, :563, :462 | as printed | (kept, not drawn) |

## 2. Gateway handshake (gateway side, both modes)

| kind | format (file:line) | fields | example |
|---|---|---|---|
| `gw_start` | `║   GATEWAY  –  router                 ║` gateway.c:3230; `║   GATEWAY  –  %-22s ║` :3366 | mode (router / gateway), how | `║   GATEWAY  –  layer 2 (accepts)      ║` |
| `hs_begin` | `  [GW]  Session created at %s` gateway.c:1766 / :1768 | (tracker adds hs, peer for a server link) | `[GW]  Session created at 2026-11-22 17:43:24` |
| `handshake_step` | `  GATEWAY  Step %-3d : %s` gateway.c:353 (`log_step`) | step, name, dir | `GATEWAY  Step 1   : Receive GatewayHello  [Server → Gateway]` |
| `hs_offer` | `    supported KEM :%s%s` gateway.c:687, `SIG` :690 | what (kem/sig), classical, pq | `supported KEM :  Classical (X25519)  PQ (Kyber-768)` |
| `hs_recommend` | `  [GW]  Risk engine recommends KEM=%s  (%s)` gateway.c:790 (and :1612, no reason) | kem, why | `[GW]  Risk engine recommends KEM=Classical  (stream-layer peer: starts Classical, ...)` |
| `hs_proposed` | `    proposed KEM : %s` gateway.c:829 | what, mode | `proposed KEM : Classical` |
| `hs_locked` | `    locked KEM : %s` / `locked SIG` gateway.c:855-856 | what, mode | `locked KEM : Classical` |
| `hs_peer` | `    │  3. subject    : ✓ CN=%s — the peer we expect` trust_verify.c:232 | peer | `│  3. subject    : ✓ CN=device-03 — the peer we expect` |
| `hs_peer_bad` | `    │  3. subject    : ✗ CN=%s, expected CN=%s` trust_verify.c:226 | peer, expected | — |
| `handshake_done` | `  ║   HANDSHAKE COMPLETE ✓               ║` gateway.c:1783 | — | |
| `sig_size` | `    │  signature      : %u bytes received` trust/src/cert_verify.c:91 (the peer's CertVerify) | bytes (64 = Ed25519, 3309 = ML-DSA-65) | `│  signature      : 64 bytes received` |
| `hs_refused` | `%s: peer %s (%s) cannot satisfy the required mode — recommended KEM=%s SIG=%s, peer offers KEM caps 0x%02x SIG caps 0x%02x — rejecting the session` gateway.c:722 (stderr; MSG_ERROR sent at :733) | code (GW_ERR_PEER_KEM_CAP / GW_ERR_PEER_SIG_CAP, gateway_negotiate.h:30), need_kem, need_sig, peer_kem_caps, peer_sig_caps | — |
| `hs_failed` | `Handshake failed (%s) – closing` gateway.c:1841; `Handshake failed – closing` :1844 | code | — |
| `risk_refuse` | gateway.c:576 `risk: this peer cannot do PQ ...`; :547 `risk: manifest of '%s' rejected (%s)`; :588 `risk: manifest is for '%s' but the certificate proved '%s' — refusing`; :1349 `risk: no usable manifest for '%s'` | device, reason, claimed | `[GW ERROR]  risk: manifest is for 'device-someone-else' but the certificate proved 'Client-Node-01' — refusing` |
| `session_decision` | `  [GW]  Risk decision for %s: %s (session runs KEM=%s)` gateway.c:1361 | device, decided, kem | `[GW]  Risk decision for device-03: Classical (session runs KEM=Classical)` |
| `timing` | `  [TIMING] handshake %s: wall=%.1f ms  gateway-cpu=%.1f ms  keccak backend=%s hw_calls=%lu hw_fail=%lu sw_calls=%lu` gateway.c:1828 (no-Keccak build :1834) | ok, wall_ms, cpu_ms, keccak_backend, hw_calls, hw_fail, sw_calls | `[TIMING] handshake ok: wall=2.2 ms  gateway-cpu=1.2 ms  keccak backend=software hw_calls=0 hw_fail=0 sw_calls=0` |

## 3. Rekey / escalation

| kind | format (file:line) | fields | example |
|---|---|---|---|
| `rekey_start` | router `%s: a stream needs PQ -- escalating this device hop` gateway.c:2604; single `risk: a stream needs PQ — escalating through the existing rekey flow` :1525 (also :1320); `risk engine: device %s now needs PQ` :2873 (reason policy); `%s: key wear limit reached -- rekeying` :2596 (reason wear) | device, reason | `[ROUTER] device-02: a stream needs PQ -- escalating this device hop` |
| `rekey_begin` | `%s: rekeying (KEM %s -> %s, SIG %s -> %s)` gateway.c:2638 | device, kem_from, kem, sig_from, sig | `[ROUTER] device-02: rekeying (KEM classical -> PQ, SIG classical -> classical)` |
| `rekey_request` | `  │  Rekey request sent → KEM=%s, SIG=%s` gateway.c:1282 | kem, sig | `│  Rekey request sent → KEM=PQ, SIG=Classical` |
| `rekey_ack` | `Rekey acknowledged by server` gateway.c:1289 | — | |
| `rekey_keys` | `New session keys active ✓` gateway.c:1309 | — | |
| `rekey_done` | `%s: rekeyed in %llu ms -- KEM=%s SIG=%s, new keys active` gateway.c:2657 | device, ms, kem, sig | `[ROUTER] device-04: rekeyed in 6 ms -- KEM=PQ SIG=classical, new keys active` |
| `rekey_failed` | `%s: rekey FAILED -- closing the session` :2650; `%s: escalation failed -- closing the session` :2607; `%s: cannot rekey to KEM %s ...` :2634 | device, reason | — |

## 4. JEV

| kind | format (file:line) | fields | example |
|---|---|---|---|
| `jev_config` | `  [GW]  JEV labelling on: %s (JEV_URL=%s), work dir %s` gateway.c:482 (URL redacted); off: :484 | on | `[GW]  JEV labelling on: tools/risk_v2/jev/enroll_type.py (JEV_URL=[redacted]), ...` |
| `jev_start` | `  [GW]  stream %u ("undefined", proposed '%s') -> JEV for labelling%s` gateway.c:1438 | stream, proposed, retry | `[GW]  stream 2 ("undefined", proposed 'oxygen-saturation-trend') -> JEV for labelling` |
| `jev_done` | `  [GW]  stream %u: %s` gateway.c:1420, text `labelled, registry updated — rho decides` (:1421) or `label unusable — stream refused` (:1423) | stream, result (ready / unusable) | `[GW]  stream 2: labelled, registry updated — rho decides` |
| `jev_down` | `stream %u: JEV down — PQ for now ...` gateway.c:1413 (policy pq); `stream %u: JEV down — stream refused, labelling job queued` :1416 (policy queue); `JEV unavailable — stream held, request queued for a retry` :1422 (policy hold) | stream, policy | `[GW]  stream 1: JEV down — stream refused, labelling job queued` |
| `jev_bg_done` | `queued job '%s': JEV is back — labelled, registry updated ...` gateway.c:1453; `... label unusable — dropped` :1458 | type, result | `[GW]  queued job 'infusion-dose-trend': JEV is back — labelled, ...` |

The JEV time (about 1.3–1.8 s) is not printed; the UI measures `jev_start` → `jev_done` from event times (`t`).

## 5. Router: devices, server links, routing

| kind | format (file:line) | fields | example |
|---|---|---|---|
| `server_cfg` | `server %s at %s:%d (connections opened when first needed%s)` gateway.c:3258 | server | `[ROUTER] server server-a at 127.0.0.1:19980 (...)` |
| `listening` | `listening for devices on %s` gateway.c:3265 | — | |
| `hs_bench` | `handshake crypto on this machine: classical %.3f ms, PQ %.3f ms -> ...` gateway.c:3248 | classical_ms, pq_ms | |
| `device_connected` | `device %s connected from %s (%s) -- KEM=%s SIG=%s -- %d device(s) online` gateway.c:2428 | device, kem, sig, online | `[ROUTER] device device-03 connected from unix:... (it contacted us) -- KEM=classical SIG=classical -- 1 device(s) online` |
| `device_disconnected` | `device %s disconnected` gateway.c:2440 | device | |
| `device_refused` | `%s: refused by the risk engine (see above)` gateway.c:2397 | device | |
| `device_hs_failed` | `%s did not answer / handshake failed ...` gateway.c:2387 | where | |
| `link_opening` | `opening the %s connection to %s (%s:%d)` gateway.c:2262 | server, link | `[ROUTER] opening the classical connection to server-a (127.0.0.1:19980)` |
| `link_up` | `%s PQ connection up (handshake %.0f ms) -- ...` :2323; `%s classical connection up (handshake %.0f ms) -- ...` :2326; `%s %s connection up again ...` :2329 | server, link, hs_ms | `[ROUTER] server-a classical connection up (handshake 5 ms) -- idle timeout 30.0 s` |
| `link_down` | `%s %s connection lost` :2344; `%s %s connection idle %.1f s >= timeout ...` :2737; `%s %s connection: %s -- retry ...` :2246 | server, link, why | `[ROUTER] server-a classical connection idle 30.0 s >= timeout 30.0 s -- closing (...)` |
| `route` (up) | `%s -> %s over the PQ connection (device hop %s%s)` :2209; `... over the classical connection (device hop classical)` :2217 | device, server, link, hop, upgraded | `[ROUTER] device-01 -> server-a over the PQ connection (device hop classical; upgraded to PQ)` |
| `route` (down) | `%s -> %s (arrived on the %s connection; device hop %s)` :2527 | server, device, link, hop | `[ROUTER] server-a -> device-04 (arrived on the classical connection; device hop PQ)` |
| `route_queued` | `%s -> %s: PQ connection not up -- queued while it opens (PQ data never goes over classical)` :2213; `... queued while the classical connection opens` :2220 | device, server, link | `[ROUTER] device-04 -> server-a: queued while the classical connection opens` |

## 6. Hardware

| kind | format (file:line) | fields |
|---|---|---|
| `fpga` | `FPGA: %s loaded; records on %s; PQ handshakes' SHA-3 on %s` gateway.c:3111; `FPGA: records on %s; PQ handshakes' SHA-3 on the Keccak accelerator ...` :3104; other `[ROUTER] FPGA: ...` (:2924-2926, :3097, :3117); `fpga_state: ...` fpga_state.h:59 | design, records_on, keccak_on, text |
| `keccak_backend` | `hal_keccak: FPGA unavailable (%d): %s - using software%s` hal_keccak.c:140; `FPGA available again` :105; `FPGA error ... falling back to software` :238; `FPGA disabled after ...` :245 | backend |
| `aes_backend` | `hal: %s says the AES-GCM design is not loaded - using the software backend` hal.c:106/:376; `hal: hardware backend failed ...` :267/:269; `hal: DMA backend unavailable ...` :230; `hal: AES-GCM hardware is back` :405 | backend |
| `hal_stats` | `PQ_STATS=1` only. `[STATS] hal engine=%s backend=%s calls=%llu bytes=%llu p50_us=%.1f p95_us=%.1f fallback=%llu` hal/hal_timing.h:88 (`ht_format`), printed once a second by `ht_reporter` for each engine/backend used since the last line. engine aes: backend axil / dma / software (hal.c); engine keccak: fpga / software (hal_keccak.c). calls, bytes, fallback are totals; p50/p95 are over the last 1024 timed calls | engine, backend, calls, bytes, p50_us, p95_us, fallback |
| `traffic` | `PQ_STATS=1` only. `[STATS] traffic sess=%llu stream=%u type=%s dir=%s bytes=%llu records=%llu` gateway.c:1152 (`ts_reporter`), once a second per stream and direction that changed. rx = device → gateway, tx = gateway → device; bytes = stream payload | sess, stream, type, dir, bytes, records |
| `hs_time` | `PQ_STATS=1` only. `[STATS] handshake peer=%s kem=%s sig=%s wall_ms=%.1f` gateway.c:2476 (router mode, after a device's handshake succeeded; wall clock of `run_handshake` on the gateway) | peer, kem, sig, wall_ms |

Real examples (`tests/fixtures/router-streams-stats.gateway.log`, software crypto on a PC):
`[STATS] hal engine=aes backend=software calls=64 bytes=8547 p50_us=1.5 p95_us=4.3 fallback=0`,
`[STATS] traffic sess=1 stream=1 type=device-heartbeat dir=rx bytes=76 records=2`.

### Device side (a `dev-N` source: server.c in its `--l2` device role, or the ESP32 log)
| kind | line | fields |
|---|---|---|
| `dev_accept` | `  [SRV] <- STREAM_ACCEPT id=%u (%llu ms after OPEN)` server.c:819: the device's own measure of STREAM_OPEN to STREAM_ACCEPT | stream, ms |
| `dev_open_undefined` | `STREAM_OPEN id=%u type=undefined (proposed '%s', %zu field(s), declaration attached)` server.c | stream, proposed, n_fields |
| (log) | `  [SRV] cmd: opening stream TYPE` printed when `--cmd-stdin` receives `open TYPE` (the live UI's buttons 2 and 3) | none: shown in the log panel only |

Derived events (not log lines; computed by `bridge/live.py` from the state, so the buttons' "done" can name them):
`stream_accept` (device, stream, type, mode, session_mode) is emitted when a stream's status becomes `accepted`: either
`stream_open` with `action=none`, or a held stream released by `escalation_done`.

## 7. Server side (optional source)

| kind | format (file:line) | fields | example |
|---|---|---|---|
| `srv_rx` | `<- from %s (device hop %s; via gateway %s, %s connection): %.*s` server.c:1348 | device, hop, gateway, link | `[SRV] <- from device-04 (device hop classical; via gateway Gateway-Node-01, classical connection): hello from the device #0` |

## 8. What no line provides (before section 7)

| UI needs | status |
|---|---|
| crypto call time (call → result) per engine and backend | was missing; now `PQ_STATS=1` (`hal_stats`). Without it the metric tile shows "—" |
| throughput per stream (bytes/s) | was missing; now `PQ_STATS=1` (`traffic`, the UI derives the rate from consecutive totals). Without it the panel shows messages relayed per device, counted from route lines |
| FPGA vs software call counts for AES | was missing; now `PQ_STATS=1` (`hal_stats` per backend + `fallback`). Keccak counts also exist in `[TIMING]` (single-session mode) |
| peer name on handshake step lines | missing; attributed by the tracker (section 0) |
| JEV labelling time | not printed; measured from event times |
| handshake time per device in router mode | not printed; `link_up` gives it for server links only |
| time breakdown of one AES call (copy in / hardware / copy out) | not in any log, so the screen does not show one |

## 9. Fixtures (`tests/fixtures/`)

Captured 2026-11-22 in WSL (software crypto, no FPGA) from an LF copy of this tree. The lines `parse.is_secret` drops
(`[HEX]` key / nonce dumps of these throwaway test sessions, "own secret key" notes) were removed from the files;
everything else is the gateway's output as printed.

| file | from | content |
|---|---|---|
| `router-streams.gateway.log` (+ `.server-a.log`, `.device-03.log`) | `make test-router-streams` (ALL PASSED) | router, 4 devices at once: Classical streams, ECG escalation ×2, undefined → JEV (mock) → PQ |
| `router-streams-stats.gateway.log` | `PQ_STATS=1 make test-router-streams` (ALL PASSED), after the section 7 change | the same run with `[STATS]` lines |
| `sim-fleet.gateway.log`, `sim-fleet.decisions.csv` | `make sim-fleet FLEET_ARGS="8 2 --duration 60 --seed 7 --jev mock"` (all checks PASS) | router, 8 devices, 2 servers, 17 decisions, 8 escalations |
| `risk-e2e-a.gateway.log` | `make test-risk-e2e` scenario A | single session: known stream + undefined → JEV → escalation |
| `risk-e2e-b1/b2/b3.gateway.log` | scenarios B1–B3 | JEV down with `--jev-down queue / pq / hold` |
| `risk-e2e-c.gateway.log` | scenario C | device without the stream layer: mode from its manifest |
| `risk-e2e-d.gateway.log` | scenario D | manifest for another device: refused |
| `risk-e2e-k1.gateway.log` | scenario K1 | `--aes-hw` with a combined FPGA state on a PC (falls back to software) |

`make test-risk-e2e` had one failing check on this PC: `K1 gateway: combined state seen, both engines set up (no
switching)`. It is about the FPGA state file on a PC without an FPGA, not about logging, and the K1 log is still a
valid input.
