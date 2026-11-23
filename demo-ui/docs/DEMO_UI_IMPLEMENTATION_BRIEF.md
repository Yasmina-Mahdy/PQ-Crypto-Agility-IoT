# Implementation brief: PoC Demo UI (data-driven, single screen)

**For Claude Code.** Build the demo screen for the final presentation. It shows the gateway working end to end, and
everything it shows comes from what the system actually logs. Read this whole file, then follow section 10 (order of
work). One prompt from section 11 at a time.

Reference files (put them in the repo under `demo-ui/docs/` before you start):
- `HANDBOOK.md`: sections 1, 4–10, 13, 15, 20 and **21** (what there is to show and where the data comes from).
- `DEMO_UI_REQUIREMENTS.md`: the agreed scope.
- `mockup.html`: the approved visual design. Open it in Chromium: it runs on its own (`?step=1`…`?step=11`, arrow keys
  to step). Inside it, `<template id="tpl">` is the markup (`{{ path }}` = a value, `<sc-if>` = conditional,
  `<sc-for>` = loop) and the `Component.renderVals()` script holds every state of the 11-step story as look-up tables.
  A tiny runtime at the bottom only renders this file. It is the **visual and behavioural reference**, not code to
  ship: copy its layout, colours, type, wording and step states, then drive them from real events.

## 1. Goal in one sentence

A full-screen web page on the lab Ubuntu PC that shows 3 ESP32s → KR260 gateway → 2 AWS servers live (or replays a
recording of it), with the handshake, the risk decision per stream, the crypto hardware path, mid-session escalation,
unknown types through JEV, refusals, crypto call times and throughput, all derived from the gateway's output.

## 2. Ground rules

- **Data-driven.** No step, number, device or stream is hard-coded in the page. The page renders a state built from
  events. The mockup's 11 steps are what a correct run *produces*, not a script the page plays.
- **Verify every log format in the code.** The line formats in this brief and in HANDBOOK 21 are a starting point. Before
  writing a parser rule, grep the source (`gateway.c`, `risk_v2/src/`, `session-management/`, `hal/`, `hal_keccak/`) for
  the exact `printf`/log call and copy the format from there. Record each one in `demo-ui/docs/LOG_FORMATS.md` with its
  file:line.
- **Do not change gateway behaviour.** The only gateway change allowed is the opt-in stats logging in section 7, in its
  own commit, off by default, and it must pass `./tools/run_all_checks.sh`.
- **No build step, no heavy dependencies.** The bridge is Python 3 standard library only (the lab PC must not need
  `pip`). The page is plain HTML/CSS/JS. Fonts (Archivo, Inter, JetBrains Mono) are downloaded once into
  `demo-ui/web/fonts/` so the page works offline.
- **Never show key material, the JEV URL, or certificates' private data.** Run the gateway with `PQ_LOG_BRIEF=1`.
- Work on branch `feat/demo-ui` from `staging`. One commit per prompt. End each commit with the attribution lines the
  team uses.

## 3. Layout of the new code

```
demo-ui/
  docs/            HANDBOOK.md, DEMO_UI_REQUIREMENTS.md, mockup.html, LOG_FORMATS.md, RUNBOOK.md
  bridge/
    bridge.py      entry point: live | replay | record
    sources.py     line sources: ssh tail, local file, subprocess
    parse.py       raw line -> event (dict) or None; one function per line kind; pure, unit-tested
    state.py       reducer: (state, event) -> state; pure, unit-tested
    story.py       key moments + captions + spotlight choice from events
    server.py      http.server: static files, GET /events (Server-Sent Events), POST /control
  config/
    topology.json  display names/roles for certificate names, servers, JEV
    scenarios/*.json  chapter markers for a recording
  recordings/      *.jsonl (one per run)
  web/             index.html, app.css, app.js, fonts/
  tests/           fixtures (real logs), test_parse.py, test_state.py, test_story.py
```

## 4. Data path

```
gateway stdout ──ssh──┐
server stdout  ──ssh──┼─> sources.py ─> parse.py ─> events ─> recorder (.jsonl)
(ESP32 serial, opt.) ─┘                               │
                                                      └─> state.py + story.py ─> SSE ─> web/app.js renders
replay: .jsonl ─> same reducer ─> SSE (with play / pause / step / speed / seek)
```

Live source: start the gateway on the board as usual, piped through `tee` to a log file
(`stdbuf -oL ./gateway ... 2>&1 | tee /tmp/gw.log`), and have the bridge run
`ssh <host> tail -n +1 -F /tmp/gw.log`. Same for each server. Hosts, users and paths come from `config/topology.json`
(never hard-code them).

## 5. Event model

Every event: `{"t": ms since run start, "src": "gateway|server-a|server-b|esp32-01|bridge", "kind": "...", ...fields,
"raw": "original line"}`. Kinds the UI needs (map each to the real line you found in section 2's grep):

| kind | from (verify) | fields |
|---|---|---|
| `hello` | handshake step 1 log | peer, offers_kem, offers_sig, streams_cap |
| `handshake_step` | gateway step logs 3–15 | peer, step, name, kem, sig |
| `handshake_done` | `HANDSHAKE COMPLETE` | peer, kem, sig |
| `session_open` / `session_refused` / `session_close` | `[RV2] ev=session_open` etc., `GW_ERR_PEER_KEM_CAP`, `MSG_ERROR` | sess, device, class, reason |
| `stream_open` | `STREAM OPEN` / `[RV2] ev=stream_open` / `ev=session_stream` | sess, stream, type, tier, L, f_now, f_nowL, p_q, q, rho, mode, action |
| `stream_held` / `stream_accept` / `stream_refuse` / `stream_close` | `ev=stream_pending`, `STREAM_ACCEPT`, `ev=stream_refused reason_code=` | sess, stream, reason |
| `jev_start` / `jev_done` / `jev_down` | `-> JEV`, `labelled, registry updated`, `JEV down` | sess, stream, proposed, registry_file, ms |
| `rekey_start` / `rekey_done` | `a stream needs PQ — escalating`, `Rekey request sent`, `New session keys active`, `ev=escalation_done` | sess, reason, kem |
| `timing` | `[TIMING]` | peer, wall_ms, keccak_backend |
| `hal_stats` | new line, section 7 | engine, backend, calls, bytes, p50_us, p95_us, fallback |
| `traffic` | new line, section 7 | sess, stream, rx_bytes, tx_bytes, records |
| `fpga_state` | `fpga_state:` / `/fpga` | design |

Unknown lines are kept as `kind: "log"` (shown only in Engineer mode). The parser never throws on a bad line.

## 6. State and what the screen shows

`state.py` keeps: devices (cert name → display name, role, session state, streams with per-stream status), servers
(links: classical/pq up), gateway modules (which one is busy, with a short text), JEV (idle/labelling/down, count),
sessions and stream counts, metrics (latest `hal_stats`, `timing`, throughput per stream and total), the last key event.

Screen (match the mockup): header "PoC Demo" (no logo), source chip (LIVE/REPLAY + file), Story/Engineer toggle;
chapter buttons; stage (devices with stream chips → gateway with modules → servers, JEV node); spotlight panel;
narration bar (Back / Play / Next, caption, progress, time, counts). No tabs.

Rules the state must follow (from the system, do not invent):
- A device's session mode = the highest mode of its streams; it never goes down. Show a Classical stream on a PQ session
  as "on PQ session".
- A stream needing PQ on a Classical session is **held** until `rekey_done`, then accepted.
- `undefined` streams are parked until `jev_done` (or refused on `jev_down` with the `queue` policy).
- Server links: at most one Classical and one PQ connection per server; PQ data never on a Classical link.
- Lit module: handshake events → Sessions; `stream_open` decision → Risk; `jev_*` → Risk + JEV; rekey → Sessions +
  Keccak; records / `hal_stats` → Crypto API + AES (+ Software when fallback > 0).

Spotlight choice (`story.py`), by the latest key event: hello/handshake_step → handshake ladder; stream decision →
ρ breakdown (from the event's own L, p_q, q, rho); first records after a handshake → crypto path + call time;
rekey → rekey ladder with KEM sizes; escalation_done → before/after; jev → declaration + "JEV is reading…"; refusal →
reason; end of run or the Performance button → throughput per stream, crypto call times, FPGA vs software share.
Captions are templates filled from event fields and `topology.json` names (see the mockup's captions for tone:
one plain sentence, no jargon in Story mode).

Key moments (where Play pauses when "pause at key moments" is on, and what Next/Back jump between): hello,
handshake_done, first records, each stream decision, rekey_start, rekey_done, jev_start, jev_done, refusal, end.

## 7. Gateway instrumentation (the only gateway change)

Today there is no per-call crypto timing, no throughput per stream, and no FPGA/software call counts in the log.
Add, behind an env var `PQ_STATS=1` (default off, zero cost when off):
- In `hal/` (AES-GCM) and `hal_keccak/`: per backend, count calls and bytes and measure call → result time
  (`clock_gettime(CLOCK_MONOTONIC)` around the call, including copies). Every second print one line per engine:
  `[STATS] hal engine=aes backend=dma calls=N bytes=N p50_us=X p95_us=X fallback=N`. Keep a small fixed-size sample
  buffer for percentiles; no allocation on the hot path; thread-safe (sessions run in threads).
- In the gateway record path: per session and stream, bytes and records each direction, printed every second:
  `[STATS] traffic sess=S stream=I type=T dir=rx bytes=N records=N`.
- Unit test for the percentile helper; `run_all_checks.sh` green; numbers with `PQ_STATS` unset must be byte-identical
  to before (no new output).

## 8. Replay, recording and chapters

- `record` mode writes every event (with `raw`) to `recordings/<name>.jsonl` as it arrives.
- `replay` mode feeds the same reducer with the recorded timing; controls: play/pause, speed (0.5×/1×/2×), next/back
  key moment, seek to a chapter. Back = rebuild state from the start up to the target event (the reducer is pure).
- `config/scenarios/<name>.json` names the chapters and where each starts (by event match, e.g.
  `{"title":"2 · Escalation","starts_at":{"kind":"stream_open","type":"ecg-waveform-stream"}}`), so chapter buttons
  work on any recording of that scenario. A "Performance" chapter always exists and jumps to the end.
- The final presentation plays a recording; the page must not be able to tell live from replay.

## 9. Acceptance

1. `python3 -m unittest discover demo-ui/tests` passes; fixtures are **real** logs from `make test-risk-e2e`,
   `make test-router-streams` and `make sim-fleet` (copied into `tests/fixtures/`).
2. Replaying the `test-router-streams` log shows 4 devices with correct per-stream decisions, held → accepted on
   escalation, and the JEV-labelled type, matching the gateway's own decision lines.
3. With a live gateway on the PC (`unix:` sockets, `device_pc --synth`), the page updates within 300 ms of each line.
4. The full demo run (section 11, prompt 6) replays end to end with chapter buttons, pause at key moments, Story and
   Engineer modes, and matches the mockup's 11 states.
5. Runs offline in Chromium full screen at 1600×900 and scales to 1920×1080.

## 10. Order of work

Prompt 1 → 2 → 3 → 4 → 5 → 6. Do not start a prompt before the previous one's tests pass and it is committed.

## 11. Prompts

**Prompt 1: log formats and fixtures (read-only)**
> Read `demo-ui/docs/DEMO_UI_IMPLEMENTATION_BRIEF.md` (all), `HANDBOOK.md` sections 4–10 and 21, and open
> `demo-ui/docs/mockup.html`. Do not write UI code yet. Grep the source for every log line listed in brief section 5
> and write `demo-ui/docs/LOG_FORMATS.md`: for each event kind, the exact format string, file:line, an example line
> from a real run, and which fields it gives. Run `make test-risk-e2e` and `make test-router-streams` (and
> `make sim-fleet FLEET_ARGS="8 2 --duration 60 --seed 7 --jev mock"`) and copy their gateway logs into
> `demo-ui/tests/fixtures/`. List any field the UI needs that no line provides (expected: crypto call times,
> throughput, FPGA/software counts). Commit.

**Prompt 2: parser and reducer**
> Implement `demo-ui/bridge/parse.py` and `state.py` per brief sections 5 and 6, using only the formats in
> `LOG_FORMATS.md`. Pure functions, standard library only. Write `test_parse.py` (every format, plus garbage lines) and
> `test_state.py` (replay each fixture and assert: per-device session mode, per-stream status incl. held→accepted on
> escalation, JEV-parked→labelled, refusals, server links never carrying PQ data on Classical). Add a CLI
> `python3 -m bridge.bridge replay <log> --dump` that prints the final state as JSON. Commit.

**Prompt 3: the screen**
> Build `demo-ui/web/` to match `mockup.html` exactly in layout, colours, fonts and wording (header "PoC Demo", no
> logo, no tabs), but render from a state object instead of the mockup's step table. Port the mockup's markup to plain
> HTML/CSS and its `renderVals()` look-up tables to functions of the state. Download the three fonts into `web/fonts/`.
> For now load a state JSON from `--dump` to check each of the mockup's states visually; add a hidden `?state=file`
> query for that. Commit with screenshots of 4 states in `demo-ui/docs/screens/`.

**Prompt 4: bridge, live and replay**
> Implement `sources.py` (ssh tail, file, subprocess), `story.py` (key moments, captions, spotlight choice, brief
> section 6), `server.py` (static files, SSE `/events`, POST `/control` for play/pause/step/speed/seek/mode) and the
> three modes in `bridge.py` (live, replay, record). Hosts and paths come from `config/topology.json`
> (write a template with placeholders). Wire `web/app.js` to SSE and the controls. Test: replay every fixture through
> the browser at 2×; run a local live session (gateway + `device_pc --synth` over `unix:` sockets) and confirm updates
> within 300 ms. Commit.

**Prompt 5: stats instrumentation (gateway change)**
> Implement brief section 7 exactly, behind `PQ_STATS=1`, in its own commit. Then add `hal_stats` and `traffic`
> parsing, the crypto call-time spotlight and the Performance panel (throughput per stream and total, call time per
> engine/backend, FPGA vs software share). Prove: `./tools/run_all_checks.sh` green; output unchanged with `PQ_STATS`
> unset; on the board (`PQ_BOARD=kr260_combined`) the AES DMA p50 for 256 B records is close to the measured 20 µs.
> Commit.

**Prompt 6: the full demo scenario, recording and runbook**
> Write `demo-ui/docs/RUNBOOK.md` and `scripts/demo_full.sh` for one continuous run in router mode: ESP32-01 joins with
> a heartbeat (Classical), later opens `ecg-waveform-stream` (escalates live); ESP32-02 joins with a heartbeat and opens
> an `undefined` stream `oxygen-saturation-trend:pulse oximeter:spo2,heart_rate,patient_id:ICU` (JEV → registry → PQ);
> ESP32-03 runs a Classical-only firmware profile with a manifest listing `infusion-pump-status` (refused,
> `GW_ERR_PEER_KEM_CAP`). Include the manifests, the gateway command (`--router --manifest-dir ... --aes-hw`,
> `PQ_STATS=1`, `PQ_LOG_BRIEF=1`, fixed `--now`), and a PC-only rehearsal using `device_pc` for all three. Write
> `config/scenarios/full-demo.json` with the five chapters. Record a PC rehearsal to
> `recordings/full-demo-pc.jsonl` and check it replays through all 11 states of the mockup. List anything that needs
> hardware or a team decision. Commit.
