# PoC Demo UI: runbook

How to start and use the demo screen: on one PC (rehearsal) and on the lab hardware (KR260 gateway, ESP32 devices).
The screen is a **live control panel**, not a video player: its five buttons make real things happen, and everything
on it comes from what the gateway, the servers and the devices log. The UI needs only **Python 3.8+** (standard
library) and **Chrome or Chromium**. No `pip`, no `npm`, no internet (the fonts are in `web/fonts/`).

```
  buttons ──POST /control──> bridge ──starts──> device process (PC)  /  trigger to an ESP32 (board)
                              ▲  │
  gateway log ────────────────┤  └─SSE─> page: scenario buttons, stage, live log, metrics, status bar
  server-a / server-b logs ───┤
  device logs (dev-1..3) ─────┤       parse -> attribute -> reducer (state) -> derived events -> "done"?
  JEV label files ────────────┘
```

A button's **done / failed** is decided by the same log lines you see in the log panel. Nothing is scripted, timed or
hard-coded: if a number is not in a log yet, the screen shows "—".

---

## 1. Quick start on one PC (no board, no ESP32, no GPU)

On Linux or WSL, from the repository root, after the build dependencies are in place (the same as for
`make test-router-streams`):

```bash
make demo-live
```
It builds the gateway, two servers and three device programs, creates a throw-away PKI, starts the router gateway
(`PQ_STATS=1`, `PQ_LOG_BRIEF=1`), the two servers and a mock JEV, and serves the UI. Then open
**http://localhost:8080** in Chrome and press **F** for full screen. Press **Ctrl-C** in the terminal to stop everything.

`scripts/demo_live.sh` options (pass with `make demo-live DEMO_ARGS="..."`): `--port N`, `--jev real` (needs `JEV_URL`),
`--record NAME` (also write the run to `demo-ui/recordings/NAME.jsonl`), `--no-ui` (gateway and servers only). Logs of
the rig are in `build/demo-live/` (`gw.log`, `server-a.log`, `server-b.log`, `bridge.log`).

### What each button does
Click them 1 → 5, in this order, for the full story. Steps 4 and 5 do not depend on the others. Steps 2 and 3 need step 1's
session to be up (they are disabled until it is).

| # | Button | What really happens | Done when the logs show |
|---|---|---|---|
| 1 | Connect device 1 · classical stream | the bridge starts ESP32-01's stand-in (`server --l2 ... --synth --cmd-stdin`), which does the handshake and opens a `device-heartbeat` stream | `session_open` for device-01 and its heartbeat stream accepted on Classical |
| 2 | Device 1 · 2nd stream (stays classical) | the bridge writes `open time-sync` to that same running process; it opens a second stream on the **same session** | `time-sync` accepted on Classical; **fails** if a rekey starts |
| 3 | Device 1 · new stream → PQ escalation | the bridge writes `open ecg-waveform-stream`; the stream is held, the gateway rekeys the live session to ML-KEM-768 | the stream held (`action=escalate`), `rekey_done` (PQ) and the stream accepted on PQ; **fails** if the connection drops |
| 4 | Device 2 · unknown type → JEV | starts a second device that opens an `undefined` stream (`oxygen-saturation-trend`, with its declaration) | `stream_pending`, JEV `labelled, registry updated`, then the engine's decision (`label_ready`) |
| 5 | Device 3 · refused (no PQ support) | starts the Classical-only firmware build; it opens `infusion-pump-status`, which needs PQ | `stream_refused reason_code=peer_cannot_pq` (a refusal is this step's success) |

A button is **idle → running (spinner, disabled) → done ✓ / failed ✗**. The state comes from the bridge, not from the
click. A failed button shows the real error line (a gateway log line, the device's last error line, or the connection
error) and can be clicked again. **Reset** (top right) stops every device process and clears the screen; the gateway
keeps running (what it logged at start-up, i.e. its servers and JEV, is kept). `--reset-gateway` plus a
`gateway.restart` command in `config/scenarios/live.json` can restart the gateway as well.

With the gateway stopped, any button fails immediately with the real connection error
(`gateway .../gw.sock: [Errno 111] Connection refused`), and the status bar shows "gateway down".

### The screen
- **Top row:** the 5 scenario buttons; **Reset**; the bridge connection (LIVE ● / disconnected).
- **Metrics row** (each tile names its source; "—" until a log line produces the number):
  handshake time per session (`[STATS] handshake`, the gateway's own clock) · rekey latency (`rekeyed in N ms`, the
  gateway's own measure) · crypto call p50/p95 per engine and backend, FPGA or software (`[STATS] hal`) ·
  throughput per stream and total, bytes/s and records/s, with 60 s sparklines (`[STATS] traffic`; rates are the change
  between two lines, over the bridge's clock) · JEV labelling time (bridge clock between the `jev_start` and `jev_done` lines).
- **Stage** (devices → gateway modules → servers + JEV): a device card appears when its handshake is logged; stream
  chips appear per `stream_open` with the status the gateway gave them; the session badge turns PQ on `rekey_done`;
  gateway modules light on the matching events (the last one stays lit until another event replaces it); server links
  follow what the `[ROUTER]` lines say.
- **Live log:** every raw line from every source, tagged `[gateway] [server-a] [server-b] [dev-1..3] [jev]`, coloured by
  kind (blue handshake, amber decision, orange rekey, purple JEV, red refusal/error, grey `[STATS]`, green links). Filter:
  all / gateway / servers / devices / jev; "no stats" hides the `[STATS]` lines. It scrolls itself; it **pauses while
  the mouse is over it** and when you scroll up. Hover a line for the full text.
- **Status bar:** bridge connection, gateway up/down, active sessions, streams per mode (Classical / PQ / held / refused),
  JEV state, and the last key event as one line built from its fields (`ESP32-01 stream 3 ecg-waveform-stream: ρ=2.10 → PQ, held for rekey`).

Lines pass through a filter before they reach the page: key material (`[HEX]` dumps, secrets, shared secrets) is dropped,
and the JEV URL is replaced by `[redacted]`. **Server and device lines carry the data records** (synthetic on the PC rig).
With real patient data on the lab network, do not show the log panel unfiltered on a projector.

---

## 2. On the lab hardware (KR260 + ESP32s + servers + JEV)

### 2.1 What runs where
| Where | What | Log read by the bridge |
|---|---|---|
| KR260 | the router gateway **with `PQ_STATS=1`**, `PQ_LOG_BRIEF=1`, `--router`, `--manifest-dir`, `--servers`, `--jev-script ...` | `gateway`: `/tmp/gw.log` (ssh tail) |
| server machines | `server <port> --router --echo` | `server-a`, `server-b` (ssh tail) |
| GPU PC | the JEV labeller; the gateway reaches it through `JEV_URL` | `jev`: the gateway's JEV work dir (`label-*.log`) |
| 3 × ESP32 | the device firmware | `dev-1`, `dev-2`, `dev-3`: the serial or UART log, made available as a file or command |
| this PC | the bridge and Chrome | |

Start the gateway like this on the KR260 (see `scripts/demo_full.sh` for the full command line), with its stdout in a file
the bridge can tail: `PQ_STATS=1 PQ_LOG_BRIEF=1 stdbuf -oL ./gateway --router ... > /tmp/gw.log 2>&1`.

### 2.2 Configure (the only two files to edit)
1. **`config/topology.json`**: `devices[].cert` / `servers[].cert` are the certificate names (CN) the gateway logs;
   `display` is the label on screen. `sources`: replace `KR260_HOST`, `SERVER_A_HOST`, ... and the users and paths. The
   bridge runs `ssh -o BatchMode=yes HOST tail -n +1 -F PATH`, so set up key-based ssh from this PC first
   (`ssh-copy-id ubuntu@KR260_HOST`; `ssh ubuntu@KR260_HOST true` must ask for nothing). A source marked `"optional": true` is
   skipped while its host is a placeholder. For an ESP32 on a USB serial port use a `cmd` source, e.g.
   `{"kind": "cmd", "argv": ["python3", "-c", "..."]}` or `--source "dev-1=cmd:cat /dev/ttyUSB0"`.
2. **`config/scenarios/live.json`**: each step has a `pc` start (the PC rehearsal) and a **`board` start** (placeholders:
   `http://ESP32_01_HOST/trigger`, ...). A `board` start is `{"kind": "http", "url": ..., "body": ...}` or
   `{"kind": "serial", "port": "/dev/ttyUSB0", "text": "..."}`. Fill in how your firmware is told to connect / open a stream.
   Also set the gateway probe (`gateway.probe`, `{"kind": "tcp", "host": ..., "port": ...}` or a unix socket) so a stopped
   gateway is reported at once. **The ESP32 firmware has no such trigger today**; until it has, steps 2 and 3 need one (that is
   the one thing the board side still needs, see section 5).

### 2.3 Run
```bash
cd demo-ui
python3 -m bridge.bridge live --scenario live --target board
```
Open http://localhost:8080. `--var NAME=value` overrides the `{NAME}` placeholders of the scenario file;
`--record NAME` records the run to `recordings/NAME.jsonl`.

---

## 3. Developer tools (not part of the demo)

- **Replay** (no buttons, no controls): `python3 -m bridge.bridge replay recordings/full-demo-pc.jsonl [--speed 2]` feeds a
  recorded run through the same core; `... --dump` prints the final screen state and log as JSON. A raw gateway log works
  too (`replay tests/fixtures/router-streams.gateway.log`). Use it to develop the page and in tests.
- **Tests:** `cd demo-ui && python3 -m unittest discover tests` (real gateway logs as fixtures; scenario done/fail detection
  with a fake process and clock).
- **Static screenshot:** `bridge replay X --dump > web/states/x.json`, then open `web/index.html?state=states/x.json`
  through any static server (`python3 -m http.server --directory web`).
- **Timing instrumentation** is the gateway's `PQ_STATS=1` (off by default): `[STATS] hal ...` (crypto call p50/p95),
  `[STATS] traffic ...` (bytes/records per stream), `[STATS] handshake ...` (a device's handshake time). See
  `demo-ui/docs/LOG_FORMATS.md`.

---

## 4. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| page says "Connecting to the bridge…" | the bridge is not running, or another program holds port 8080 (`--port 8090`). On Windows with WSL, a leftover Windows process on 8080 hides the WSL one: use another port. |
| `gateway down` and every button fails | the gateway is not listening; the error text is the real connection error. Start the gateway; the status bar updates within a second. |
| a button stays "running" then fails after its timeout | the expected log line never came: the failure text says which one (`no stream_accept ... after 30 s`) and shows the device's last error line. Check the log panel for that device. |
| Step 2 / 3 stay disabled | step 1 is not done, or its device process ended (the gateway closed the session). Click **Reset**, then step 1 again. |
| metrics show "—" | the line that produces them has not been logged: `[STATS]` lines need `PQ_STATS=1` on the **gateway** (and `--aes-hw`/`--keccak` only change which backend is reported). |
| a device card does not appear | its certificate name is not what `topology.json` / the gateway log says; the card uses the name the gateway logs. |
| `python3` not found (Windows PowerShell) | use `python` instead of `python3` there. |
| stale state after a crash | click **Reset**, or restart the bridge (it reads the logs from the start). |

---

## 5. Needs hardware or a team decision

- **ESP32 trigger.** The firmware has no way to be told "open this stream now"; the `board` starts in `live.json` are
  placeholders. The PC rig uses `server --cmd-stdin` (a stdin line, `open TYPE`), which is a PC-side addition and does not change
  the gateway or the wire protocol.
- **KR260 check:** with `PQ_STATS=1` on the board, the AES DMA p50 for 256 B should be close to the 20 µs measured in
  `docs/hw_runs/20261121_kr260_combined/k12/k12_sweep.log`; the screen shows whatever the board logs.
- **JEV on the real labeller** is slower and may answer differently from the mock (the PC rig's 200 ms).
- **Handshake time** is logged by the gateway only with `PQ_STATS=1` (`[STATS] handshake`); the single-session gateway's
  `[TIMING]` line is also read.
