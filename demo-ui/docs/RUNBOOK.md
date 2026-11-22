# PoC Demo UI: runbook

For whoever runs the demo screen: rehearsing on one PC, recording a run, presenting it, and running it live on the
lab hardware. Everything is run from the repo. The UI needs only **Python 3** (standard library) and **Chromium or
Chrome**. No `pip` or `npm` install, and no internet (the fonts are in `web/fonts/`).

```
gateway stdout ─┐
server logs ────┼─> bridge (parse -> events -> state + story) ─> http://localhost:8080 (Server-Sent Events)
JEV label files ┘        └─> recordings/<name>.jsonl   (record)      replay: recording ─> same bridge ─> same page
```

The page only shows what the gateway logged. It cannot tell a live run from a replay: the same events go through
the same code either way.

---

## 1. Quick start (2 minutes, no hardware)

```bash
cd demo-ui
python3 -m bridge.bridge replay recordings/full-demo-pc.jsonl --scenario full-demo
```
Open **http://localhost:8080** in Chromium and press **F** (full screen). Press **→** to step through the demo.

Any gateway log works too, without a recording:
```bash
python3 -m bridge.bridge replay tests/fixtures/router-streams.gateway.log
```

---

## 2. One-time setup on the lab Ubuntu PC

1. **Python 3.8+** and **Chromium** (`sudo apt install chromium-browser`, or Google Chrome). Nothing else.
2. **`config/topology.json`**: this is the only file to edit.
   - `devices[].cert` / `servers[].cert` must be the **certificate names** (CN) the gateway logs, e.g. `device-01`.
     `display` and `role` are what the audience sees ("ESP32-01", "Bedside monitor").
   - `types` gives friendly names for stream types ("ECG waveform").
   - `sources`: for a live run, where each log is. Replace `KR260_HOST`, `SERVER_A_HOST`, ... and the users and paths.
     The bridge runs `ssh -o BatchMode=yes HOST tail -n +1 -F PATH`, so **set up key-based ssh** from this PC to each
     host first (`ssh-copy-id ubuntu@KR260_HOST`, then check that `ssh ubuntu@KR260_HOST true` asks for nothing).
     A source marked `"optional": true` is skipped while its host is still a placeholder.
   - `reference`: board measurements shown when a run has no `[STATS]` lines (each names its source file).
3. Check the install: `python3 -m unittest discover tests` (from `demo-ui/`) must print `OK`.

---

## 3. The demo scenario (what the audience sees)

One continuous run in router mode: three devices, one KR260 gateway, two servers, JEV. The chapter buttons at the
top jump between the parts. Next / Back (or → / ←) step between **key moments**. These are the 11 dots under the
caption, and the 11 states of the approved mockup (`docs/mockup.html`).

| # | Chapter | Key moment | Spotlight (right panel) |
|---|---|---|---|
| 1 | 1 · Normal session | ESP32-01 (bedside monitor) says hello, offers Classical + PQ | handshake ladder, step 1 |
| 2 | | keys swapped, certificates checked: connected | handshake ladder, all done |
| 3 | | heartbeat stream: ρ ≈ 0.001, **Classical is enough** | ρ breakdown |
| 4 | | first readings flow, encrypted by the crypto hardware | crypto path + call time |
| 5 | 2 · Escalation | the monitor opens an ECG stream: ρ ≈ 20, **needs PQ**, stream held | ρ breakdown |
| 6 | | live rekey to ML-KEM-768, same connection | rekey ladder |
| 7 | | done: quantum-safe, 0 messages lost | before / after |
| 8 | 3 · Unknown data | ESP32-02 (pulse oximeter) opens an `undefined` stream; JEV labels it | JEV panel |
| 9 | | registry updated; the same ρ rule decides: PQ | ρ breakdown (registry updated) |
| 10 | 4 · Refused | ESP32-03 (infusion pump, Classical-only firmware) asks for data that needs PQ: refused | refusal |
| 11 | Performance | all sessions, crypto call times, FPGA vs software share | performance |

The key moments are found from the events, so another run of the same scenario gives the same 11. A key moment is
the *first* time something happens. A second device doing the same thing is shown but is not a new moment.

---

## 4. Rehearse on one PC (no board, no ESP32, no GPU)

From the repo root, in Linux or WSL, with the dependencies that `make test-router-streams` needs:
```bash
make demo-full DEMO_ARGS="--ui"                         # run the scenario and watch it live: http://localhost:8080
make demo-full DEMO_ARGS="--record full-demo-pc"        # ... and record it to demo-ui/recordings/full-demo-pc.jsonl
make demo-full DEMO_ARGS="--record take2 --gap 30"      # slower: 30 s between chapters (default 20)
```
`scripts/demo_full.sh` builds a fresh PKI and the binaries in `build/demo-full/`, starts a mock JEV, server-a,
server-b and the router gateway (`PQ_STATS=1`, `PQ_LOG_BRIEF=1`, fixed `--now`, `--aes-hw`), then the three device
stand-ins on a timeline:

| time | device | how it is run |
|---|---|---|
| 0 | device-01 / ESP32-01 | `server.c --l2 ... --open-stream device-heartbeat --open-stream ecg-waveform-stream@GAP` (the ECG opens GAP s into the same session) |
| 2·GAP | device-02 / ESP32-02 | `--open-stream device-heartbeat --open-undefined "oxygen-saturation-trend:pulse oximeter:spo2,heart_rate,patient_id:ICU@4"` |
| 4·GAP | device-03 / ESP32-03 | `tools/l2_device_pc.c` with the device firmware's session code built **without** `DEVICE_PQ_KEM` (the Classical-only firmware profile), `--open-stream infusion-pump-status` |

Logs: `build/demo-full/gw.log` (gateway), `server-a.log`, `server-b.log`, `device-0N.log`, `jev/label-*.log`.
`--jev real` uses the real labeller instead of the mock (set `JEV_URL`). The URL is never shown on screen.

On a PC there is no FPGA: the crypto boxes say "not in use (software)" and the call times are software times. That
is correct. Present the hardware numbers from a board run (section 6) or from the reference values.

---

## 5. Present a recording (recommended for the talk)

```bash
cd demo-ui
python3 -m bridge.bridge replay recordings/full-demo-pc.jsonl --scenario full-demo
```
Open **http://localhost:8080** in Chromium and press **F** for full screen. The page scales to any screen (designed for
1600×900, fine on 1920×1080). Before going on stage, run through it once and press **Home** to go back to the start.

### Controls

| | mouse | keyboard |
|---|---|---|
| next / previous key moment | **›** / **‹** | **→** or **Space** or **PageDown** / **←** or **PageUp** |
| play / pause (recorded timing) | ▶ / ❚❚ | **P** or **Enter** |
| jump to a chapter | the buttons at the top | **1** … **5** |
| jump to any key moment | click a dot under the caption | |
| speed | 0.5× · 1× · 2× (bottom right) | |
| pause at key moments on/off | "pause at key moments" (bottom right) | |
| Story / Engineer view | the switch at the top right | **E** |
| full screen | | **F** |
| back to the start | | **Home** |

- **Play** runs the recording with its real timing, waits of more than 4 s shortened to 4 s (`--max-gap`), and stops
  at each key moment while "pause at key moments" is on. Press Play again to continue.
- **Story** is for the audience: plain captions, no log lines. **Engineer** adds the gateway's own lines (the line
  behind the current moment, and the last few lines) for questions from technical reviewers.
- A presenter clicker that sends PageDown / PageUp works as Next / Back.

Useful options: `--speed 2` (start at 2×), `--no-pause` (Play runs through), `--port 8081`, `--host 0.0.0.0` (show it
on another machine on the lab network; the default serves this PC only).

---

## 6. Run it live on the lab hardware

Only for a live show or to record a hardware take. Present from a recording if anything is uncertain.

1. **Gateway on the KR260**, piped to a file the bridge can follow (stdout *and* stderr):
   ```bash
   export PQ_PKI_DIR=... PQ_LOG_BRIEF=1 PQ_STATS=1 PQ_BOARD=kr260_combined JEV_URL=http://<gpu-pc>:8791/v1/systemone
   stdbuf -oL -eL ./gateway --router --l2 <iface> --servers servers.txt \
       --manifest-dir manifests --manifest-issuer-pk manifests/issuer.pk \
       --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-work /home/ubuntu/jev-work \
       --now 2026-11-22 --aes-hw 2>&1 | tee /tmp/gw.log
   ```
   `manifests/` holds one signed manifest per device, named by its certificate (`device-01.json`, ...), with the same
   stream types as `scripts/demo_full.sh` (`scripts/rv2_test_manifest.sh` makes them; device-03's class is
   `infusion-pump`).
2. **Servers** (server-a, server-b): `./server 9000 --router --echo 2>&1 | tee /tmp/srv.log`.
3. **ESP32s**: the `esp32_l2spike` firmware with the stream layer on (`CONFIG_L2_STREAMS=y`):
   ESP32-01 `CONFIG_L2_STREAM_TYPES="device-heartbeat,ecg-waveform-stream"`, a PQ profile;
   ESP32-02 `"device-heartbeat"` + `CONFIG_L2_UNDEFINED_SPEC="oxygen-saturation-trend:pulse oximeter:spo2,heart_rate,patient_id:ICU"`;
   ESP32-03 `sdkconfig.profile.classical` + `"infusion-pump-status"`. Power them on one at a time, in that order.
4. **Bridge on the lab PC** (sources from `config/topology.json`):
   ```bash
   cd demo-ui
   python3 -m bridge.bridge live --scenario full-demo --record full-demo-kr260
   ```
   The page shows **LIVE**. Next / Back / Play are off in a live run. Stop with Ctrl-C; the recording is complete up to
   that moment and replays like any other.

PC-only live run (gateway and devices on the same PC): `python3 -m bridge.bridge live --source gateway=file:/path/gw.log`
(add `--source server-a=file:...`, `--source jev=dir:/path/jev-work,label-*.log`).

---

## 7. Where each number on screen comes from

| on screen | from |
|---|---|
| device state, pills, stream chips | `[RV2] ev=session_open / stream_open / stream_pending / stream_refused / escalation_done`, `[ROUTER] device ... connected` |
| ρ, p_q, q, L, tier | the decision line itself (`ev=stream_open ... rho=`) |
| handshake ladder | `GATEWAY Step N` lines (and `supported KEM`, `locked KEM`, the certificate check) |
| rekey time | `[ROUTER] ... rekeyed in N ms` |
| JEV answer (tier, horizon, ...) | `label-N.log` in the gateway's `--jev-work` directory (source `jev`) |
| server links | `[ROUTER] ... connection up / idle / lost` and the route lines |
| crypto call time, FPGA vs software | `[STATS] hal ...` (`PQ_STATS=1`). Without it: the board reference values, marked * |
| throughput per stream | `[STATS] traffic ...` (`PQ_STATS=1`). Without it: messages relayed per device |
| messages lost | `[ROUTER] ... dropped` lines (0 if none) |

Every log line and its source location: `docs/LOG_FORMATS.md`. The policy and registry values are **demonstration
values** until the data owner signs them off. The ρ panel says so.

---

## 8. Troubleshooting

| symptom | fix |
|---|---|
| page says "Connecting to the bridge…" | the bridge is not running, or a different port: start it, reload |
| `OSError: [Errno 98] Address already in use` | another bridge is running: stop it, or use `--port 8081` |
| live: nothing appears | `ssh HOST tail -n 5 /tmp/gw.log` from this PC must work without a password; is the gateway piped to that file with `2>&1`? |
| live: devices appear late or out of order | the gateway was started without `stdbuf -oL` (its output is buffered) |
| a device shows its certificate name, not "ESP32-0N" | its `cert` in `topology.json` does not match the CN the gateway logs |
| crypto panel shows values with * | the run had no `[STATS]` lines: start the gateway with `PQ_STATS=1` |
| `--dump` / captions show odd characters on Windows | use Windows Terminal or `chcp 65001` (the bridge writes UTF-8) |
| replay too slow / fast | speed buttons, or `--speed`, `--max-gap 2000` |

Check a recording without a browser: `python3 -m bridge.bridge replay REC.jsonl --scenario full-demo --dump --at 5`
prints the state at key moment 5 as JSON.

---

## 9. Needs hardware or a team decision

1. **ESP32-01 opening the ECG later.** The PC stand-in opens it `GAP` seconds into the session (`TYPE@SECONDS`, added to
   `server.c` for the demo). The ESP32 firmware (`esp32_l2spike`) opens all its streams right after the handshake.
   On hardware the ECG then escalates seconds after joining, which is the same story but less spread out, unless the
   firmware gets a delayed-open option.
2. **KR260 numbers.** The AES DMA p50 for 256 B records "close to the measured 20 µs" (brief prompt 5) can only be
   checked on the board: run section 6 with `PQ_BOARD=kr260_combined` and read the `[STATS] hal engine=aes
   backend=dma` lines. PC runs show software times.
3. **The "where the time goes" bar** (copy in / hardware / copy out) of the mockup: no 256 B breakdown exists in
   `docs/hw_runs/`. It is drawn only if `reference.aes_breakdown_256` is filled in with a measured source.
4. **Real JEV.** The rehearsal uses the mock labeller. With the real one (`--jev real`), labelling takes about 1.3–1.8 s
   and its answer may differ from the mock's.
5. **Policy values** are placeholders until the data owner confirms them (HANDBOOK section 18).
