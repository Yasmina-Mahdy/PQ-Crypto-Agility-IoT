# demo-ui: the PoC demo screen

A full-screen **live control panel** for the demo (3 ESP32s → KR260 gateway → 2 servers, JEV). Five buttons make real
things happen (a device process is started, or a board is triggered), and the screen shows only what the gateway, the
servers and the devices log: stage, live log, metrics, status bar. Nothing is scripted or hard-coded; a number that no log
line has produced yet shows "—". Python 3 standard library and plain HTML/CSS/JS: no install, no build step, works offline.

```bash
make demo-live                 # (repo root, Linux/WSL) gateway + servers + JEV + this UI at http://localhost:8080
python3 -m unittest discover tests                  # (in demo-ui/) tests on real gateway logs and the scenario logic
```

| | |
|---|---|
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | how to start everything (PC rehearsal and the lab hardware), what each button does, troubleshooting: **start here** |
| [docs/LOG_FORMATS.md](docs/LOG_FORMATS.md) | every log line the bridge reads, with its source file:line |
| [docs/mockup.html](docs/mockup.html) | the approved design of the stage (the stage layout is kept) |
| [docs/DEMO_UI_IMPLEMENTATION_BRIEF.md](docs/DEMO_UI_IMPLEMENTATION_BRIEF.md) | the original brief (the playback / story design in it is superseded by the live control panel) |
| [docs/screens/](docs/screens/) | screenshots of the live panel (all five buttons done; gateway stopped: a failed button with the real error) |
| `../docs/HANDBOOK.md` | the system (sections 4–10, 13, 15, 20, 21) |

```
bridge/   parse.py (line -> event), state.py (reducer), facts.py (one-line facts, log colours), live.py (the core:
          sources in, state + log + derived events out), scenarios.py (the buttons: start a step, judge it by the logs),
          sources.py (file / ssh / command / directory), server.py (HTTP + SSE), bridge.py (live | replay)
config/   topology.json (display names, log sources), scenarios/live.json (the 5 buttons: start, done, fail, timeout)
web/      index.html, app.css, app.js, fonts/
tests/    fixtures/ (real gateway logs), test_parse.py, test_state.py, test_scenarios.py
recordings/  full-demo-pc.jsonl (an older PC recording, used by `bridge replay`, the developer tool)
```
