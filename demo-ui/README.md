# demo-ui: the PoC demo screen

A full-screen web page that shows the gateway working end to end (3 ESP32s → KR260 gateway → 2 servers, JEV), live
or from a recording. Everything on it comes from what the gateway logs. Python 3 standard library and plain
HTML/CSS/JS: no install, no build step, works offline.

```bash
cd demo-ui
python3 -m bridge.bridge replay recordings/full-demo-pc.jsonl --scenario full-demo   # then open http://localhost:8080
python3 -m unittest discover tests                                                     # 50 tests on real gateway logs
```

| | |
|---|---|
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | how to rehearse, record, present and run it live: **start here** |
| [docs/LOG_FORMATS.md](docs/LOG_FORMATS.md) | every log line the bridge reads, with its source file:line |
| [docs/mockup.html](docs/mockup.html) | the approved design (open it in a browser, `?step=1`…`11`) |
| [docs/DEMO_UI_IMPLEMENTATION_BRIEF.md](docs/DEMO_UI_IMPLEMENTATION_BRIEF.md) | the brief this was built from |
| [docs/screens/](docs/screens/) | screenshots of five of the 11 states, from the PC rehearsal recording |
| `../docs/HANDBOOK.md` | the system (sections 4–10, 13, 15, 20, 21) |

```
bridge/   parse.py (line -> event), state.py (reducer), story.py (key moments, captions, spotlight),
          sources.py (file / ssh / command / directory), server.py (HTTP + SSE), bridge.py (live | replay | record)
config/   topology.json (names, log sources, board reference values), scenarios/full-demo.json (chapters)
web/      index.html, app.css, app.js, fonts/
tests/    fixtures/ (real gateway logs), test_parse.py, test_state.py, test_story.py
recordings/  full-demo-pc.jsonl (PC rehearsal of scripts/demo_full.sh)
```
