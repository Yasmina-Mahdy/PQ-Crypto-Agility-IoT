#!/usr/bin/env python3
"""Drive the demo bridge over HTTP exactly as the UI buttons do: Reset, then scenarios 1..5 in order, each until it ends (or 240 s)."""
import json, sys, time, urllib.request
B = "http://localhost:8080"
def post(m):
    r = urllib.request.Request(B + "/control", data=json.dumps(m).encode(), headers={"Content-Type": "application/json"})
    try: return json.load(urllib.request.urlopen(r, timeout=10))
    except urllib.error.HTTPError as e: return json.load(e)
def state(): return json.load(urllib.request.urlopen(B + "/api/state", timeout=10))
out = sys.argv[1]
log = open(out, "w")
def w(x): print(x, flush=True); log.write(x + "\n"); log.flush()
w("%s reset -> %s" % (time.strftime("%H:%M:%S"), post({"action": "reset"})))
time.sleep(8)
for n in range(1, 6):
    w("%s run %d -> %s" % (time.strftime("%H:%M:%S"), n, post({"action": "run", "scenario": n})))
    t0 = time.time(); last = None
    while time.time() - t0 < 240:
        st = state(); step = st["scenarios"]["steps"][n - 1]
        if step["status"] != last: w("   status %s waiting_for=%s" % (step["status"], step.get("waiting_for"))); last = step["status"]
        if step["status"] not in ("idle", "running", "waiting", "queued", "pending"): break
        time.sleep(1)
    st = state(); step = st["scenarios"]["steps"][n - 1]
    w("STEP %d %-45s status=%s outcome=%s error=%s dur_ms=%s" % (n, step["title"], step["status"], json.dumps(step.get("outcome"))[:200], step.get("error"), step.get("dur_ms")))
    w("   gateway status: %s" % json.dumps(st["status"])[:300])
    time.sleep(3)
json.dump(state(), open(out.replace(".txt", "_final_state.json"), "w"), indent=1)
