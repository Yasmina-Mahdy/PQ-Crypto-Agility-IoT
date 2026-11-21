#!/usr/bin/env python3
"""Run one command and record everything about it.

    python3 tools/record_run.py --exp X3 --label "H on SX, run 1" \
        --hash data/catalogue_v2/medical_catalogue_v2.json --hash risk_v2/config/policy.json \
        --out results/X3/H_run1.csv \
        -- python3 tools/risk_v2/jev/some_experiment.py --set SX ...

Creates runs/<UTC time>_<exp>_<slug>/ with:
  cmd.json     the argv, working directory, label
  stdout.log   everything the command printed (also echoed live)
  stderr.log
  meta.json    git commit/branch/dirty state + diff hash, host, python, hashes of every --hash file and every
               --out file after the run, selected environment variables, start/end time, duration, exit code,
               and is_mock (true if the JEV endpoint looks like the mock server)
and appends one line to runs/RUNLOG.md. The command runs from argv, never through a shell; use
`-- bash -c "..."` explicitly when a pipeline is needed (it is then recorded as such).
"""
import argparse, datetime as dt, hashlib, json, os, platform, re, socket, subprocess, sys, threading, time

ENV_KEEP = ["JEV_URL", "PQ_PKI_DIR", "RV2_STAGE_TIMING", "CUDA_VISIBLE_DEVICES", "KECCAK_HW", "PROFILE", "EVAL_PROFILE"]
MOCK_HINTS = (":8792", "mock")


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError as e:
        return f"unreadable: {e.strerror}"


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:
        return ""


def tee(stream, path, echo):
    with open(path, "wb") as f:
        for line in iter(stream.readline, b""):
            f.write(line)
            f.flush()
            echo.buffer.write(line)
            echo.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exp", required=True, help="experiment id, e.g. X3")
    ap.add_argument("--label", required=True, help="one line saying what this run is")
    ap.add_argument("--hash", action="append", default=[], help="input file to hash before the run (repeatable)")
    ap.add_argument("--out", action="append", default=[], help="output file to hash after the run (repeatable)")
    ap.add_argument("--runs-dir", default="runs")
    ap.add_argument("--dry-run", action="store_true", help="mark as harness check: never a result")
    ap.add_argument("--mock-ok", metavar="REASON",
                    help="the mock JEV is used on purpose and JEV's answers are NOT what is measured "
                         "(system K, the X6 JEV-down timing). The reason is recorded.")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if not cmd:
        ap.error("give the command after --")

    start = dt.datetime.now(dt.timezone.utc)
    slug = re.sub(r"[^a-z0-9]+", "-", a.label.lower()).strip("-")[:40]
    rdir = os.path.join(a.runs_dir, f"{start:%Y%m%dT%H%M%SZ}_{a.exp}_{slug}")
    os.makedirs(rdir, exist_ok=False)
    env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
    is_mock = any(h in os.environ.get("JEV_URL", "") for h in MOCK_HINTS) or "mock_jev" in " ".join(cmd)
    diff = git("diff", "HEAD")
    meta = {
        "exp": a.exp, "label": a.label, "dry_run": a.dry_run, "is_mock": is_mock, "mock_ok_reason": a.mock_ok,
        "reportable": (not a.dry_run) and (not is_mock or bool(a.mock_ok)),
        "argv": cmd, "cwd": os.getcwd(),
        "git": {"commit": git("rev-parse", "HEAD"), "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
                "dirty": bool(git("status", "--porcelain")), "diff_sha256": hashlib.sha256(diff.encode()).hexdigest() if diff else None},
        "host": {"hostname": socket.gethostname(), "platform": platform.platform(), "machine": platform.machine(),
                 "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "env": env, "inputs": {p: sha256(p) for p in a.hash},
        "start_utc": start.isoformat(),
    }
    if diff:
        with open(os.path.join(rdir, "git_diff.patch"), "w") as f:
            f.write(diff)
    with open(os.path.join(rdir, "cmd.json"), "w") as f:
        json.dump({"argv": cmd, "cwd": os.getcwd(), "label": a.label}, f, indent=1)

    t0 = time.monotonic()
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        meta.update(exit_code=None, error=str(e))
        rc = 127
    else:
        th = [threading.Thread(target=tee, args=(p.stdout, os.path.join(rdir, "stdout.log"), sys.stdout)),
              threading.Thread(target=tee, args=(p.stderr, os.path.join(rdir, "stderr.log"), sys.stderr))]
        [t.start() for t in th]
        rc = p.wait()
        [t.join() for t in th]
        meta["exit_code"] = rc
    meta["duration_s"] = round(time.monotonic() - t0, 3)
    meta["end_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    meta["outputs"] = {p: sha256(p) for p in a.out}
    with open(os.path.join(rdir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)

    log = os.path.join(a.runs_dir, "RUNLOG.md")
    new = not os.path.exists(log)
    with open(log, "a") as f:
        if new:
            f.write("# Run log (append-only, written by record_run.py)\n\n| start (UTC) | exp | label | exit | s | reportable | dir |\n|---|---|---|---|---|---|---|\n")
        flag = ("yes (mock on purpose)" if is_mock else "yes") if meta["reportable"] else ("dry-run" if a.dry_run else "MOCK")
        f.write(f"| {start:%Y-%m-%d %H:%M:%S} | {a.exp} | {a.label} | {meta.get('exit_code')} | {meta['duration_s']} | {flag} | `{rdir}` |\n")
    print(f"\n[record_run] {rdir}  exit={meta.get('exit_code')}  reportable={meta['reportable']}", file=sys.stderr)
    sys.exit(rc if isinstance(rc, int) else 1)


if __name__ == "__main__":
    main()
