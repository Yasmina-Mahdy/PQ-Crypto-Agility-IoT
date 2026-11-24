#!/usr/bin/env bash
# Item 4: why did the morning harness (tools/pq_benchmark.py, sudo, unpinned) give baseline OpenSSL encrypt 13-44 % slower than the afternoon
# direct pqbench run (normal user, taskset -c 2) on the same build? Back to back, interleaved twice, the SAME pqbench binary, sizes 16 / 1024 /
# 65536 B, encrypt, 1 session, 5 repeats of 0.3 s, backend openssl (baseline). Variants:
#   H_root      sudo python3 tools/pq_benchmark.py --only aes_grid (the morning's way: the harness runs pqbench, unpinned)
#   D_root      sudo pqbench run (direct), unpinned
#   D_root_c2   sudo pqbench run, taskset -c 2
#   D_user      pqbench run as the normal user, unpinned
#   D_user_c2   pqbench run as the normal user, taskset -c 2 (the afternoon's way)
# For every direct variant also `perf stat -e cycles,instructions,task-clock` (user+kernel) of the whole process: equal instructions and
# different cycles = same work running slower (frequency / contention / memory); different instructions = a different code path.
# Also recorded: the environment each variant sees (env, OPENSSL_*), the CPU each ran on, cpufreq (none on this board), and the
# baseline line (OPENSSL_armcap / armcap_P / verified). Run as the NORMAL user (the sudo variants call sudo -n). Repo root.
set -u
R=docs/hw_runs/2026-11-24_kr260_c_baseline_mismatch; mkdir -p $R/raw
BIN=build/pqbench/pqbench; P=/usr/lib/linux-tools/6.8.0-1029-xilinx/perf
A="run --board kr260_combined --op aes --backend openssl --sizes 16,1024,65536 --sessions 1 --variants enc:0:a --seconds 0.3 --repeats 5"
{ date -u; git rev-parse --short HEAD; uname -a; echo "cpufreq: $(ls /sys/devices/system/cpu/cpu0/cpufreq 2>&1 | head -1)";
  echo "--- user env (OPENSSL/PQ/LD)"; env | grep -E "^(OPENSSL|PQ_|LD_|HOME|USER)" | sort;
  echo "--- sudo env (OPENSSL/PQ/LD)"; sudo -n env PQ_BOARD=kr260_combined env | grep -E "^(OPENSSL|PQ_|LD_|HOME|USER)" | sort;
  echo "--- loaded config: OPENSSL_CONF unset in both; static libcrypto, no providers"; } > $R/environment.txt 2>&1
run_direct() {   # name, prefix (sudo or empty), pin (taskset args or empty), round
  local n=$1 pre=$2 pin=$3 r=$4 f=$R/raw/${1}_r$4
  $pre env PQ_BOARD=kr260_combined $pin $P stat -x, -e cycles,instructions,task-clock -o $f.perfstat -- $BIN $A > $f.csv 2> $f.err
  echo "$n round $r rc=$?"
}
for r in 1 2; do
  sudo -n env SODIUM_DIR=$HOME/PQ-Crypto-Agility-IoT/extern/libsodium/install OQS_DIR=$HOME/PQ-Crypto-Agility-IoT/extern/liboqs/build \
      python3 tools/pq_benchmark.py --board kr260_combined --no-build --only aes_grid --sizes 16,1024,65536 --sessions 1 --repeats 5 --seconds 0.3 \
      --out $R/raw/H_root_r$r --bitstream /lib/firmware/xilinx/combined/combined.bit.bin > $R/raw/H_root_r$r.console 2>&1
  echo "H_root round $r rc=$?"
  run_direct D_root    "sudo -n" ""              $r
  run_direct D_root_c2 "sudo -n" "taskset -c 2"  $r
  run_direct D_user    ""        ""              $r
  run_direct D_user_c2 ""        "taskset -c 2"  $r
done
sudo -n chown -R "$(id -u):$(id -g)" $R
python3 - $R <<'PY'
import csv, glob, os, re, statistics as st, sys
R = sys.argv[1]
out = []
def rows_of(path):
    return [r for r in csv.reader(open(path)) if r and r[0] == "ROW"]
for f in sorted(glob.glob(R + "/raw/D_*_r*.csv")):
    name = os.path.basename(f)[:-4]
    g = {}
    for r in rows_of(f): g.setdefault(int(r[6]), []).append(float(r[12]))
    ps = {}
    for l in open(f[:-4] + ".perfstat"):
        p = l.strip().split(",")
        if len(p) > 2 and p[2] in ("cycles", "instructions", "task-clock"): ps[p[2]] = float(p[0]) if p[0] not in ("<not counted>", "<not supported>") else None
    ipc = ps["instructions"] / ps["cycles"] if ps.get("cycles") and ps.get("instructions") else None
    ghz = ps["cycles"] / (ps["task-clock"] * 1e6) if ps.get("cycles") and ps.get("task-clock") else None
    for s, v in sorted(g.items()):
        out.append(dict(variant=name, size=s, MBps_median=round(st.median(v), 2), MBps_min=round(min(v), 2), MBps_max=round(max(v), 2),
                        process_instructions=ps.get("instructions"), process_cycles=ps.get("cycles"), IPC=round(ipc, 3) if ipc else "",
                        effective_GHz=round(ghz, 3) if ghz else ""))
for d in sorted(glob.glob(R + "/raw/H_root_r*")):
    if not os.path.isdir(d): continue
    for r in csv.DictReader(open(d + "/summary.csv")):
        if r["section"] == "aes_grid" and r["backend"] == "openssl" and r["sessions"] == "1":
            out.append(dict(variant=os.path.basename(d), size=int(r["size_bytes"]), MBps_median=round(float(r["median"]), 2),
                            MBps_min=round(float(r["min"]), 2), MBps_max=round(float(r["max"]), 2), process_instructions="", process_cycles="", IPC="", effective_GHz=""))
with open(R + "/comparison.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(out[0])); w.writeheader(); w.writerows(sorted(out, key=lambda x: (x["size"], x["variant"])))
for o in sorted(out, key=lambda x: (x["size"], x["variant"])): print(o)
PY
grep -h "pq-baseline" $R/raw/*.err $R/raw/H_root_r1/run.log 2>/dev/null | sort -u
