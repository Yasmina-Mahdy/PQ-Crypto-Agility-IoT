# Build and run

## Building

Prerequisites: `build-essential cmake ninja-build autoconf automake libtool`; liboqs and libsodium from `extern/`
(`make deps-liboqs deps-libsodium`); PQ certificates need `make deps-oqsprovider` on OpenSSL < 3.5; device and
router tests need `make deps-wolfssl`.

```bash
make pki-demo                                 # demo PKI (auto-approved) -> pki/, trust/generated/
make server gateway rv2_manifest_tool ca_tool # nodes + manifest signer
make KECCAK_HW=0 gateway                      # software-only Keccak (PC without the FPGA)
make -C risk                               # the risk library and its tools
```
On a Windows checkout use WSL with an LF copy (`tools/risk/wsl_run_all.sh` explains why).

## Running the PoC (demo scripts)

**A. Manifests (once):**
```bash
./rv2_manifest_tool keygen rv2/issuer
sh scripts/rv2_test_manifest.sh rv2 Server-Node-01 cloud-server '"device-heartbeat"'
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"device-heartbeat", "patient-vitals-numerics"'
```

**B. Gateway ↔ server over TCP (server-opened stream, decided by registry + rho):**
```bash
./server 9000 --open-stream firmware-image-download
./gateway 127.0.0.1 9000 --manifest rv2/Server-Node-01.json --manifest-issuer-pk rv2/issuer.pk
```

**C. A device with both decision paths (registered stream + "undefined" stream through JEV)**, device role = `server.c`
built with the device's trust (see `scripts/test_risk_e2e.sh`, "building"):
```bash
export JEV_URL=http://<gpu-pc>:8791/v1/systemone        # or the mock: python3 tools/risk/jev/mock_jev_server.py --port 8792
sudo ./gateway --l2 <iface> --manifest rv2/Client-Node-01.json --manifest-issuer-pk rv2/issuer.pk [--jev-down queue|pq|hold]
sudo ./device  --l2 <iface> --open-stream device-heartbeat \
                            --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
What the gateway log shows: `Risk engine recommends KEM=Classical` → `STREAM_ACCEPT id=1` (heartbeat: rho < 1) →
`stream 2 ("undefined", proposed ...) -> JEV` → `labelled, registry updated — rho decides` → `a stream needs PQ —
escalating` → `New session keys active` → `STREAM_ACCEPT id=2`.
To show JEV down: stop the JEV server before opening the stream.

**D. Real ESP32 device** (manifest decision, no stream layer): `docs/esp32_pq_bringup.md`, [trust.md](trust.md).

**E. Router with hardware:**
```bash
sudo ./gateway --router --l2 wlan0 --servers servers.txt --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk \
     --aes-hw --fpga-swap --console
```

**F. The whole thing automated (no root, no GPU):** `make test-risk-e2e` (all of A–C plus the JEV-down policies,
device firmware without the stream layer, a foreign manifest, and no manifest).

## End-to-end setup guide: what runs where, in what order

Follow this top to bottom for the full PoC. Parts marked **(PC-only)** need no hardware and are the fallback if
the board, the Wi-Fi or the GPU is unavailable.

### 20.1 What must be running

| # | Component | Machine | Needed for | Start command (section) |
|---|---|---|---|---|
| 1 | **CA / PKI material** (not a running process) | any, once | everything: certificates and keys | 20.3 |
| 2 | **Manifest issuer key** (not a process) | any, once | the gateway refuses sessions without a signed manifest | 20.4 |
| 3 | **JEV server** (Open-Jev-9B, port 8791) or the **mock** (port 8792) | GPU PC (real) / any (mock) | only the `undefined` path | 20.5 |
| 4 | **Server** | cloud VM or the PC | gateway ↔ server hop | 20.6 |
| 5 | **Gateway** | KR260 (or the PC) | always | 20.7 |
| 6 | **Device**: ESP32, or `device_pc` | board over Wi-Fi / PC | the device hop | 20.8 |
| 7 | **FPGA bitstreams + loader** | KR260 | hardware demo only | 20.9 |
| 8 | **Wi-Fi AP** (the KR260 is the AP) | KR260 | real ESP32 only | 20.8 |

The gateway only needs JEV when a device opens an `undefined` stream. A registered-stream demo works with no JEV
at all.

```
 GPU PC: JEV server :8791 ◄── HTTP (JEV_URL) ──┐
                                               │
 ESP32 / device_pc ══ L2 (Wi-Fi) ══ KR260: gateway ══ TCP :9000 ══ server (cloud VM or PC)
                                     ├─ manifests + issuer.pk   (files on the gateway)
                                     └─ FPGA: AES-GCM / Keccak  (loaded by scripts/fpga_swap.sh)
```

### 20.2 Prerequisites and checklist

On every machine that builds: `build-essential cmake ninja-build autoconf automake libtool python3`; submodules
(`git submodule update --init`); `make deps-liboqs deps-libsodium`; for PQ certificates `make deps-oqsprovider`
(on OpenSSL < 3.5); for the ESP32 / router tests `make deps-wolfssl`. On Windows use WSL ([build-and-run.md](build-and-run.md)).

- [ ] the repo on the gateway, server and (PC-only) device machines
- [ ] `python3` on the gateway machine (it runs `enroll_type.py`)
- [ ] the gateway can reach `JEV_URL` (firewall: port 8791) and the server's port 9000
- [ ] the KR260 has the bitstreams and `u-dma-buf` (`docs/BOARD_BRINGUP.md`, `hal/keccak/QUICKSTART.md`)
- [ ] the clocks of the machines agree to within a day (manifests and certificates have validity dates)

### 20.3 Step 1. One PKI for all nodes

Run **once**, on one machine, then copy the artefacts as listed. Every node must be built against the **same** CA.
```bash
make pki-demo          # demo PKI: CA + server, gateway, client; auto-approves (use ca_tool sign by hand for a real one)
```
This writes `pki/` (CA and node secret keys: **never commit or copy the CA key**) and `trust/generated/<node>/`
(public trust compiled into each binary). Each node needs from this step: its own `pki/<node>_identity_*.key`
(copy to the node, mode 0600, set `PQ_PKI_DIR`) and the `trust/generated/` folder at **build** time.
For a real enrolment (human approval, devices fetching their own certificate) see [trust.md](trust.md).

### 20.4 Step 2. Build, then make the manifests

On each machine, after the PKI is in place:
```bash
make gateway rv2_manifest_tool            # the gateway machine (add KECCAK_HW=0 on a PC without the FPGA)
make server                               # the server machine
make device_pc                            # PC-only device: server.c in its --l2 device role, with the device's certificate
```
Manifests are signed once with an issuer key; the gateway holds only the **public** issuer key.
```bash
./rv2_manifest_tool keygen rv2/issuer                       # rv2/issuer.pk -> gateway; rv2/issuer.sk stays secret
sh scripts/rv2_test_manifest.sh rv2 Server-Node-01 cloud-server  '"device-heartbeat"'
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"device-heartbeat", "patient-vitals-numerics"'
```
`device_id` **must equal the certificate name** (`Client-Node-01`, `Server-Node-01`, or `device-01` for router
devices). The second argument of the script is the device class; it must be one the registry allows for the types
listed (`bedside-monitor` for the vitals types). Copy `rv2/*.json` and `rv2/issuer.pk` to the gateway.

Which types to list decides the demo:

| Manifest lists | Session starts | Why |
|---|---|---|
| only Classical types (`device-heartbeat`, `time-sync`) | Classical | rho < 1 for all |
| a PQ type (`patient-vitals-numerics`, `ecg-waveform-stream`) | PQ for a device **without** the stream layer (ESP32 with `L2_STREAMS` off); Classical until the stream opens for a device with it (`device_pc`, `l2_device_pc --open-stream`, ESP32 with `L2_STREAMS` on) | highest mode over the manifest vs per-stream decision |

### 20.5 Step 3. JEV (only for the `undefined` path)

**Real model (GPU PC, leave it running).** Check the GPU is free first (`nvidia-smi`).
```powershell
cd C:\thesis_JEV\Open-Jev ; .\.venv\Scripts\Activate.ps1
python -m jev.server --checkpoint models\Open-Jev-9B\package\checkpoint --device cuda:0 --max-length 4096 --batch-size 1 --no-prefix-cache
curl.exe --fail http://127.0.0.1:8791/health           # from a second terminal; must succeed
```
The server listens on `127.0.0.1` by default. To reach it from the gateway on the same network, start it with
`--host 0.0.0.0 --port 8791`, open the port **only to the board's address** (`New-NetFirewallRule -DisplayName JEV
-Direction Inbound -Protocol TCP -LocalPort 8791 -RemoteAddress <BOARD_IP> -Action Allow`), check from the board
(`curl --fail http://<PC_IP>:8791/health`) and start the gateway with `JEV_URL=http://<PC_IP>:8791/v1/systemone`.
Alternatively use an SSH tunnel (`ssh -L 8791:127.0.0.1:8791 <gpu-pc>` on the gateway). The gateway does not call JEV
itself: it runs `enroll_type.py` (so the board needs `python3` and the `tools/risk/jev` and `risk/config`
directories). The JEV server has **no authentication**, so never expose it on an open network. Details: `tools/risk/jev/RUN_TOMORROW.md`.
Warm up before the demo: the first request loads caches and is slower. Enrolment answers are cached in
`<jev-work>/cache`, so a type you already enrolled answers instantly.

**Mock (PC-only, no GPU; a keyword fake, not the model, never report its output as a result):**
```bash
python3 tools/risk/jev/mock_jev_server.py --port 8792 &
```
On the **gateway machine**, point at whichever you use:
```bash
export JEV_URL=http://127.0.0.1:8791/v1/systemone      # real (through the tunnel) ; mock: http://127.0.0.1:8792/v1/systemone
```

### 20.6 Step 4. The server

```bash
PQ_PKI_DIR=pki ./server 9000 --open-stream firmware-image-download     # server-opened stream, decided by registry + rho
```
Start it **before** the gateway (the gateway dials out). Behind NAT, run the gateway with `--listen 9000` instead
and let the server dial (`server --connect <gw>:9000`).

### 20.7 Step 5. The gateway

**Single device (the main PoC), device over layer 2, server over TCP in a second process** is not one process: a
single-peer gateway has *one* peer. For the demo run the two hops in turn, or use the router (below).
```bash
# A. gateway <-> device (L2)
sudo PQ_PKI_DIR=pki JEV_URL=$JEV_URL ./gateway --l2 wlan0 \
     --manifest rv2/Client-Node-01.json --manifest-issuer-pk rv2/issuer.pk [--jev-down queue|pq|hold] --console
# B. gateway <-> server (TCP)
PQ_PKI_DIR=pki ./gateway <server_ip> 9000 --manifest rv2/Server-Node-01.json --manifest-issuer-pk rv2/issuer.pk
# C. router: many devices and servers at once, device hops decided from rv2/<device-name>.json
sudo PQ_PKI_DIR=pki JEV_URL=$JEV_URL ./gateway --router --l2 wlan0 --servers servers.txt \
     --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk --aes-hw --fpga-swap --console
```
`servers.txt`: one line per server, `server-a 10.0.0.5:9000` (the name must match the server's certificate).
Raw layer-2 frames need root (`sudo`); `unix:` specs (tests) do not. The router relays route-labelled records; a
device that offers the stream layer gets per-stream decisions and `undefined` streams on its own hop ([gateway.md](gateway.md)),
a device without it is decided from its manifest.

Useful options: `--jev-down queue|pq|hold` (what to do when JEV is down), `--jev-retry S`, `--label-timeout S`,
`--jev-work DIR` (where enrolled registries are written and the newest valid one is picked up again at start),
`--registry FILE` / `--policy FILE`, `--reconnect`.

New in the audit fixes (all optional, defaults = old behaviour):
| Option | Meaning |
|---|---|
| `--now YYYY-MM-DD` | fix the risk engine's clock (tests, demos, reproducible oracles); logged as `*** --now ... FIXED ***` |
| `SIGHUP` | reload the policy file (validated first; a bad file is rejected and the old policy stays) |
| console `/reload [REGISTRY [POLICY]]` | reload a registry and/or policy into the running engine (router: `/reload REGISTRY [POLICY]`) |
| `--max-pending N` | parked `undefined` streams per session (1..4, default 4) |
| `--bg-slots N` | queued labelling jobs kept while JEV is down (1..8, default 8) |
| `--jev-timeout S` / `--jev-retry S` | one labelling job's time limit (default 120) / retry interval |
Policy field `tier_rule`: [risk.md](risk.md). `server` takes `--synth`, `--route-to NAME` (a route label on every data record, so a router can relay it). Calendar re-evaluation runs every
`min(60 s, policy calendar_tick_hours)`.

### 20.8 Step 6. The device

**Firmware session code on a PC:** `tools/l2_device_pc.c` is the ESP32's session code (`device_session.c`) behind a PC front end;
it has the stream layer when started with `--open-stream TYPE` / `--open-undefined NAME:DEVICE:FIELDS:DEPT` (without them it has none,
as before). `make test-router-streams` builds it with a libsodium shim (`tests/shims`) so no wolfSSL sources are needed; the normal
wolfSSL build of `l2_device_pc` is what `make test-router-e2e` uses.

**PC-only device (shows both decision paths, including `undefined`):**
```bash
PQ_PKI_DIR=pki ./device_pc --l2 wlan0 --open-stream device-heartbeat \
     --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
(For a one-machine rehearsal replace the interface with `unix:` sockets: gateway `--l2 unix:/tmp/g.sock,/tmp/d.sock`,
device `--l2 unix:/tmp/d.sock,/tmp/g.sock`.) `--open-undefined` is `NAME:DEVICE:FIELD,FIELD:DEPARTMENT`; the name
is lowercase-hyphenated, the text parts are `[A-Za-z0-9 _-/&]`, up to 40 characters, up to 8 fields.

**Synthetic data (`--synth`):** without it the device sends nothing but what you type. With it, each stream the gateway
accepts starts carrying generated records of its type, at that type's own cadence, so the demo has traffic that looks
like what the stream names say (JSON text records, one shared simulated patient so the ECG rate, pulse-oximeter pulse,
vitals and alarms agree):
```bash
PQ_PKI_DIR=pki ./device_pc --l2 wlan0 --synth --synth-episode 30 \
     --open-stream device-heartbeat --open-stream ecg-waveform-stream --open-stream physiological-alarm \
     --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
```
| Type | What it sends |
|---|---|
| `ecg-waveform-stream`, `ppg-pleth-waveform`, `arterial-pressure-waveform`, `ventilator-waveforms` | waveform batches (250/100/125/25 Hz, one record per 200 ms): PQRST complexes with variability and baseline wander, pleth with a dicrotic notch and breathing modulation, arterial pressure between diastolic and systolic, airway pressure / flow / volume |
| `patient-vitals-numerics`, `cgm-glucose-stream`, `spot-check-reading`, `infusion-pump-status`, `medication-administration-event`, `implantable-cardiac-telemetry` | numerics and events (1 s to 20 s; slow clinical cadences are compressed for a demo) |
| `physiological-alarm` | **only when a limit is crossed** (SpO2 < 90, HR > 120 or < 45, SBP < 90, fever), at most one per 10 s |
| `device-heartbeat`, `time-sync`, `battery-sensor-diagnostics`, `ambient-environment-reading`, `cold-chain-temperature-log`, `patient-location`, `equipment-asset-scan`, `audit-log-upload`, `diagnostic-result`, `qc-calibration-result`, `infection-contact-proximity` | small periodic or event records |
| `firmware-image-download`, `imaging-upload`, `genomic-sequence-upload`, `telehealth-session-audio` | bulk chunks (hex, FASTQ-like reads): the type to use to wear keys quickly |
| an `undefined` stream | one value per **declared field name** (`spo2`, `heart_rate`, `temp`, `glucose`, `bed`, ... from the shared patient; other names a random walk) |
| any other registry type | a generic `{"value": ...}` random walk |

Options: `--synth-episode S` (the patient deteriorates S seconds into the session, for about 80 s: SpO2 and blood
pressure fall, heart and breathing rate rise, alarms fire), `--synth-speed X` (send X times as often, e.g. to reach the
key-wear rekey limit), `--synth-seed N` (same seed, same data). The device prints the first records of each stream and
a running total every 5 s; the gateway logs every record it receives. `./synth_demo <type> <seconds>` (`make
synth_demo`) prints a type's records without any session; `make test-synth` checks the generator. **The data is
invented for demonstration: nothing is a clinical model and it is not a result.** The ESP32 firmware does not use it
yet (it sends a fixed text line); `session-management/synth_data.c` is portable and can be linked into it.

**Real ESP32 (manifest decision, no stream layer yet):** make the board join the KR260's Wi-Fi (the AP name and
password are set in `firmware/esp32_console/main/main.c`), enrol it, flash the profile you want (`pq_kem_sig` for a full PQ session),
then start the gateway in mode A. Full steps and the error table: `docs/esp32_pq_bringup.md`.

### 20.9 Step 7. The FPGA (hardware demo)

1. Load the designs once: `docs/BOARD_BRINGUP.md` (AES-GCM, stage 2 with DMA) and `hal/keccak/QUICKSTART.md`
   (`sudo sh hal/keccak/board/setup_on_board.sh /tmp/keccak`). Then install AES-GCM as the xmutil app `aes`, so its
   overlay sets the 100 MHz PL clock it needs: `sudo sh hal/board/setup_aes_on_board.sh`
   Check: `sudo scripts/fpga_swap.sh status`.
2. Self-checks: `sudo tools/run_hw_checks.sh`, and the Keccak stages `sudo ./keccak_board_test`.
3. Run the gateway with `--aes-hw` (records on the accelerator) and, with the single-design bitstreams, `--fpga-swap`
   (switch AES ↔ Keccak around PQ handshakes; `/fpga` in the console shows the state). Without `--aes-hw` records are
   encrypted in software, except with the combined design (state `combined`, combined `PQ_BOARD`), where the hardware
   is the default and `--aes-sw` turns it off. Keccak is used automatically on the FPGA while it is loaded and falls
   back to software otherwise. The start-up line `AES-GCM backend: ...` says which and why.
4. The handshake log shows the backend: `[TIMING] ... keccak backend=FPGA` and `AES-GCM accelerator`.

### 20.10 Startup order, and what to check at each step

1. JEV server (if used) → `curl /health` succeeds.
2. Server → prints `Listening on port 9000`.
3. FPGA loaded (if used) → `fpga_swap.sh status` prints the design.
4. Gateway → prints `Risk engine v2 ... policy ..., registry ...` and `JEV labelling on: ...`; if it prints
   `JEV labelling is off`, `--jev-script` is not readable from the current directory (run from the repo root).
5. Device → the gateway prints `HANDSHAKE COMPLETE`, `Risk decision for <name>: ...`, then `Stream layer active`
   (or `Peer has no stream layer` for an ESP32).

### 20.11 The 20-minute demo script

| Min | Show | Command / log line to point at |
|---|---|---|
| 0–2 | the architecture and the rule | handbook [architecture.md](architecture.md), the diagram |
| 2–5 | **Registered stream**: heartbeat accepted, Classical | `Risk engine recommends KEM=Classical` → `STREAM_ACCEPT id=1`; the `[RV2] ev=stream_open ... rho=... mode=classical` line |
| 5–9 | **Live escalation**: a PQ-type stream opens on the same session | `a stream needs PQ — escalating` → `Rekey request sent → KEM=PQ` → `New session keys active` → `STREAM_ACCEPT` |
| 9–14 | **New device, new type**: `undefined` → JEV → registry → rho | `stream 2 ("undefined", proposed '...') -> JEV` → `labelled, registry updated — rho decides` → escalation; show the new `registry-N.json` in `--jev-work` |
| 14–16 | **JEV down**: stop JEV, open another `undefined` stream | `JEV down — stream refused, labelling job queued` (or `PQ for now`); restart JEV → `queued job ...: JEV is back — labelled` |
| 16–18 | **Fail closed**: wrong manifest / no manifest | `manifest is for '...' but the certificate proved '...'` |
| 18–20 | Hardware and results | `[TIMING]` lines with `keccak backend=FPGA`; `docs/risk/RESULTS.md` |

**Rehearse the JEV-down step with the mock** (`kill` it, then start it again) so you do not depend on stopping the
real GPU server. Dry-run the whole script once beforehand: `make test-risk-e2e` is the same flow without hardware
and finishes in about two minutes.

### 20.12 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| gateway: `needs the peer's signed manifest` | no `--manifest` / `--manifest-dir` | pass one (20.4) |
| `manifest is for 'X' but the certificate proved 'Y'` | `device_id` ≠ certificate name | re-sign the manifest with the right name |
| `manifest of ... rejected (manifest_invalid)` | wrong `--manifest-issuer-pk`, or the file was edited after signing | re-sign; use the matching `issuer.pk` |
| `rejected (manifest_expired)` | `expires_on` passed, or the clock is wrong | re-sign / fix the clock |
| `GW_ERR_PEER_KEM_CAP` / `GW_ERR_PEER_SIG_CAP` | PQ is needed and the device build does not offer it | flash a PQ profile, or list only Classical types |
| `STREAM_REFUSE ... type_not_in_manifest` | the stream type is not in the manifest | add it and re-sign |
| `STREAM_REFUSE ... type_undefined` | a named OPEN for a type the registry lacks | open it as `undefined` with a description |
| `STREAM_REFUSE ... label_unavailable` | JEV unreachable with `--jev-down queue` | start JEV; the queued job fills the registry; open the stream again |
| `label_failed` | JEV answered but the entry is invalid (or `enroll_type.py` exit 6/2/4) | read `<jev-work>/label-N.log` |
| `JEV labelling is off` | `enroll_type.py` not found | run from the repo root or pass `--jev-script` |
| every enrolment fails | wrong `JEV_URL` / port / tunnel down | `curl $JEV_URL/../health`; on the gateway machine |
| handshake hangs | clocks, wrong CA on one node, firewall, server not started first | check 20.2 and 20.10 |
| `ca_tool sign` fails for PQ | OpenSSL < 3.5 without oqs-provider | `make deps-oqsprovider` |
| unknown type enrolled but gone after restart | enrolled registries live in `--jev-work` | start with `--registry <jev-work>/registry-N.json` |
