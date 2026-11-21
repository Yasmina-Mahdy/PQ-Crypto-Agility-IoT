# Running the evaluation in software only (no KR260, no ESP32, no root)

**Yes. Every core experiment (X1–X8) can run on a PC.** The risk module is the gateway's software: the registry,
rho, the engine, `enroll_type.py` and JEV. None of it needs the FPGA. The device side has a PC front end that runs the
same session code as the ESP32 firmware. The only machine you need besides the PC is the GPU PC that serves the real
JEV model, and only for X2, X3, X4 and X7.

## What replaces what

| Real deployment | Software stand-in | Same code? | Source |
| --- | --- | --- | --- |
| KR260 gateway | `gateway` built on the PC with `KECCAK_HW=0` (software Keccak) | Yes; only the Keccak/AES backend differs, and it falls back to software anyway | Handbook §13–14 |
| ESP32 device with the stream layer | `l2_device_pc` / `device_pc` with `--open-stream` / `--open-undefined` | Yes: `device_session.c`, the firmware's session code | Handbook §20.8 |
| ESP32 without the stream layer | `device_pc` with no `--open-*` options (manifest rule) | Yes | Handbook §9 |
| Wi-Fi layer 2 (raw frames, root) | `--l2 unix:/tmp/g.sock,/tmp/d.sock` sockets | Yes: same `l2_stream` / `l2_link` above the socket | Handbook §11, §20.8 |
| Many devices on the router | `make test-router-streams`, `make sim-fleet` (unix sockets, no root) | Yes | Handbook §10, §16 |
| Board → GPU PC network hop | `tools/delay_proxy.py` (adds 2–10 ms one way) | Network delay only | This kit |
| Real JEV | Real JEV on the GPU PC (`JEV_URL`); the mock only for dry runs, K and X6 | — | Handbook §8, §20.5 |

## Build (software profile)

`bash eval/kit/setup/setup_wsl.sh` does all of this and checks the environment (see `setup/NETWORK.md` for the JEV connection).
The manual commands are:

```bash
make deps-liboqs deps-libsodium            # once
make pki-demo                              # demo PKI (auto-approved)
make KECCAK_HW=0 gateway server rv2_manifest_tool
make -C risk_v2                            # risk library + tools (rv2_explain, rv2_replay, rv2_registry_report)
make test-risk-e2e                         # whole-system check, no root, no GPU (about 2 min)
make test-router-streams                   # 4 devices on one router, builds l2_device_pc with the libsodium shim
```
(If you are on Windows, use WSL with an LF copy, handbook §14.)

## What the software profile cannot claim (put this in the paper's limitations)

1. **Enrolment time on the board.** `enroll_type.py` and the registry reload run on the gateway, and the KR260's
   ARM cores are slower than a PC. A PC run, even with `delay_proxy.py`, is a **lower bound**. If the board is free
   for an hour, one X4 run on it (30 enrolments) closes this gap. Otherwise, report the PC number and say so.
2. **Escalation rekey time with the FPGA Keccak.** In software it uses software Keccak. The hardware numbers already
   exist in `docs/hw_runs/`; cite them in the hardware section and keep them apart from the risk-module results.
3. **Real radio conditions** (Wi-Fi loss, retransmits). They do not affect what the risk module decides; they affect
   the transport's timing, which is evaluated elsewhere.
4. **The ESP32 stream layer has run on a PC only** (handbook §18). The PC device runs the same `device_session.c`,
   so the decisions are the same, but say that it has not run on the device.

None of these changes a **decision** (mode). They change only latency, so the safety results (RQ1, RQ2, RQ4) are
complete in software, and only RQ3's absolute times need the caveat.

## Suggested machine setup

| Machine | Runs | Notes |
| --- | --- | --- |
| GPU PC (Windows) | JEV server on :8791 (handbook §20.5) | Check the GPU is free (`nvidia-smi`); the base-model appendix run needs about 19 GB |
| Same PC, WSL (or any Linux PC) | Claude Code, the gateway, devices, server, all scripts | `JEV_URL=http://<windows-host-ip>:8791/v1/systemone`; check with `curl --fail .../health` |

If Claude Code runs in WSL on the GPU PC, the network hop is near zero. That is why X4 also runs through the proxy.
