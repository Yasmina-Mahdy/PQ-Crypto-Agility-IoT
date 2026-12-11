# PQ-Crypto-Agility-IoT

A security gateway for IoT that switches between classical (X25519) and post-quantum (ML-KEM-768, ML-DSA) cryptography per data stream, based on a risk decision. The crypto runs in software or on FPGA accelerators (AES-256-GCM and Keccak/SHA-3), and devices connect over TCP or raw layer-2 Wi-Fi frames.

**Hardware:** AMD Kria KR260 (gateway, FPGA), PYNQ-Z2 (FPGA), ESP32 (device).

## Folders

| Folder | What is in it |
|---|---|
| `apps/` | `gateway`, `server` and `client` programs |
| `session-management/` | Wire protocol, layer-2 link and stream, device handshake |
| `risk/` | Risk engine: decides classical or PQ for each stream |
| `Crypto/` | Crypto API over libsodium, liboqs, wolfCrypt and the HAL |
| `hal/` | Drivers for the AES-GCM and Keccak accelerators (`hal/keccak/`) |
| `fpga/` | RTL, block designs, bitstreams and the software golden model |
| `firmware/` | ESP32 projects: `esp32_console/`, `esp32_l2/` |
| `trust/`, `ca/`, `pki/` | Certificates: verification, the CA and its tool, public keys |
| `wolfcrypt_min/` | Minimal wolfCrypt setup for the devices |
| `tests/`, `scripts/`, `bench/`, `tools/` | Tests, end-to-end scripts, benchmarks, helper tools (incl. the `tools/l2stats/` evaluation suite and `tools/pc-fleet/`) |
| `demo-ui/` | The live demo control panel (`make demo-live`, then http://localhost:8080) |
| `extern/` | liboqs and libsodium (git submodules) |
| `docs/` | One document per component, hardware notes and measured board runs. Start at `docs/README.md`. |

Each folder has its own README.

## How it works

| Part | Document |
|---|---|
| Whole system | [docs/architecture.md](docs/architecture.md) |
| Handshake, sessions, streams | [docs/protocol.md](docs/protocol.md) |
| Gateway and server | [docs/gateway.md](docs/gateway.md) |
| Risk engine and JEV | [docs/risk.md](docs/risk.md) |
| Certificates and enrolment | [docs/trust.md](docs/trust.md) |
| Crypto API | [docs/crypto.md](docs/crypto.md) |
| FPGA accelerators and HAL | [docs/hardware.md](docs/hardware.md) |
| ESP32 device | [docs/esp32.md](docs/esp32.md) |
| Build, run, setup | [docs/build-and-run.md](docs/build-and-run.md) |
| Tests and evaluation | [docs/testing.md](docs/testing.md), [docs/L2_EVAL_RUNBOOK.md](docs/L2_EVAL_RUNBOOK.md) |
| Why each design decision was made | [docs/decisions.md](docs/decisions.md) |

## Build

Needs `build-essential cmake ninja-build autoconf automake libtool`. The gateway and layer-2 code need Linux.

```bash
git clone --recurse-submodules https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT.git
cd PQ-Crypto-Agility-IoT
make deps            # builds liboqs, libsodium and wolfSSL under extern/
make pki-demo        # demo certificates, no human approval
make server gateway client
```

If you cloned without `--recurse-submodules`, run `git submodule update --init` first.

---

## Running the Demo

The gateway's risk engine is the hybrid model in `risk/`: the registry and rho decide every data stream's
mode (Classical X25519 or PQ ML-KEM-768), the session runs at the highest mode of its streams and never goes
down, and JEV only labels a stream a device opens as the reserved type `undefined`. It needs the peer's signed
manifest; without one every session is refused. Full guide: `docs/risk/GATEWAY_INTEGRATION.md`.

### Build

```bash
make pki-demo                # demo PKI, no human approval (see "Trust")
make server gateway rv2_manifest_tool
```

### A manifest for the peer (once)

```bash
./rv2_manifest_tool keygen issuer                          # issuer.pk (gateway) / issuer.sk (secret)
sh scripts/rv2_test_manifest.sh rv2 Server-Node-01 cloud-server '"device-heartbeat"'
```

### Start (two terminals)

**Terminal 1 — Server:**
```bash
./server 9000 --open-stream firmware-image-download
```

**Terminal 2 — Gateway:**
```bash
./gateway 127.0.0.1 9000 --manifest rv2/Server-Node-01.json --manifest-issuer-pk rv2/issuer.pk
```

The gateway logs each decision (`[RV2] ev=stream_open ... rho=... mode=...`), accepts or refuses the stream,
and escalates the session to PQ through the rekey flow when a stream needs it. The whole flow, including a
device opening an `undefined` stream that JEV (mock) labels and JEV being down, runs with
`make test-risk-e2e`.

---

## Many Devices and Servers

The gateway can relay between many devices (over layer 2, as their Wi-Fi AP) and many servers
(over TCP), hop by hop. Every node has its own certificate name, which is also its address:

```bash
./ca_tool keygen --node dev1 --cn device-01        # device names start with device-
./ca_tool keygen --node srva --cn server-a         # server names start with server-
```

Messages start with a small label inside the encryption (`session-management/route.h`): senders
write "to: server-a", the gateway rewrites it to "from: device-01" (the name the sender's certificate
proved, plus whether its own hop was classical or PQ) and re-encrypts towards the destination.

```bash
./server 9000 --router --console                   # on each server; /send device-01 hello, /list
printf 'server-a 10.0.0.5:9000\n' > servers.txt
./gateway --router --l2 wlan0 --servers servers.txt --console     # /list /send /close /dial
```

- Devices: one session each, type chosen per device by the risk engine from the device's signed manifest
  (`--manifest-dir DIR --manifest-issuer-pk FILE`: the highest mode over its stream types), or fixed with
  `--device-mode pq|classical`.
  Either side can start it: the device contacts the gateway, or the gateway finds it through the AP's
  station list (`iw dev wlan0 station dump`) and contacts it; the device always sends the first
  handshake message.
- Servers: at most one classical and one PQ connection per server, opened when first needed. PQ data
  never uses the classical one; classical data uses PQ whenever PQ is up. Idle connections close
  after a timeout that starts at 120 s (classical) or 120 s × the measured PQ / classical handshake
  cost (PQ), doubles when a connection was closed too early, halves when it idles out repeatedly,
  and stays within 10 s – 30 min; keep-alives every 120 s do not count as use
  (`session-management/idle_timeout.h` has the reasoning and sources).
- A server can only reach a device through a connection its gateway opened; `--standby` keeps the PQ
  one open. Undeliverable messages wait in a short queue (16 messages, 30 s) and are then reported
  back to the sender.

`make test-router-e2e` runs two servers, a gateway and three devices on one machine and checks all of this.

---

## Contributors

- Kareem Elnaghy
- Yasmina Mahdy
- Mazin Bersy
- Rana Taher
- Malek Mahmoud
- Arwa Abdelkarim
