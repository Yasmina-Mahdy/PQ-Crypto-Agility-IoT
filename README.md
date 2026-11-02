# PQ-Crypto-Agility-IoT

Post-quantum cryptographic agility security gateway for IoT, implemented as HW/SW co-design on AMD Kria KR260.

### Prerequisites

```bash
sudo apt install build-essential cmake ninja-build autoconf automake libtool
```

## Clone

The project uses git submodules to include liboqs and libsodium source code. These are external libraries stored as references in the repo — the actual source files aren't included directly. The `--recurse-submodules` flag tells git to also pull down those library sources when cloning, not just the project code.

```bash
git clone --recurse-submodules https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT.git
cd PQ-Crypto-Agility-IoT
```

If you already cloned without `--recurse-submodules`, the `extern/liboqs/` and `extern/libsodium/` directories will be empty. Run this to fetch them:

```bash
git submodule update --init
```

## Build Libraries

### liboqs (ML-KEM, ML-DSA)

```bash
cd extern/liboqs
mkdir build && cd build
cmake -GNinja .. \
  -DBUILD_SHARED_LIBS=OFF \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
  -DOQS_BUILD_ONLY_LIB=ON
ninja
cd ../../..
```

### libsodium (X25519, Ed25519, AES-256-GCM)

```bash
cd extern/libsodium
./autogen.sh -s
./configure
make -j$(nproc)
cd ../..
```

### Verify builds

```bash
ls extern/liboqs/build/lib/liboqs.a
ls extern/libsodium/src/libsodium/.libs/libsodium.a
```

Both files should exist.

## Project Structure

```
PQ-Crypto-Agility-IoT/
├── Crypto/
│   ├── include/          ← headers (crypto_api.h, session_ctx.h)
│   └── src/              ← implementations
├── extern/
│   ├── liboqs/           ← PQ crypto library (git submodule)
│   └── libsodium/        ← classical crypto library (git submodule)
└── README.md
```

## Libraries Used

| Library | Provides | Used for |
|---------|----------|----------|
| [liboqs](https://github.com/open-quantum-safe/liboqs) | ML-KEM (Kyber), ML-DSA (Dilithium) | Post-quantum KEM and signatures |
| [libsodium](https://github.com/jedisct1/libsodium) | X25519, Ed25519, AES-256-GCM | Classical key exchange, signatures, AEAD |

## Build Project

```bash
cmake -B build
cmake --build build
```

---

## Running the Demo

The gateway's risk engine is the hybrid model in `risk_v2/`: the registry and rho decide every data stream's
mode (Classical X25519 or PQ ML-KEM-768), the session runs at the highest mode of its streams and never goes
down, and JEV only labels a stream a device opens as the reserved type `undefined`. It needs the peer's signed
manifest; without one every session is refused. Full guide: `docs/risk_v2/GATEWAY_INTEGRATION.md`.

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

## Router Mode: Many Devices and Servers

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

## Simulating Anomalies (Terminal 3)

### TX Pattern — high packet rate (triggers rekey)

Start anomaly — gateway sends 50 packets/sec instead of 1 every 2 sec:
```bash
pkill -USR1 gateway
```

Stop anomaly — return to normal rate:
```bash
pkill -USR2 gateway
```

Watch the gateway terminal. Within one scoring cycle (3 seconds) `tx=` will climb and the mode will switch to `→ PQ` and trigger `*** REKEY ***`.

---

### TX Pattern — large packet size (spikes bw= score)

Start anomaly — gateway sends ~1400-byte payloads instead of 64-byte:
```bash
pkill -RTMIN gateway
```

Stop anomaly — return to normal size:
```bash
pkill -RTMIN+1 gateway
```

This inflates the `bw=` (bandwidth) component of the ERS score.

---

### Packet Loss

Inject 15% packet loss on the loopback interface:
```bash
sudo tc qdisc add dev lo root netem loss 15%
```

Remove:
```bash
sudo tc qdisc del dev lo root
```

This raises the `anomaly=` component in the ERS output.

---

### Packet Corruption

Inject 10% bit corruption:
```bash
sudo tc qdisc add dev lo root netem corrupt 10%
```

Remove:
```bash
sudo tc qdisc del dev lo root
```

---

### Combined Attack Scenarios

`tc netem` accepts multiple parameters in a single rule, so you can mix network faults freely. Send the `del` first if a rule is already active, then add the combined rule.

**High-rate flood + packet loss** (stresses both `tx=` and `anomaly=`):
```bash
pkill -USR1 gateway
sudo tc qdisc add dev lo root netem loss 15%
```

**Large packets + packet loss** (spikes `bw=` and `anomaly=`):
```bash
pkill -RTMIN gateway
sudo tc qdisc add dev lo root netem loss 15%
```

**High-rate flood + large packets** (both TX anomalies, gateway-side only):
```bash
pkill -USR1 gateway && pkill -RTMIN gateway
```

**Full compound attack** — rate, size, loss, and corruption simultaneously:
```bash
pkill -USR1 gateway && pkill -RTMIN gateway
sudo tc qdisc add dev lo root netem loss 15% corrupt 10%
```

**Swap network fault without a full del/add cycle** (use `change`):
```bash
sudo tc qdisc change dev lo root netem loss 20% corrupt 5%
```

**Remove all anomalies at once:**
```bash
pkill -USR2 gateway && pkill -RTMIN+1 gateway
sudo tc qdisc del dev lo root
```

---

### ERS Score Reference

| Component | What it measures | Raises ERS when… |
|-----------|-----------------|------------------|
| `age=`    | How long the session has been alive | Session runs longer |
| `anomaly=`| Packet errors, drops, retransmits | `tc netem loss/corrupt` active |
| `tx=`     | Packet rate vs learned baseline | `pkill -USR1 gateway` active |
| `bw=`     | Bytes/sec vs learned baseline | `pkill -RTMIN gateway` active |

**Thresholds (test config):**
- ERS ≤ 25.0 → Classical mode
- ERS > 25.0 → upgrade to PQ mode and trigger rekey (`*** REKEY ***`)

Rekey is triggered by the mode upgrade itself (Classical → PQ), not a separate threshold.