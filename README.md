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

### Build

```bash
make
```

### Start (two terminals)

**Terminal 1 — Gateway:**
```bash
./gateway
```

**Terminal 2 — Server (IoT device):**
```bash
./server 127.0.0.1 9000
```

Wait ~10 seconds for the learning window to close. You will see:
```
[risk] session learning window closed (baseline: 1.0 pps, 64.0 B/pkt)
```
After that, the risk engine scores every 3 seconds and prints:
```
[risk] ERS=  2.1  age=  0.8  anomaly=  0.0  tx=  0.0  bw=1.30  → Classical
```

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

### Packet Loss

Inject 15% packet loss on the loopback interface:
```bash
sudo tc qdisc add dev lo root netem loss 15%
```

Remove packet loss:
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

Remove corruption:
```bash
sudo tc qdisc del dev lo root
```

> **Note:** You can only have one `tc qdisc` rule active at a time on an interface. Run the `del` command before switching between loss and corruption.

---

### ERS Score Reference

| Component | What it measures | Raises ERS when… |
|-----------|-----------------|------------------|
| `age=`    | How long the session has been alive | Session runs longer |
| `anomaly=`| Packet errors, drops, retransmits | `tc netem loss/corrupt` active |
| `tx=`     | Packet rate vs learned baseline | `pkill -USR1 gateway` active |

**Thresholds (test config):**
- ERS ≤ 25.0 → Classical mode
- ERS > 25.0 → upgrade to PQ mode and trigger rekey (`*** REKEY ***`)

Rekey is triggered by the mode upgrade itself (Classical → PQ), not a separate threshold.