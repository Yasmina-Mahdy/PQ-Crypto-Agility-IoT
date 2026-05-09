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