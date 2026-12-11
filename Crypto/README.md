# Crypto/

The crypto API (`include/crypto_api.h`) that the rest of the code calls. It hides the backends: libsodium for X25519, Ed25519 and AES-256-GCM, liboqs or wolfCrypt for ML-KEM and ML-DSA, and the FPGA through `hal/`. `tests/` holds the API tests.
