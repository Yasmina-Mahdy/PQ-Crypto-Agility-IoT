# Crypto API

## Cryptography

| Purpose | Classical | PQ | Library |
|---|---|---|---|
| Key exchange | X25519 | ML-KEM-768 (Kyber) | libsodium / liboqs (device: wolfCrypt) |
| Signatures (certs, CertVerify) | Ed25519 | ML-DSA-65 (Dilithium) | libsodium / liboqs |
| Key derivation | HKDF-SHA256, per direction; info = label ‖ nonce_gw ‖ nonce_peer ‖ pk_gateway ‖ pk_peer | same | libsodium |
| Records | AES-256-GCM | same | HAL: software (libsodium) or FPGA |
| Transcript | SHA-256 hash; HMAC in Finished | same | libsodium |

**Go deeper:** `Crypto/include/crypto_api.h` (the `kdf_derive` comment: pk binding, gateway first), `tests/test_kdf_kat*.c`, `tests/pq_interop/`.

## kdf_derive public-key binding

HKDF info (per direction) = `label || nonce_gw || nonce_peer || pk_gateway || pk_peer`.

- Order is fixed, gateway first, on both sides. Never local-then-peer: a mixed order
  gives different keys and every packet fails with `CRYPTO_ERR_AUTH`.
- `pk_gateway` = the gateway's KEM contribution as sent on the wire (`kem_ct`):
  X25519 ephemeral pk (32 B) or ML-KEM-768 ciphertext (1088 B).
- `pk_peer` = the server's KEM public key (32 B or 1184 B).
- Lengths follow `kem_mode` (`X25519_*` / `KYBER768_*`). NULL or length 0 or
  > `KYBER768_PK_SIZE` returns `CRYPTO_ERR_INVALID`. `session_id` is not used.
- Gateway: `kem_ct` + saved `peer_kem_pk` (gateway.c). Server: saved `gw_kem_ct` + own
  `local_pk` (server.c).

```c
int kdf_derive(session_ctx_t *ctx, uint8_t *shared_secret, size_t secret_len,
               uint8_t *nonce_gw, uint8_t *nonce_peer,
               const uint8_t *pk_gateway, size_t pk_gateway_len,
               const uint8_t *pk_peer, size_t pk_peer_len, party_t party);
```

Tests: `Crypto/tests/test_kdf_binding.c` (X25519 and ML-KEM-768).

## Crypto API conformance: `crypto_api.c` (libsodium/liboqs) vs `crypto_api_wolf.c` (wolfCrypt)

Reference order: the header's documented behaviour first; where the header is silent, `crypto_api.c` (the default path the demo uses);
the wolf file was changed to match. Tests: `tests/conformance/conformance.c`, one source linked twice (`tools/run_conformance.sh`),
plus `tools/check_api_surface.sh` (nm + typed function pointers). Both run inside `tools/run_all_checks.sh`.

Results on this PC (wolfSSL 5.9.2, stock install; also run against the device configuration `wolfcrypt_min` + wolfSSL sources):
- `conf_sodium`: 14 groups, 1339 checks, 0 failed. `conf_wolf`: 14 groups, 1336 checks, 0 failed (device config: also 0 failed).
- Cross-backend (text record files): libsodium -> wolf 387 checks, wolf -> libsodium 385 checks, 0 failed (57 AEAD, 228 tampered-case, 12 KDF, 12 HMAC, 4 KEM, 4 signature records each way).
- Known answers: NIST CAVP AES-256-GCM 75 encrypt + 75 decrypt vectors (33 FAIL), SP 800-38D TC13/14, 112 OpenSSL AEAD vectors (AAD, non-zero `seq_num`), 16 KDF vectors (independent HKDF), 10 HMAC (RFC 4231 + extras), RFC 7748 6.1, RFC 8032 test 1.
- Before the fixes below the wolf half failed 49 checks and **crashed** (segmentation fault) on a huge plaintext length.

### 1. Function surface

| Item | Header | crypto_api.c | crypto_api_wolf.c | Same? | Impact | Who is affected |
|---|---|---|---|---|---|---|
| 15 functions declared (session_init/rekey/destroy, crypto_set_default_backend, kem x3, kdf_derive, generate_nonce, hmac_sha256, sign, sig_keygen, verify, aead x2) | yes | all 15 | all 15 since `086587c` (`crypto_set_default_backend` was missing) | yes | was: breaks the build for any caller of `crypto_set_default_backend` | callers: `gateway.c` only (links crypto_api.c) |
| Signatures | prototypes | as header | as header (typed-pointer compile check, `-Werror=incompatible-pointer-types`) | yes | - | all |
| Extra exported symbols | - | none | none | yes | - | - |
| Constants (35 values: return codes, sizes, enums, `sizeof/offsetof(session_ctx_t)`) | - | identical | identical | yes | - | all |

### 2. Behaviour

| Item | Header | crypto_api.c | crypto_api_wolf.c | Same? | Impact | Who is affected |
|---|---|---|---|---|---|---|
| AES-256-GCM output (CAVP, SP 800-38D, OpenSSL vectors, AAD, `seq_num` 0..`UINT64_MAX-1`) | IV = iv_seed XOR seq (LE) | matches | matches | yes | - | - |
| KDF output | order rule, labels | matches independent HKDF | matches | yes (cross-checked both ways) | - | gateway/server/device handshakes |
| HMAC-SHA256, empty key, empty data | - | OK | OK | yes | - | - |
| X25519 (RFC 7748 6.1), keypair, round trip | - | OK | OK (stock wolfSSL needed an RNG: fixed `01081f6`) | yes now | was: interop risk / GENERAL on any non-device wolf build | wolf builds other than the ESP32 config |
| ML-KEM-768 keypair/decapsulate cross-backend | - | OK | OK | yes | - | - |
| ML-KEM-768 `kem_encapsulate` | documented | OK | `UNSUPPORTED` (device role) | **no, by design** | a caller must not encapsulate ML-KEM-768 on the device | device code (never does) |
| Ed25519 (RFC 8032 test 1, cross sign/verify both ways, deterministic bytes) | - | OK | OK | yes | - | - |
| ML-DSA-65 sign/verify across backends | - | OK | OK (stock install and device config) | yes | - | - |
| Error: NULL pointers in aead/kdf/kem/hmac/session | INVALID | INVALID | INVALID | yes | - | - |
| Error: `ad == NULL`, `ad_len > 0` | not stated (HAL contract) | INVALID | INVALID since `4be5273`/`fa1197c`; before: passed to wolfCrypt, answered `AUTH` | yes now | was: wrong code (AUTH looks like tampering) | wolf callers: `device_session.c` (checks != OK) |
| Error: decrypt of < 16 bytes | not stated | AUTH | AUTH since `fa1197c`; before: INVALID | yes now | was: different code, same "failure" for callers | `device_session.c`, tests |
| Error: tampered tag / ciphertext / AAD, truncated, replay, wrong seq | AUTH | AUTH, counter unchanged | same | yes | - | - |
| Encrypt at `seq_num_enc == UINT64_MAX` | INVALID, nothing written, counter unchanged | yes | yes since `4be5273`; **before: encrypted and wrapped the counter to 0 (IV reuse)** | yes now | was: nonce reuse after 2^64 records (unreachable in practice, but documented) | device_session.c |
| Plaintext above `AEAD_MAX_PLAINTEXT_BYTES` | INVALID before any work | yes | yes since `4be5273`; **before: read/wrote past the buffer (crash)** | yes now | was: crash | callers pass real sizes; tests |
| Output buffer after a failed decrypt | "no plaintext is released" | overwritten with 0xd0 (libsodium) | zeroed since `fa1197c`; **before: unauthenticated plaintext left in the buffer (27 of 27 CAVP FAIL vectors)** | behaviour differs, both comply | was: information release | device_session.c (it discards the buffer on error) |
| Library failure inside encrypt | GENERAL (header item 6) | GENERAL | GENERAL since `4be5273`; before: AUTH | yes now | was: wrong code | - |
| Unknown `kem_mode` | - | UNSUPPORTED | UNSUPPORTED | yes | - | - |
| Unknown `sig_mode` (sign/verify/sig_keygen) | - | INVALID | INVALID since `2d94130`; before: OK (treated as classical) | yes now | was: sign with a corrupted mode succeeded | wolf callers; no valid caller passes it |
| `session_init/rekey/destroy` semantics | - | as listed in the review | identical (whole struct wiped on destroy, counters/keys reset on rekey) | yes | - | - |
| `crypto_set_default_backend` | HW sessions via HAL | stores the backend | no-op (no HAL; always `BACKEND_SW`) | **no, by design** | a wolf build can never run record encryption on the accelerator | none |
| `generate_nonce` | NONCE_SIZE random bytes | randombytes | `trust_port_random` | yes (two calls differ, exact length) | - | - |

### 3. Non-function aspects

| Item | crypto_api.c | crypto_api_wolf.c | Same? | Impact |
|---|---|---|---|---|
| Init requirement | none by the caller (lazy `sodium_init`; tested without any init) | none (`wolfCrypt_Init` not needed on the PC; device platform layer inits) | yes in effect | cosmetic: `utils.c` comment says the caller must init libsodium |
| Randomness | libsodium `randombytes` | `trust_port_random()` (TRNG on the ESP32) | n/a | by design |
| Supported modes | X25519 / ML-KEM-768, Ed25519 / ML-DSA-65, AES-256-GCM (SW, HW, DMA) | same, ML-KEM-768 without encapsulate, no HW | see above | by design |
| Thread safety | one thread per session; global `g_default_backend`, HAL stats | one thread per session; no globals; per-call heap scratch in `kdf_derive` | yes (contract) | - |
| How the backend reports its name | not at all (`hal_sw_aes_backend_name()` outside the API); `session_ctx_t.backend` is the requested one | nothing | yes (missing in both) | review item |
| Memory | `kdf_derive` 2.5 KB of stack | 2.5 KB heap per call | cosmetic | ESP32 stack |
| Wolf build configuration | n/a | stock wolfSSL (blinding needs an RNG: fixed) and the device `wolfcrypt_min` config (`WC_NO_RNG`) both pass | yes | - |

### 4. Mismatches: fixed / not fixed

Rule used: every change is in `crypto_api_wolf.c` (callers: `session-management/device_session.c`, `firmware/esp32_l2`, `tests/test_kdf_kat*.c`, `test_wolf_mlkem.c`, `test_wolf_mldsa.c`, `test_cert_verify_v2.c`; the gateway, server, risk, benchmark never link it). `crypto_api.c`, `crypto_api.h` and `session_ctx.h` were **not changed**. After each fix: the full suite, the conformance tests (stock wolfSSL and the device configuration) and the five wolf downstream tests (replayed from the Makefile commands without running make) were re-run, all green.

| # | Mismatch | Status | Commit | Downstream impact |
|---|---|---|---|---|
| 1 | wolf encrypt: counter wraps at `UINT64_MAX` | **fixed** | `4be5273` | callers can see INVALID at the last counter value; success path unchanged |
| 2 | wolf encrypt: no size cap (crash on a huge length), 32-bit length truncation | **fixed** | `4be5273` | INVALID instead of a crash |
| 3 | wolf encrypt: library failure reported as AUTH | **fixed** | `4be5273` | GENERAL instead of AUTH |
| 4 | wolf: NULL `ad` with `ad_len > 0` passed to wolfCrypt | **fixed** (INVALID) | `4be5273`, `fa1197c` | INVALID instead of AUTH |
| 5 | wolf decrypt: unauthenticated plaintext left in the output | **fixed** (zeroed) | `fa1197c` | output zeroed after a failure |
| 6 | wolf decrypt: input < 16 bytes returned INVALID, crypto_api.c AUTH | **fixed** (AUTH) | `fa1197c` | code change on a failure path |
| 7 | wolf sign/verify/sig_keygen accept an unknown `sig_mode` | **fixed** (INVALID) | `2d94130` | only out-of-range values |
| 8 | wolf X25519 fails (MISSING_RNG_E) on a stock wolfSSL | **fixed** (`#ifndef WC_NO_RNG`) | `01081f6` | none for the device config |
| 9 | `crypto_set_default_backend` missing in wolf | **fixed** (no-op) | `086587c` | new symbol |
| 10 | libsodium `verify()` ignores `signature_len` | **not fixed** | - | header silent; a fix (`len != 64 -> AUTH`) could change what callers observe if one passes a larger length; callers: `trust_backend_cryptoapi.c`, `manifest_verify_cryptoapi.c`, risk tests; they would have to be checked to pass exactly 64 |
| 11 | libsodium `sign/verify/sig_keygen`: no NULL checks (crash), wolf returns INVALID | **not fixed** | - | crash vs error only for NULL input; fix = NULL checks in crypto_api.c (no valid caller affected) |
| 12 | NULL `message` with length 0: libsodium accepts, wolf returns INVALID | **not fixed, ambiguous** | - | both defensible; the header says nothing; callers pass non-NULL |
| 13 | Content of the output buffer after a failed decrypt: 0xd0 poison (libsodium) vs 0 (wolf) | **not fixed, both comply** | - | none |
| 14 | ML-KEM-768 `kem_encapsulate` unsupported on wolf | **by design** | - | device role |
| 15 | `ECDSA_*` header constants wrong for Ed25519; `ED25519_*`/`MLDSA65_*` undefined | **not fixed (header)** | - | |
| 16 | unknown mode: KEM -> UNSUPPORTED, signatures -> INVALID (both implementations) | **not fixed, team decision** | - | changing one changes what callers see |
