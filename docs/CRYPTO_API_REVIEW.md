# Crypto API review (read-only, 2026-11-19)

Scope: `Crypto/include/crypto_api.h`, `session-management/session_ctx.h`, `Crypto/src/crypto_api.c` (+ `kem.c`, `kdf.c`, `utils.c`,
the AEAD path through `hal/`) and `Crypto/src/crypto_api_wolf.c`, read against what the gateway/server/device need. The API was not
changed. Everything here was checked either in the code or by the conformance tests (`tests/conformance`, `docs/CRYPTO_API_CONFORMANCE.md`).
The April design document is not in the repository; the checklist below is the one in the task (session init/destroy, KEM, KDF,
sign/verify, AEAD, return codes), so "design doc says" statements are marked as such.

**Priority:** N = needed now, L = nice to have (later), T = design decision for the team.

## 1. Corrections to what the review checklist assumed

| Assumption | Reality |
|---|---|
| "AEAD has no AAD parameter" | It has: `aead_encrypt/aead_decrypt(..., uint8_t *ad, size_t ad_len)` in the header, both implementations and the HAL (HW + SW). The header's doc comments for the two functions do not list `ad`/`ad_len` (see 6). |
| "ECDSA via libsodium" | Not true: `sig_keygen/sign/verify` in classical mode use **Ed25519** (`crypto_sign_*`): public key 32 B, secret key 64 B (seed ‖ public key), signature 64 B. The header still says ECDSA (constants `ECDSA_*`, comments). |
| Return codes | The header values match the task: OK 0, GENERAL -1, INVALID -2, AUTH -3, BACKEND -4, UNSUPPORTED -5. |

## 2. Requirement table

| Requirement | Present? | Where | Note | Prio |
|---|---|---|---|---|
| `session_init`, `session_rekey`, `session_destroy` | yes | crypto_api.c:36-79, wolf :43-72 | Behave identically (tested): init clears the whole struct and sets modes, default backend `BACKEND_SW`; rekey wipes keys/IV seeds/counters and sets modes; destroy wipes the **whole** struct. | - |
| Choose the AEAD backend for new sessions | yes (sodium only) | `crypto_set_default_backend`, crypto_api.c:31-33 | Was **missing from the wolf file** (link error for any caller); added as a no-op (commit `086587c`). | done |
| KEM: keypair / encapsulate / decapsulate, classical X25519 + ML-KEM-768 | yes | kem.c; wolf :74-200 | Wolf: keypair + decapsulate for both modes, encapsulate for X25519 only (`UNSUPPORTED` for ML-KEM-768; by design, the device never encapsulates; also `UNSUPPORTED` if the wolf build lacks `WOLFSSL_HAVE_MLKEM`). | T (is device-side encapsulate ever needed?) |
| Who creates KEM keys | the **caller's side that decapsulates** | `kem_keypair` | Gateway: `kem_encapsulate` to the server's public key, ephemeral key made inside; server/device: `kem_keypair` then `kem_decapsulate`. libsodium's X25519 secret key is not clamped when stored (clamped inside `crypto_scalarmult`); the wolf side clamps when it generates and accepts either form (RFC 7748 6.1 vector passes on both). | - |
| KDF: HKDF-SHA256, two directions, gateway-first ordering, nonces, `party` | yes | kdf.c; wolf :205-290 | Both match an independent HKDF byte for byte (16 vectors, classical and PQ sizes, both parties). Resets `seq_num_enc/dec` to 0 (tested). Invalid input leaves the context unchanged (tested). | - |
| Sign / verify / key generation, classical + PQ | yes | crypto_api.c:81-190; wolf via the trust backend | Ed25519 (RFC 8032 test 1 passes on both) and ML-DSA-65 (round trip and cross-verification, both directions). Gaps in section 3. | see 3 |
| AEAD AES-256-GCM, 12-byte IV = `iv_seed` XOR `seq_num` (little-endian into bytes 4..11), tag appended | yes | HAL `aes_gcm_sw.c` (+ hw, dma); wolf :295-345 | Both match NIST CAVP (75 + 75 vectors, 33 FAIL cases), SP 800-38D TC13/14 and 112 OpenSSL vectors with AAD and non-zero `seq_num` (incl. `0x0102030405060708`, `0x8000...`, `UINT64_MAX-1`). Bytes identical across backends. | - |
| Receive-side `seq_num` handling | strict in-order only | `aead_decrypt`, HAL | The receiver builds the IV from its **own** `seq_num_dec`; a record only decrypts when it is exactly the expected one. Replay, reordering and loss all return `CRYPTO_ERR_AUTH` and leave the counter unchanged (tested: replay, record 5 while expecting 1). There is no window, no gap recovery, no way to resync except setting `seq_num_dec` by hand. `seq_num_dec` has no exhaustion guard (it wraps to 0 after a successful decrypt at `UINT64_MAX`; the sender stops at `UINT64_MAX-1`, so unreachable with a correct peer). | T (fine on reliable L2/TCP streams; any datagram transport needs the sequence number on the wire and a window) |
| Sequence exhaustion on encrypt | yes | HAL sw + hw; wolf (fixed) | `INVALID`, nothing written, counter unchanged, rekey required (header text). **Wolf did not do this** until `4be5273`. | done |
| Key wiping at `session_destroy` | yes | crypto_api.c:76 (`sodium_memzero`), wolf `wipe()` | Both wipe the whole context (tested: whole struct equals zero). Not wiped by the API: the caller's KEM secret key buffer, the `shared_secret` passed to `kdf_derive`, and `sk` after `kem_decapsulate`; wipe them in the caller. `session_rekey` clears with `memset` (the stores go through a pointer the caller keeps, so they are not elided). `kdf_derive` wipes PRK and the 44-byte output; on a failure of the second direction it wipes the first. | L (document the caller's duty) |
| Rekey | handshake only | `session_rekey` + new KEM + `kdf_derive` | There is no in-session key update (no ratchet/`HKDF-Expand` with a counter). Rekey = full new handshake with fresh nonces (header, contract item 7). | T |
| Query which backend is active | **no** | - | `session_ctx_t.backend` is only the *requested* backend (`BACKEND_HW` silently falls back to SW when the accelerator is busy/failed). The only answers are outside the API: `hal_sw_aes_backend_name()` ("libsodium"/"openssl"/"none") and `hal_get_stats()`. The wolf file has nothing. A caller cannot ask "which implementation am I linked with". | L (a `crypto_backend_name()`; changes the header, so not now) |
| Init requirements | partly undocumented | - | **libsodium:** no caller call is needed for any function here (tested: the conformance binary never calls `sodium_init`): AEAD initialises it lazily (`aes_gcm_sw.c`), `hmac_sha256` has its own flag, `kdf.c`/`kem.c`/`utils.c` do not call it and rely on libsodium's lazy self-initialisation of `randombytes`. `utils.c` says "caller must have called sodium_init()" which is stricter than reality. `crypto_api.c`'s `ensure_sodium_init` uses a plain `static int` (a benign race: `sodium_init` is idempotent and thread safe). **wolfCrypt:** `wolfCrypt_Init()` is not called anywhere; none of the primitives used needs it on the PC (tested), the ESP32 platform layer does its own. Randomness: libsodium `randombytes`; wolf file: `trust_port_random()` (a TRNG on the ESP32). **liboqs:** nothing needed. | L |
| Thread safety / global state | documented contract | header "THREAD SAFETY" | One thread per session; different sessions in parallel. Global state: `g_default_backend` (plain variable, set once at start-up), the libsodium init flag, the HAL's stats and locks (atomic), and in the wolf file none (`kdf_derive` allocates its scratch buffer per call). | - |
| Header documentation | incomplete | see 6 | - | L |
| `CRYPTO_ERR_BACKEND` (-4) returned? | rarely | sig functions | `sign/verify/sig_keygen` in PQ mode return it when liboqs cannot create ML-DSA-65 (`OQS_SIG_new` NULL). The HAL's hardware paths produce it internally but `hal.c` turns it into a software retry, so a caller never sees it from AEAD. | - |
| `CRYPTO_ERR_UNSUPPORTED` (-5) returned? | yes | KEM | Unknown `kem_mode` (all three KEM functions, both implementations, tested), liboqs without ML-KEM-768, wolf ML-KEM encapsulate. **Inconsistent:** an unknown `sig_mode` is `INVALID` (both implementations since `2d94130`), not `UNSUPPORTED`. | T (pick one code for "mode not supported") |

## 3. Gaps and observations in `crypto_api.c` (libsodium/liboqs) - NOT changed

None of these was changed: the header is silent on them and a fix would change what some caller can observe, or needs a header change (rule: only fix what the header documents and no caller can notice).

| # | Observation | Impact | What would have to change downstream | Prio |
|---|---|---|---|---|
| S1 | `verify()` (classical) ignores `signature_len`: `crypto_sign_verify_detached` always reads 64 bytes. A valid signature with `signature_len = 10` is accepted (conformance test prints it as INFO). Wolf rejects a wrong length. | Out-of-bounds read of up to 54 bytes if a caller passes a shorter buffer; callers: `trust_backend_cryptoapi.c` (length from certificate parsing), `manifest_verify_cryptoapi.c` (a 64-byte array), `risk_v2` tests. | Add `signature_len != 64 -> CRYPTO_ERR_AUTH`; every caller must pass exactly 64 (needs a check of the certificate parser). | N (security hygiene) |
| S2 | `sign`, `verify`, `sig_keygen` check no pointer: a NULL `ctx`, `signature` (verify) or, in PQ mode, `signature_len_out` crashes (verified for `verify(.., signature = NULL)` and a NULL `ctx`); the wolf file returns `INVALID` for every NULL pointer (also for a NULL `message` with length 0, which the libsodium path accepts: sign/verify of an empty message with `message = NULL` return OK there). | Crash on bad input instead of an error code; all in-repo callers pass valid pointers. | Add NULL checks (return INVALID). | L |
| S3 | `sig_keygen` classical ignores the return value of `crypto_sign_keypair` (always OK). | None in practice. | - | L |
| S4 | `kem_keypair`/`kem_encapsulate` (classical) use `randombytes_buf` without calling `sodium_init()` first. | Works (lazy init) but the first call may use the portable X25519 implementation until something initialises libsodium. | Call `ensure_sodium_init()`. | L |
| S5 | `kdf_derive` does not wipe the caller's `shared_secret`. | Caller must. | - | L |
| S6 | `session_ctx_t` comment "Decided internally by Crypto API based on HW availability" for `backend` is stale (it is set by `crypto_set_default_backend`). | Doc only. | - | L |

## 4. Constants

| Constant (header) | Value | Real value / check |
|---|---|---|
| `X25519_PK/SK/SHARED/CT_SIZE` | 32 | matches libsodium `crypto_scalarmult_*` (compile-time assert in the test) |
| `KYBER768_PK/SK/CT/SHARED_SIZE` | 1184 / 2400 / 1088 / 32 | match liboqs `OQS_KEM_ml_kem_768_length_*` (compile-time asserts) |
| `DILITHIUM_PK/SK/SIG_SIZE` | 1952 / 4032 / 3309 | match liboqs `OQS_SIG_ml_dsa_65_length_*` (compile-time asserts); the name says Dilithium, the algorithm is ML-DSA-65 |
| `ECDSA_PK_SIZE` / `ECDSA_SK_SIZE` / `ECDSA_SIG_MAX_SIZE` | 64 / 32 / 72 | **wrong for what is implemented**: Ed25519 uses 32 / **64** / 64. No code in the repository uses these constants (grep), but anyone sizing buffers from them would **overflow the secret-key buffer** (32 vs 64). The conformance test writes guard bytes behind `sig_keygen` output and checks 32 + 64. |
| `ED25519_SK_SIZE`, `ED25519_PK_SIZE`, `ED25519_SIG_MAX_SIZE`, `MLDSA65_PK_SIZE`, `MLDSA65_SK_SIZE` | referenced in comments | **not defined anywhere** in the header |
| `AES_GCM_TAG_SIZE`, `NONCE_SIZE`, `AEAD_MAX_PLAINTEXT_BYTES` | 16, 32, (2^32-2)*16 | consistent; the cap is meaningful only where `size_t` is 64 bit |

Changing or adding constants touches the header (rule: never), so this is a team decision (T): add `ED25519_*` and `MLDSA65_*`, keep or deprecate `ECDSA_*`.

## 5. Gap list by priority

**Needed now**
- N1 (S1) `verify` ignores `signature_len` (classical) - not fixed, needs the caller check.
- N2 `ECDSA_SK_SIZE` is 32, the real secret key is 64 bytes (header constant; unused in the repo today, but a trap for new code). Not fixed (header).
- Already fixed in the wolf implementation (it is what the ESP32 builds): encrypt at `UINT64_MAX` (reused IVs), no size cap (crash), plaintext left in the output after a failed decrypt, wrong error codes, missing `crypto_set_default_backend`, X25519 on a stock wolfSSL. See the conformance document.

**Nice to have**
- Document `ad`/`ad_len`, the short-input behaviour, NULL `ctx` behaviour, the Ed25519 sizes and the caller's wipe duties in the header.
- `crypto_backend_name()` / a way to ask which AES path served a record.
- NULL checks in the signature functions (S2), `sodium_init` in `kem.c` (S4).
- A decrypt-side exhaustion guard for symmetry.

**Team decisions**
- Receive window / resynchronisation for non-reliable transports (T-seq).
- In-session rekey without a handshake.
- One error code for "mode not supported" (KEM `UNSUPPORTED`, signatures `INVALID`).
- Whether a device ever needs `kem_encapsulate` for ML-KEM-768 (the wolf file refuses it).
- Rename `ECDSA_*`/`DILITHIUM_*` to the real algorithms (Ed25519, ML-DSA-65).

## 6. Header documentation completeness

- `aead_encrypt/aead_decrypt`: `@param` lists omit `ad`/`ad_len`; "Increments ctx->seq_num" should read `seq_num_enc` / `seq_num_dec`; `@return` of `aead_decrypt` omits `INVALID` for NULL arguments and the short-input case.
- `sign`/`verify`: parameter docs mention `ED25519_SK_SIZE`, `ED25519_SIG_MAX_SIZE`, `ECDSA_PK_SIZE`, `DILITHIUM_*` inconsistently (some do not exist); no statement on NULL `ctx`.
- `sig_keygen`: documents `MLDSA65_PK_SIZE`/`ED25519_*` constants that are not defined.
- `generate_nonce`: contains an "IMPLEMENTATION TODO" about `randombytes_buf` that is settled.
- `kem_encapsulate` says "device's public key"; correct for the gateway but not stated for the server.
- Undocumented behaviour that the tests now pin: failed decrypt leaves no plaintext, counters change only on success, `kdf_derive` leaves the context untouched on error.
