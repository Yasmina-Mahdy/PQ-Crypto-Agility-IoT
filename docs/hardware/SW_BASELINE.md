# The unaccelerated software baseline

**Decision (supervisor).** The software numbers the thesis leads with use **no dedicated CPU crypto instructions**: no ARM AES,
PMULL (carry-less multiply, used by GCM), SHA-1 or SHA-256 instructions (and, where present, SHA-512 / SHA-3 / SM3 / SM4).
**NEON** (general SIMD, standard on gateway-class ARM) stays on. Accelerated software numbers (libsodium AES, default OpenSSL,
default liboqs) are still measured, but they are **secondary** and labelled `tier=accelerated`. The FPGA numbers are compared
against the baseline rows.

Why: the KR260's Cortex-A53 has the ARMv8 crypto extensions, the PYNQ-Z2's Cortex-A9 does not. With the instructions on, the
"software" side would be a different machine on each board and the FPGA speedup would depend on a CPU feature, not on the design.
Baseline = the same plain-software reference on both boards.

## What is off, per component

| Component | Used for | Baseline setting | How |
|---|---|---|---|
| OpenSSL 3.5.5 | **software AES-256-GCM** (the Crypto API and the HAL's software backend) | `OPENSSL_armcap=0x1` = NEON only | set + verified at process start (below) |
| liboqs 0.15.0 | ML-KEM-768, ML-DSA-65 | NEON on; ARM AES / SHA2 / SHA3 instructions off; no OpenSSL | `tools/build_liboqs.sh`: `OQS_DIST_BUILD=OFF`, `OQS_USE_ARM_NEON_INSTRUCTIONS=ON`, `OQS_USE_ARM_{AES,SHA2,SHA3}_INSTRUCTIONS=OFF`, `OQS_USE_OPENSSL=OFF` |
| libsodium | HKDF-SHA256, X25519, Ed25519, randombytes | none needed: these paths are portable C | audit below; its AES-GCM is **not called** any more |
| our software Keccak (`hal/keccak/keccak_sw.c`) | SHA3/SHAKE reference | none needed: plain C, no intrinsics, no asm | audit below |
| wolfSSL | ESP32 / `crypto_api_wolf.c` only, not the gateway | not part of this baseline | - |

Crypto API change: AES-GCM was libsodium's (AES-NI / ARM crypto where the CPU has them; OpenSSL only on a CPU without AES). Now
`hal_aes_gcm_sw_*` is **always OpenSSL** when OpenSSL is compiled in (the default of both Makefile and CMake), so `crypto_api.c`
and the HAL's software fallback use the same code. Everything else is unchanged. A build with `HAL_OPENSSL=0` still uses
libsodium's AES-GCM as before (and is not a baseline build). `hal_sw_aes_force_libsodium_for_test(1)` (tests only) selects
libsodium again; the tests use it as the reference.

## How it is enforced and verified

`hal/sw_baseline.c` is compiled into the OpenSSL AES backend (`aes_gcm_sw_openssl.c` includes it), so **every program that links
that backend gets it, with no change in its `main()`**: the gateway, the server, the HAL tests, `pqbench`, the conformance tests.
It is a constructor (priority 101), so it runs before `main()`:

1. `PQ_ACCEL=1` in the environment means an explicit **accelerated** run (the secondary benchmark rows): nothing is masked, the log
   line says `mode=ACCELERATED`. Never set it for a baseline run.
2. Otherwise on ARM: if `OPENSSL_armcap` is not exactly `0x1` it is set to `0x1` and the program **re-executes itself once**
   (a shared libcrypto reads the variable while it is being loaded, which is before any constructor of the program; a caller
   cannot widen the mask: `OPENSSL_armcap=0x3d` is replaced).
3. It reads OpenSSL's capability word `OPENSSL_armcap_P` and **refuses to start** (message, exit code 70) if any AES, SHA-1,
   SHA-256, PMULL, SHA-512, SM3, SM4 or SHA-3 bit is set (`PQ_ARMCAP_CRYPTO` in `hal/sw_baseline.h`).
4. It logs one line to stderr (`PQ_BASELINE_QUIET=1` silences it): mode, arch, `OPENSSL_armcap`, the capability word, whether it
   was verified, the OpenSSL version. `Crypto/src/kem.c` logs the liboqs build info (version and the `OQS_DIST_BUILD`,
   `OQS_USE_OPENSSL`, `OQS_USE_ARM_*` flags it was compiled against). `pq_benchmark.py` writes both into `metadata.json`
   (`baseline` block) and the run README.

**The capability word can only be read from a static libcrypto** (a shared one does not export `OPENSSL_armcap_P`).
`tools/build_openssl.sh` therefore builds OpenSSL static, and the `PQ_OPENSSL_PREFIX` builds (Makefile, CMake, conformance
builder) define `PQ_BASELINE_STRICT`: with it, an ARM build whose capability word is not readable is **refused** instead of
warned about. A build against the system OpenSSL (no prefix: "behaves as before") still sets the mask, but logs
`WARNING ... NOT verified`.

**x86_64 PC (development only, not a target):** the analogous mask `OPENSSL_ia32cap=~0x200000200000000:~0x60020000000:~0x100000000`
(PCLMULQDQ + AES-NI + SHA + VAES + VPCLMULQDQ + SHA-512) is set the same way. OpenSSL does not export its x86 capability vector, so
there it is set but **not verifiable** (`verified=no`). Measured effect: `openssl speed -evp aes-256-gcm -bytes 8192`, 3.0 GB/s
unmasked vs 0.2 GB/s masked, so the mask works.

## Building the prefixes (on the board, native; needs internet)

```
PQ_DEPS=$HOME/pq-deps tools/build_openssl.sh    # -> $PQ_DEPS/<arch>/openssl   (arch: aarch64 = KR260, armv7 = PYNQ-Z2, x86_64 = PC)
PQ_DEPS=$HOME/pq-deps tools/build_liboqs.sh     # -> $PQ_DEPS/<arch>/liboqs
make PQ_OPENSSL_PREFIX=$PQ_DEPS/aarch64/openssl PQ_LIBOQS_PREFIX=$PQ_DEPS/aarch64/liboqs gateway server
cmake -DPQ_OPENSSL_PREFIX=... -DPQ_LIBOQS_PREFIX=... ;  PQ_OPENSSL_PREFIX=... PQ_LIBOQS_PREFIX=... tools/run_all_checks.sh
python3 tools/pq_benchmark.py --board kr260_combined ...     # finds $PQ_DEPS/<arch>/{openssl,liboqs} itself (PQ_DEPS default ~/pq-deps)
```
Note: `tools/build_deps_armv7.sh` (older) uses `PQ_DEPS=~/pq-deps/armv7` *including* the arch; the new scripts take the root and add
`<arch>`. Both can live side by side (`~/pq-deps/armv7/libsodium` next to `~/pq-deps/armv7/openssl`); the conformance builder's
`DEPS=$HOME/pq-deps/armv7` picks up `$DEPS/openssl` if it exists. The two PQ_* variables unset = the system OpenSSL and the repo's
`extern/liboqs`, exactly as before.

## libsodium and our software Keccak: no ARM crypto instructions (how it was checked)

1. **Source.** libsodium 1.0.22 (the board build) contains ARM crypto-extension code in exactly two places (grep for `vaesq`, `vmull_p64`,
   `vsha*`, `veor3q`, `vrax1`): the AES-256-GCM implementation (`crypto_aead/aes256gcm/armcrypto`) and a SHA-3 `keccak1600_armsha3`;
   both are runtime-dispatched on `has_armcrypto`. The code paths we use (HKDF-SHA256, SHA-512 inside Ed25519, X25519, `sodium_memzero`) are portable C. The
   `extern/libsodium` submodule (1.0.23 dev) additionally has AEGIS, ipcrypt and an ARM SHA-256 (`crypto_hash/sha256/cp`), but compiled only under
   `__ARM_FEATURE_SHA2`, which the default `gcc -O2` on aarch64 does not define. `hal/keccak/keccak_sw.c` has no intrinsics and no
   inline asm. The baseline AES path does not call libsodium's AES-GCM at all.
2. **Binary.** `tools/check_no_cpu_crypto.sh [--allow REGEX] FILE...` disassembles an archive, object or executable and lists
   every object member / function that contains a dedicated crypto instruction (ARM: `aese aesd aesmc pmull sha1* sha256* sha512*
   eor3 rax1 xar bcax sm3* sm4*`; x86: the AES-NI / PCLMUL / SHA-NI / VAES equivalents). Anything not matched by `--allow` is a
   violation (exit 1). **Run on the PC (x86 analogue):**
   * `libsodium.a`: only `aead_aes256gcm_aesni`, `aegis128l/256_aesni`, `ipcrypt_aesni` contain such instructions. No SHA-256, SHA-512,
     Curve25519, Ed25519, HKDF or Keccak member does. (17 function-level hits, all in those four members.)
   * `keccak_sw.o`: none. liboqs from `build_liboqs.sh`: none. Default liboqs (`extern/`): 11 function-level hits, `aes128_ni`, `aes256_ni`, ...
   * OpenSSL's `libcrypto.a` has them (its assembly) and is covered by the runtime mask, which is the point of step 3 above.

   **Not run on ARM yet** (no board access in this task): please run `tools/check_no_cpu_crypto.sh --allow 'aes256gcm|aegis|ipcrypt|keccak1600_armsha3' libsodium.a`
   and the same for `keccak_sw.o`, `liboqs.a` (expect none) on the KR260 once. The decisive check for a whole binary is
   the capability word printed at start-up (`armcap_P=0x1 verified=yes`).

## Benchmark rows (`tools/pq_benchmark.py`, `tools/pqbench/pqbench.c`)

Every raw/summary row has a `tier` column; speedups are against the baseline rows; the README of a run lists baseline rows first.

| tier | rows |
|---|---|
| `baseline` | `openssl` (AES, OPENSSL_armcap=0x1), `openssl_speed` (anchor, same mask), `keccak_sw`, `liboqs_sw` (baseline liboqs; labelled `accelerated` if only the default liboqs was found) |
| `accelerated` (secondary) | `libsodium` (AES), `openssl_accel` / `openssl_speed_accel` (default OpenSSL, `PQ_ACCEL=1`), `liboqs_sw_accel` (second binary `pqbench_accel` linked with the default liboqs) |
| `hardware` | `axi_lite`, `dma_poll`, `dma_irq`, `keccak_hw*`, `liboqs_keccak_hw` |
| `other` | `wolfcrypt`, `openssl_scalar` (armcap=0: *everything* off incl. NEON), `keccak_openssl` |

`metadata.json` -> `baseline`: the capability line of the baseline process, the OpenSSL and liboqs prefixes used (or "not found"),
the liboqs build flags of both binaries, and the rule. If the prefixes are missing the tool still runs, warns, and labels the liboqs rows
`accelerated`.

## Caveats

* **Table-based software AES is not constant-time.** The baseline is a *performance* reference, not a side-channel-hardened
  implementation. With only NEON, OpenSSL on ARM takes AES/GHASH paths that include table lookups for some input sizes
  (e.g. the 4-bit GHASH tables and the `aes-armv4` table AES on short inputs; bit-sliced / `vpaes` NEON paths are timing-hardened).
  Which path runs depends on the size and the arch and was **not audited**. The CPU instructions and the FPGA core do not have this
  weakness, so "baseline is slower" must not be read as "baseline is equivalent security-wise".
* PYNQ-Z2 (Cortex-A9) has no ARM crypto extensions, so baseline and accelerated OpenSSL are the same code there; the secondary rows only
  differ on the KR260.
* Only the **x86 PC** was available for this change: the ARM branches of `build_openssl.sh` / `build_liboqs.sh`, the real read of
  `OPENSSL_armcap_P` from a static libcrypto, and `check_no_cpu_crypto.sh` on ARM are written but not run on a board. The refusal logic
  is tested on the PC by compiling the ARM branch with a fake capability word (`tests/sw_baseline_arm_helper.c`).
* `docs/hw_runs/` results taken before this change used libsodium / default OpenSSL for the software rows; they are accelerated numbers.

## Tests

| test | shows |
|---|---|
| `test_sw_baseline` | bit table; this process is baseline; **refuses to start** (exit 70) on words with AES+PMULL / AES+SHA1+SHA256; clean word starts `verified=yes`; `PQ_ACCEL=1` lifts it; a caller's `OPENSSL_armcap=0x3d` is replaced; HAL AES is `openssl`, TC14 |
| `test_sw_aes_chooser` | HAL AES (OpenSSL) vs libsodium: NIST TC13/TC14, 300 random vectors, 70000 B + 300 B AAD, tamper cases, both directions, identical CT||TAG |
| `test_sw_aes_noinit` | libsodium reference initialised by the chooser itself; default backend is openssl |
| conformance (`tools/run_conformance.sh`) | Crypto API AES-GCM (now OpenSSL) vs NIST CAVP + wolfCrypt, both directions (`--check`) |
