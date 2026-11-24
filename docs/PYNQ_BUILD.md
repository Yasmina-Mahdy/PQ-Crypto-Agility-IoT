# Building for the PYNQ-Z2 (native, on the board)

Board: armv7 Cortex-A9, gcc 11.2, system OpenSSL 3.0.2. The HAL software AES is OpenSSL EVP (`hal/aes_gcm_sw_openssl.c`,
compiled with `-DHAL_SW_AES_OPENSSL`), as in every baseline build; libsodium has no AES-GCM there anyway. Dependencies come from
`tools/build_deps_armv7.sh`, one prefix per library: `P=$HOME/pq-deps/armv7` -> `$P/libsodium`, `$P/liboqs`
(static only, `OQS_USE_OPENSSL=OFF`), `$P/wolfssl`. libsodium has both `.a` and `.so`.

Rules on the board: every hardware command runs with `PQ_BOARD=pynqz2`; the overlay is loaded only with
`tools/load_overlay.py` (B's combined bitstream `<combined .bit from B>` + `<combined .dtbo from B>`, placeholders for B's file names; it checks both PL
clocks, and after a successful load it writes `combined` to the state file, `$PQ_FPGA_STATE_FILE` or `/run/pq_fpga_personality`, so the gateway's combined
mode and the HALs see the combined design; there is no state-file step to do by hand. The state is reset to `none` at the start of every real load, so a
failed load or a wrong clock leaves `none`, never an old `combined`; a `--fake-clocks` dry run writes nothing); nothing here starts PYNQ.
The `pynqz2` preset now holds the combined addresses (AES core 0x43C00000, Keccak core 0x43C10000), so the Keccak hardware has addresses on the Z2.
`KECCAK_HW` is a **make variable**, not an environment variable, and the Makefile default is `KECCAK_HW=1` (Keccak hardware code built in; the
HAL uses it only when the state file says the combined design is loaded, and falls back to software otherwise). The build below uses that default.
`make KECCAK_HW=0 ...` gives a binary without any Keccak hardware code (software only); a default binary can also be kept in software at run time
with the environment variable `KECCAK_BACKEND=sw`.

Status legend: **VERIFIED** = run on the PC against the PC libraries (this proves the source list links; an armv7
build was not possible); **NOT verified** = not run anywhere yet.

## 1. risk_v2 crypto targets: VERIFIED on the PC (HAL_OPENSSL=0 and =1), NOT verified on the board

```
P=$HOME/pq-deps/armv7
make -C risk_v2 test-crypto HAL_OPENSSL=1 \
     EXTRA_INC="-I$P/libsodium/include -I$P/liboqs/include" \
     EXTRA_LIB="-L$P/libsodium/lib -L$P/liboqs/lib -Wl,-rpath,$P/libsodium/lib"
```
(same variables for `tool-manifest`, `tool-replay`, `demo`). The variables are documented at the top of
`risk_v2/Makefile`. With none of them set the commands are byte-identical to the old ones (`make -nB` diff,
checked for all, test, test-crypto, tool-manifest, tool-replay, demo). The `-rpath` is needed because `-lsodium`
picks the `.so`; for a static libsodium put `$P/libsodium/lib/libsodium.a` first in `EXTRA_LIB` instead.

PC check that was run (libraries in `extern/libsodium/install` and `extern/liboqs/build`):
`make -C risk_v2 test-crypto HAL_OPENSSL=0|1 EXTRA_INC=... EXTRA_LIB=...`: both link with no undefined references
and give the same result, 57 PASS and 1 FAIL (`T-31_classical_only_population_costs_the_same_bytes_as_all_classical`,
a failure that is already listed in `docs/risk_v2/STATUS.md`, unrelated to this switch).

## 2. gateway and server (root Makefile): NOT verified (cannot be before the board session)

The root Makefile is read-only for this work and was **not run**, not even with `make -n`.

```
P=$HOME/pq-deps/armv7
make gateway server \
     HAL_OPENSSL=1 \
     SODIUM_INC=$P/libsodium/include  SODIUM_LIB=$P/libsodium/lib \
     OQS_INC=$P/liboqs/include        OQS_LIB=$P/liboqs/lib \
     SODIUM_MARKER=$P/libsodium/lib/libsodium.a \
     LIBOQS_MARKER=$P/liboqs/lib/liboqs.a
```
Why each variable (all read from the Makefile):
- `HAL_OPENSSL=1`: set explicitly (default `auto` probes `<openssl/evp.h>`). Adds `-DHAL_SW_AES_OPENSSL` to `CFLAGS` and
  `hal/aes_gcm_sw_openssl.c` to `HAL_SRCS` (Makefile lines 49-59). `-lcrypto` is already in `LDFLAGS`.
- `KECCAK_HW`: not set, so the Makefile default `KECCAK_HW=1` applies (`-DUSE_KECCAK_HW`, the `hal_keccak/*` sources). Add
  `KECCAK_HW=0` only for a software-only binary: no `-DUSE_KECCAK_HW`, no `hal_keccak/*` sources; `gateway.c` and `server.c`
  guard all Keccak code with `#ifdef USE_KECCAK_HW`, so that build is supported too.
- `SODIUM_INC/SODIUM_LIB/OQS_INC/OQS_LIB`: the defaults point into `extern/` (lines 2-5), which does not exist on the board.
  `LIBDIRS`, `INCLUDES` and `SERVER_INCLUDES` are built from them.
- `SODIUM_MARKER`, `LIBOQS_MARKER`: **essential.** `server`, `gateway` (and `device_pc`, `server_store`, `ca_tool`,
  `rv2_manifest_tool`, `bench-fpga-swap`, most `test-*`) list these two files as prerequisites. If they do not exist, make
  runs their recipes (lines 286-307): `git submodule update`, `git fetch`, `git checkout`, cmake+ninja for liboqs,
  `autogen.sh`+`configure`+`make` for libsodium. Pointing the markers at the real, existing library files means those
  recipes never run. `-D_FILE_OFFSET_BITS=64` is already in `CFLAGS` (line 11).
- `LDFLAGS` links `-Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto -lpthread -lm`: needs the `.a` files, which exist.
- Trust headers: `trust/generated/` is gitignored. `gateway` needs `trust/generated/ca_pk.h` and
  `trust/generated/gateway/node_cert.h` (`server`: `.../server/node_cert.h`); make refuses to build without them and
  never creates them (lines 160-177). Copy them from the machine that holds the CA (`ca_tool embed`); do not run `pki-demo`
  on the board. (On this PC `trust/generated/` currently holds only `ca_pk.h` and `client/`, so `make gateway` would also stop here.)

Targets and variables to avoid on the board:
- `deps`, `deps-liboqs`, `deps-libsodium`, `deps-oqsprovider`, `deps-wolfssl`: dependency builds (network, cmake/ninja,
  autotools, wolfSSL clone). `clean-deps` deletes them.
- Any target whose markers are not overridden as above; `client` / `client_store` also need `WOLFSSL_MARKER`
  (`$P/wolfssl` is not at `extern/wolfssl/install`; override `WOLFSSL_INC`, `WOLFSSL_LIB`, `WOLFSSL_MARKER`).
- `pki-demo`, `test-e2e`, `test-router-e2e`, `test-router-load`, `test-risk-e2e` and other scripted tests: they
  build `ca_tool`, `rv2_manifest_tool` and mint PKI; run them on the PC.

## 3. Plain `make` vs `$(MAKE)` (reported, not changed)

The recipes do use `$(MAKE)`, not plain `make`: Makefile lines 306 and 307
(`$(MAKE) -C $(SODIUM_DIR) -j$$(nproc)` and `$(MAKE) -C $(SODIUM_DIR) install`). GNU make runs recipe lines that contain
`$(MAKE)` even under `-n`/`-nB`, passing `-n` down. With `-B` the marker rule is forced, and the libsodium autotools
sub-make then remade its generated Makefiles (`am--refresh`), because make remakes makefiles even in dry-run mode.
That is what the accidental refresh in `extern/libsodium` was. Lines 290-298 (`cd ... && cmake`, `ninja`) and 304-305
(`./autogen.sh -s`, `./configure`) are plain shell commands and are only printed under `-n`. So: `make -n <target>` is
safe only when the marker files already exist and `-B` is not used. Suggestion for later: never use `-B` (or `-W` on the marker) with dependency targets.
