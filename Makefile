# ── Paths (Local extern libraries) ────────────────────────────────────────
SODIUM_INC  := extern/libsodium/install/include
SODIUM_LIB  := extern/libsodium/install/lib
OQS_INC     := extern/liboqs/build/include
OQS_LIB     := extern/liboqs/build/lib
WOLFSSL_INC := extern/wolfssl/install/include
WOLFSSL_LIB := extern/wolfssl/install/lib

# ── Unaccelerated software baseline prefixes (tools/build_openssl.sh, tools/build_liboqs.sh) ───────────
# Unset (default): the repo's extern/liboqs and the system OpenSSL, exactly as before. Set e.g.
#   make PQ_OPENSSL_PREFIX=$$PQ_DEPS/aarch64/openssl PQ_LIBOQS_PREFIX=$$PQ_DEPS/aarch64/liboqs ...
# OpenSSL is then linked STATIC (so the process can verify its capability word, -DPQ_BASELINE_STRICT) and liboqs comes from
# the prefix (NEON on, ARM AES/SHA2/SHA3 instructions off). The software AES-256-GCM is OpenSSL with OPENSSL_armcap=0x1.
PQ_OPENSSL_PREFIX ?=
PQ_LIBOQS_PREFIX  ?=
OSSL_STATIC :=
OSSL_DYN    := -lcrypto
OSSL_INC    :=
ifneq ($(PQ_LIBOQS_PREFIX),)
OQS_INC := $(PQ_LIBOQS_PREFIX)/include
OQS_LIB := $(PQ_LIBOQS_PREFIX)/lib
endif
ifneq ($(PQ_OPENSSL_PREFIX),)
OSSL_INC    := -I$(PQ_OPENSSL_PREFIX)/include
OSSL_STATIC := -L$(PQ_OPENSSL_PREFIX)/lib -lcrypto
OSSL_DYN    := -ldl
endif

CC      = gcc
CFLAGS  = -Wall -Wextra -std=gnu11 -D_FILE_OFFSET_BITS=64 $(OSSL_INC)
ifneq ($(PQ_OPENSSL_PREFIX),)
CFLAGS += -DPQ_BASELINE_STRICT=1
endif
# -lcrypto here is NOT for ca.h/X.509 (apps/server.c has no ca.h dependency at all
# — see below) — it's because this project's liboqs build has
# OQS_USE_SHA2_OPENSSL=ON, so liboqs itself links libcrypto for SHA2
# acceleration. That's an orthogonal, pre-existing characteristic of the
# liboqs build, independent of the CA/X.509 layer.
LDFLAGS = -Wl,-Bstatic -lsodium -loqs $(OSSL_STATIC) -Wl,-Bdynamic $(OSSL_DYN) -lpthread -lm

INCLUDES = \
    -I. \
    -I./session-management \
    -I./ca/include \
    -I./risk/include \
    -I./risk/optional \
    -I./Crypto/include \
    -I$(SODIUM_INC) \
    -I$(OQS_INC)

# apps/server.c has zero ca.h/X.509 dependency (see apps/server.c's header comment) —
# no -I./ca/include needed for it.
SERVER_INCLUDES = \
    -I. \
    -I./session-management \
    -I./risk/include \
    -I./risk/optional \
    -I./Crypto/include \
    -I$(SODIUM_INC) \
    -I$(OQS_INC)

LIBDIRS = -L$(SODIUM_LIB) -L$(OQS_LIB)

# ── Shared source groups ──────────────────────────────────────────────────────
# AES-256-GCM in crypto_api.c goes through the HAL (SW backend: OpenSSL EVP when OpenSSL is compiled in, see HAL_OPENSSL
# below, libsodium only without it / HW backends)
HAL_SRCS = \
    hal/hal.c \
    hal/aes_gcm_sw.c \
    hal/aes_gcm_hw.c \
    hal/aes_gcm_dma.c \
    hal/fpga_personality.c

# OpenSSL software AES-GCM. When compiled in it is ALWAYS the HAL's software AES (the thesis baseline, OpenSSL EVP with the CPU
# AES instructions masked; hal/aes_gcm_sw.c), on every board. HAL_OPENSSL=auto (default): on if <openssl/evp.h> compiles;
# 0: off (the HAL's software AES is then libsodium's), 1: force on. -lcrypto is already in LDFLAGS.
HAL_OPENSSL ?= auto
ifeq ($(HAL_OPENSSL),auto)
HAL_OPENSSL := $(shell echo '\#include <openssl/evp.h>' | $(CC) $(OSSL_INC) -E -x c - >/dev/null 2>&1 && echo 1 || echo 0)
endif
ifeq ($(HAL_OPENSSL),1)
CFLAGS   += -DHAL_SW_AES_OPENSSL
HAL_SRCS += hal/aes_gcm_sw_openssl.c   # includes hal/sw_baseline.c (the baseline enforcement)
endif

CRYPTO_SRCS = \
    Crypto/src/crypto_api.c \
    Crypto/src/kdf.c \
    Crypto/src/kem.c \
    Crypto/src/utils.c \
    $(HAL_SRCS)

# ── Layer-2 transport (--l2): reliable stream over EtherType 0x88B5 frames ─────
L2_SRCS = session-management/l2_stream.c session-management/l2_link.c
# ── SHA-3/SHAKE on the FPGA (Keccak accelerator) is the default. At run time the HAL falls back to
#    the software implementation whenever the FPGA is missing or fails its self-test (and retries
#    later). Build a software-only binary with `make KECCAK_HW=0`.
KECCAK_HW ?= 1
ifeq ($(KECCAK_HW),1)
CFLAGS      += -DUSE_KECCAK_HW
CRYPTO_SRCS += hal/keccak/keccak_sw.c hal/keccak/keccak_hw.c hal/keccak/hal_keccak.c hal/keccak/oqs_sha3_hw.c
endif

# ── Build-time trust (see trust/include/trust_anchor.h) ────────────────────
# Every node compiles in the CA public key and its OWN CA-issued cert. Both live
# in trust/generated/, written by `ca_tool embed --node <name>` after a human
# approved that node's request (ca_tool sign) — see README. trust_anchor.c
# includes them as "ca_pk.h" and "node_cert.h", so each binary gets its own
# -I./trust/generated/<node>.
TRUST_GEN        := trust/generated
TRUST_CORE_SRCS  := trust/src/der_min.c trust/src/trust_verify.c trust/src/csr.c trust/src/codec.c
TRUST_ANCHOR_SRC := trust/src/trust_anchor.c
# platform port: where the SECRET key lives (see trust/include/trust_port.h)
TRUST_PORT_POSIX := trust/port/posix/trust_port_posix.c
# signature backend for server/gateway/ca_tool (liboqs/libsodium)...
TRUST_CAPI_SRCS  := trust/src/trust_backend_cryptoapi.c trust/src/cert_verify.c
# ...and for the client (wolfCrypt only)
TRUST_WOLF_SRC   := trust/src/trust_backend_wolfssl.c

# Risk engine v2 (hybrid: registry + rho decide every stream, JEV labels "undefined" ones). Linked into the
# gateway (decides) and the server (stream layer). Its own tests: tools/risk/run_all_tests.sh.
RISK_SRCS = $(wildcard risk/src/*/*.c) risk/optional/manifest_verify_cryptoapi.c

# ── External dependency builds (liboqs, libsodium, oqsprovider) ────────────
#
# liboqs and libsodium are git submodules (empty until `git submodule update
# --init` has run); oqsprovider is a plain clone (not a submodule) since it's
# only needed for PQ (ML-DSA-65) certificate issuance/verification, not for
# building gateway/server themselves.
#
# liboqs is pinned to the 0.15.0 TAG, not the submodule's floating commit.
# Anything past that tag has already dropped SPHINCS+ (replaced by SLH-DSA —
# see extern/liboqs/RELEASE.md), which the latest released oqsprovider
# (0.11.0) doesn't know about yet: building oqsprovider against a newer
# liboqs fails with "OQS_SIG_alg_sphincs_* undeclared". Bump LIBOQS_TAG only
# once a newer oqsprovider release supports SLH-DSA.
LIBOQS_TAG      := 0.15.0
OQSPROVIDER_TAG := 0.11.0

LIBOQS_DIR      := extern/liboqs
LIBOQS_BUILD    := $(LIBOQS_DIR)/build
LIBOQS_INSTALL  := $(LIBOQS_DIR)/install
# ninja install's package-config output — used as this target's up-to-date marker
LIBOQS_MARKER   := $(LIBOQS_INSTALL)/lib/cmake/liboqs/liboqsConfig.cmake
# a prefix from tools/build_liboqs.sh is a prerequisite that must already exist (no rule builds it here)
ifneq ($(PQ_LIBOQS_PREFIX),)
LIBOQS_MARKER   := $(PQ_LIBOQS_PREFIX)/lib/liboqs.a
endif

SODIUM_DIR      := extern/libsodium
SODIUM_MARKER   := $(SODIUM_LIB)/libsodium.a

OQSPROV_DIR     := extern/oqs-provider
OQSPROV_BUILD   := $(OQSPROV_DIR)/_build
OQSPROV_MODULE  := $(OQSPROV_BUILD)/lib/oqsprovider.so

# wolfSSL backs ca_wolfssl.c (see ca/src/ca_wolfssl.c) — the constrained/IoT
# client backend, as opposed to ca_openssl.c which apps/server.c/gateway.c use.
# Built via wolfSSL's CMake build (not autotools/autogen.sh: that needs
# libtool, which this project's other deps don't otherwise require). ML-DSA-65
# is native to wolfCrypt here — no liboqs/oqsprovider bridge needed, wolfSSL
# dropped liboqs support upstream in favor of its own implementation.
#
# Cloned+built outside the repo tree, in $(WOLFSSL_SRC_CACHE), rather than
# under extern/ like the other deps: wolfSSL's git history carries IDE/
# project files with filenames too long for a Windows-backed filesystem
# (this repo commonly lives under OneDrive) — cloning it there fails even
# from WSL. Only the small install/ output (headers + libwolfssl.a) is
# copied into extern/wolfssl/install.
WOLFSSL_TAG       := v5.9.2-stable
WOLFSSL_INSTALL   := extern/wolfssl/install
WOLFSSL_MARKER    := $(WOLFSSL_INSTALL)/lib/libwolfssl.a
WOLFSSL_SRC_CACHE := $(HOME)/.cache/pq-crypto-agility-iot/wolfssl-src

# ── Targets ───────────────────────────────────────────────────────────────────
.PHONY: all server server_store gateway device_pc client client_store ca_tool rv2_manifest_tool clean \
        deps deps-liboqs deps-libsodium deps-oqsprovider deps-wolfssl clean-deps \
        run-gateway run-server pki-demo test-l2 test-l2-e2e test-kdf-kat test-pq-interop test-gateway-negotiate test-wolf-mlkem test-wolf-mldsa test-pq-certs test-cert-verify-v2 test-l2-pq-messages test-router-units test-router-e2e test-router-streams sim-fleet test-fleet demo-full demo-live test-router-load bench-fpga-swap test-kdf-kat-pq test-l2-e2e-pq test-trust test-enroll test-e2e test-esp32-port test-ca-interop \
        test-risk-e2e test-l2-attacks stats-l2 stats-l2-bench stats-l2-esp32 synth_demo test-synth

# `client` is not in `all`: it needs wolfSSL (`make deps-wolfssl`), which the
# Gateway/Server path does not.
all: server gateway

# The generated trust headers are produced by `ca_tool embed`, never by make:
# a build must not silently mint or rotate trust. If one is missing, say how to
# create it. (Present headers are ordinary prerequisites, so re-embedding
# rebuilds the affected binaries.)
$(TRUST_GEN)/ca_pk.h:
	@echo "error: $@ does not exist." >&2
	@echo "  Enroll the node and embed its trust: ca_tool keygen / sign / embed (see README)," >&2
	@echo "  or, for a local demo with NO human approval: make pki-demo" >&2
	@false

$(TRUST_GEN)/%/node_id.h:
	@echo "error: $@ does not exist." >&2
	@echo "  Write it with:  ca_tool embed --node <name> --ca-only   (needs only the CA public key)" >&2
	@false

$(TRUST_GEN)/%/node_cert.h:
	@echo "error: $@ does not exist." >&2
	@echo "  Enroll the node and embed its trust: ca_tool keygen / sign / embed (see README)," >&2
	@echo "  or, for a local demo with NO human approval: make pki-demo" >&2
	@false

server: apps/server.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_CAPI_SRCS) $(RISK_SRCS) \
        $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/server/node_cert.h $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(SERVER_INCLUDES) -I$(TRUST_GEN) -I$(TRUST_GEN)/server -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# A PC stand-in for a device that speaks the risk-v2 stream layer: apps/server.c in its --l2 device role, built with the
# DEVICE's certificate (node "client", CN Client-Node-01). Opens known streams (--open-stream) and "undefined" ones
# (--open-undefined NAME:DEVICE:FIELD,FIELD:DEPARTMENT) so both risk decision paths can be shown. Reads its key from
# $$PQ_PKI_DIR/client_identity_*.key.
device_pc: apps/server.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_CAPI_SRCS) $(RISK_SRCS)         $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/client/node_cert.h $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(SERVER_INCLUDES) -I$(TRUST_GEN) -I$(TRUST_GEN)/client -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# Synthetic demo data (session-management/synth_data.c): print what a stream type would send, and its unit test. No
# crypto, no hardware. `./synth_demo ecg-waveform-stream 5`; see tools/synth_demo.c.
synth_demo: tools/synth_demo.c session-management/synth_data.c
	$(CC) $(CFLAGS) -I. -o $@ $^ -lm
test-synth: tests/test_synth.c session-management/synth_data.c
	@mkdir -p build
	$(CC) $(CFLAGS) -I. -o build/test_synth $^ -lm
	./build/test_synth

# Server that enrolls itself (the flow the client_store / ESP32 runs): -DTRUST_NODE_CERT_STORE, so the
# certificate is NOT compiled in — only the CA public key and node_id.h (`ca_tool embed --node server
# --ca-only`). `./server_store --enroll <host>[:port]` makes its keys, sends its request to
# ca/tools/enroll_server.py and installs the issued certs under $$PQ_PKI_DIR. Same handshake otherwise.
server_store: apps/server.c apps/client_console.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_CAPI_SRCS) $(RISK_SRCS) \
        $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/server/node_id.h $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) -DTRUST_NODE_CERT_STORE $(SERVER_INCLUDES) -I$(TRUST_GEN) -I$(TRUST_GEN)/server -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# The Gateway no longer links ca.h / ca_openssl.c: it runs no CA and issues
# nothing (that is ca_tool's job) — it just carries its own baked-in cert.
gateway: apps/gateway.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_CAPI_SRCS) $(RISK_SRCS) \
         $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/gateway/node_cert.h $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -I$(TRUST_GEN) -I$(TRUST_GEN)/gateway -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# Board only (run as root from the repo root): does switching the FPGA between AES-GCM and Keccak pay off?
bench-fpga-swap: tools/bench_fpga_swap
tools/bench_fpga_swap: tools/bench_fpga_swap.c $(CRYPTO_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# Client: wolfCrypt-only trust-anchor verifier (no liboqs/libsodium/OpenSSL).
client: apps/client.c apps/client_console.c $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_WOLF_SRC) \
        $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/client/node_cert.h $(WOLFSSL_MARKER)
	$(CC) $(CFLAGS) -I. -I./session-management -I$(WOLFSSL_INC) -I$(TRUST_GEN) -I$(TRUST_GEN)/client \
	    -o $@ $(filter %.c,$^) -L$(WOLFSSL_LIB) -lwolfssl -lm -lpthread

# Client that generates its own keys and stores the CA-issued cert (the flow the ESP32
# runs): -DTRUST_NODE_CERT_STORE, so only the CA public key and node_id.h are compiled in.
# Keys and certs live as files under $PQ_PKI_DIR (trust_port_posix.c). For testing on a PC.
client_store: apps/client.c apps/client_console.c $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_WOLF_SRC) \
        $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/client/node_id.h $(WOLFSSL_MARKER)
	$(CC) $(CFLAGS) -DTRUST_NODE_CERT_STORE -I. -I./session-management -I$(WOLFSSL_INC) -I$(TRUST_GEN) -I$(TRUST_GEN)/client \
	    -o $@ $(filter %.c,$^) -L$(WOLFSSL_LIB) -lwolfssl -lm -lpthread

# CA administration + node enrollment (ca/tools/ca_tool.c). Uses the OpenSSL
# ca.h backend to issue certs, so PQ needs oqsprovider on OpenSSL < 3.5.
ca_tool: ca/tools/ca_tool.c ca/src/ca_openssl.c $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) \
         trust/src/trust_backend_cryptoapi.c $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) $(if $(wildcard $(OQSPROV_MODULE)),-DOQSPROV_DEFAULT_DIR='"$(abspath $(OQSPROV_BUILD))/lib"',) \
	    -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# Signs device manifests for the gateway's risk engine (dev/demo: the issuer key is a plain file):
#   ./rv2_manifest_tool keygen issuer ; ./rv2_manifest_tool sign issuer.sk manifest.json > signed.json
rv2_manifest_tool: risk/tools/rv2_manifest_tool.c $(CRYPTO_SRCS) $(RISK_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# ── ca.h backend cross-check ────────────────────────────────────────────────
# test_ca.c (ca/tests/test_ca.c) is compiled twice — once per ca.h backend —
# to prove ca_openssl.c and ca_wolfssl.c are drop-in interchangeable behind
# the same header, and that certs either one issues verify under the other
# (Ed25519 and ML-DSA-65 both). See ca/tests/test_ca.c's usage comment.
test_ca_openssl: ca/tests/test_ca.c ca/src/ca_openssl.c Crypto/src/crypto_api.c $(HAL_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) -I. -I./ca/include -I./Crypto/include -I./session-management \
	    -I$(SODIUM_INC) -I$(OQS_INC) \
	    -o $@ $(filter %.c,$^) -L$(SODIUM_LIB) -L$(OQS_LIB) \
	    -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto -lpthread -lm

test_ca_wolfssl: ca/tests/test_ca.c ca/src/ca_wolfssl.c Crypto/src/crypto_api.c $(HAL_SRCS) $(WOLFSSL_MARKER) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) -I. -I./ca/include -I./Crypto/include -I./session-management \
	    -I$(WOLFSSL_INC) -I$(SODIUM_INC) -I$(OQS_INC) \
	    -o $@ $(filter %.c,$^) -L$(SODIUM_LIB) -L$(OQS_LIB) \
	    -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto \
	    -L$(WOLFSSL_LIB) -lwolfssl -lm -lpthread

# Runs both backends against each other's output — a self-contained regression
# check for cross-library PQ cert interop, no apps/client.c required to exercise it.
test-ca-interop: test_ca_openssl test_ca_wolfssl
	@mkdir -p /tmp/ca-interop
	@echo "-- generating (openssl) --"; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl gen classical /tmp/ca-interop/ossl_ed25519.der /tmp/ca-interop/ossl_ed25519_ca.der; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl gen pq        /tmp/ca-interop/ossl_mldsa65.der /tmp/ca-interop/ossl_mldsa65_ca.der; \
	echo "-- generating (wolfssl) --"; \
	./test_ca_wolfssl gen classical /tmp/ca-interop/wolf_ed25519.der /tmp/ca-interop/wolf_ed25519_ca.der; \
	./test_ca_wolfssl gen pq        /tmp/ca-interop/wolf_mldsa65.der /tmp/ca-interop/wolf_mldsa65_ca.der; \
	echo "-- cross-verifying --"; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl verify /tmp/ca-interop/wolf_ed25519.der; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl verify /tmp/ca-interop/wolf_mldsa65.der; \
	./test_ca_wolfssl verify /tmp/ca-interop/ossl_ed25519.der; \
	./test_ca_wolfssl verify /tmp/ca-interop/ossl_mldsa65.der; \
	echo "-- CSR import+issue round-trip (both backends, both modes) --"; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl csr classical; \
	OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./test_ca_openssl csr pq; \
	./test_ca_wolfssl csr classical; \
	./test_ca_wolfssl csr pq

clean:
	rm -f server server_store gateway device_pc client client_store ca_tool rv2_manifest_tool test_ca_openssl test_ca_wolfssl
	rm -rf build/test-trust build/test-enroll build/test-e2e build/test-esp32-port build/test-risk-e2e

# ── Dependency builds ───────────────────────────────────────────────────────
# Each target is keyed off a marker file that its build produces, so `make`
# only pays the (multi-minute) build cost once — reruns are no-ops until you
# `make clean-deps`.

deps: deps-liboqs deps-libsodium deps-oqsprovider deps-wolfssl

deps-liboqs: $(LIBOQS_MARKER)

$(LIBOQS_MARKER):
	@[ -f $(LIBOQS_DIR)/CMakeLists.txt ] || git submodule update --init $(LIBOQS_DIR)
	cd $(LIBOQS_DIR) && git fetch --tags --depth 1 origin tag $(LIBOQS_TAG) 2>/dev/null \
	    || (cd $(LIBOQS_DIR) && git fetch --unshallow --tags)
	cd $(LIBOQS_DIR) && git checkout $(LIBOQS_TAG)
	rm -rf $(LIBOQS_BUILD) $(LIBOQS_INSTALL)
	mkdir -p $(LIBOQS_BUILD)
	cd $(LIBOQS_BUILD) && cmake -GNinja .. \
	    -DCMAKE_INSTALL_PREFIX=$(abspath $(LIBOQS_INSTALL)) \
	    -DBUILD_SHARED_LIBS=OFF \
	    -DOQS_BUILD_ONLY_LIB=ON
	cd $(LIBOQS_BUILD) && ninja
	cd $(LIBOQS_BUILD) && ninja install

deps-libsodium: $(SODIUM_MARKER)

$(SODIUM_MARKER):
	@[ -f $(SODIUM_DIR)/autogen.sh ] || git submodule update --init $(SODIUM_DIR)
	cd $(SODIUM_DIR) && ./autogen.sh -s
	cd $(SODIUM_DIR) && ./configure --prefix=$(abspath $(SODIUM_DIR))/install
	$(MAKE) -C $(SODIUM_DIR) -j$$(nproc)
	$(MAKE) -C $(SODIUM_DIR) install

# Only needed for PQ (ML-DSA-65) cert support — see ca_global_init() in ca/src/ca_openssl.c.
deps-oqsprovider: $(OQSPROV_MODULE)

$(OQSPROV_MODULE): $(LIBOQS_MARKER)
	@[ -d $(OQSPROV_DIR) ] || git clone --branch $(OQSPROVIDER_TAG) --depth 1 \
	    https://github.com/open-quantum-safe/oqs-provider.git $(OQSPROV_DIR)
	rm -rf $(OQSPROV_BUILD)
	cmake -S $(OQSPROV_DIR) -B $(OQSPROV_BUILD) \
	    -Dliboqs_DIR=$(abspath $(LIBOQS_INSTALL))/lib/cmake/liboqs
	cmake --build $(OQSPROV_BUILD) --parallel $$(nproc)

deps-wolfssl: $(WOLFSSL_MARKER)

$(WOLFSSL_MARKER):
	rm -rf $(WOLFSSL_SRC_CACHE)
	git clone --depth 1 --branch $(WOLFSSL_TAG) \
	    https://github.com/wolfSSL/wolfssl.git $(WOLFSSL_SRC_CACHE)
	rm -rf $(WOLFSSL_SRC_CACHE)/build extern/wolfssl/install
	cmake -S $(WOLFSSL_SRC_CACHE) -B $(WOLFSSL_SRC_CACHE)/build -G Ninja \
	    -DCMAKE_INSTALL_PREFIX=$(abspath $(WOLFSSL_INSTALL)) \
	    -DWOLFSSL_CERTGEN=yes -DWOLFSSL_CERTREQ=yes -DWOLFSSL_CERTEXT=yes \
	    -DWOLFSSL_ED25519=yes -DWOLFSSL_MLDSA=yes -DWOLFSSL_SHA3=yes \
	    -DBUILD_SHARED_LIBS=no
	cmake --build $(WOLFSSL_SRC_CACHE)/build --parallel $$(nproc)
	cmake --install $(WOLFSSL_SRC_CACHE)/build

clean-deps:
	rm -rf $(LIBOQS_BUILD) $(LIBOQS_INSTALL) $(SODIUM_DIR)/install $(OQSPROV_BUILD) \
	       extern/wolfssl/install $(WOLFSSL_SRC_CACHE)

# ── PKI / trust ─────────────────────────────────────────────────────────────
# ca_tool loads oqsprovider via $OPENSSL_MODULES for ML-DSA-65 on OpenSSL < 3.5
# (OpenSSL 3.5+ has it built in; a missing provider is then only a warning).
PKI_DIR ?= pki
CA_ENV   = $(if $(wildcard $(OQSPROV_MODULE)),OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib,)

# DEMO ONLY: runs the whole enrollment on this machine and approves every
# request itself (--assume-yes), i.e. WITHOUT the human approval that is the
# point of ca_tool sign. For a real deployment run the steps by hand:
#   ca_tool init                       (CA machine, once)
#   ca_tool keygen --node server       (on the node)   -> pki/server.csr
#   ca_tool sign pki/server.csr        (CA machine; a human compares fingerprints)
#   ca_tool embed --node server        (node build machine), then make server
# Re-run over an existing PKI with:  make pki-demo FORCE=--force
pki-demo: ca_tool
	@echo "== DEMO PKI: auto-approving every certificate request (no human check) =="
	$(CA_ENV) ./ca_tool init --pki-dir $(PKI_DIR) --no-passphrase $(FORCE)
	@for n in server gateway client; do \
	    ./ca_tool keygen --node $$n --pki-dir $(PKI_DIR) $(FORCE) && \
	    $(CA_ENV) ./ca_tool sign $(PKI_DIR)/$$n.csr --pki-dir $(PKI_DIR) --assume-yes && \
	    ./ca_tool embed --node $$n --pki-dir $(PKI_DIR) --gen-dir $(TRUST_GEN) || exit 1; \
	done
	@echo "== done: now  make server gateway client =="

# Scripted checks (scripts/test_trust.sh): enrolls in a scratch dir, then has a
# freshly built client accept CA-issued certs and reject foreign / tampered /
# wrong-CN ones, in both modes.
test-trust: ca_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" WOLFSSL_INC="$(WOLFSSL_INC)" WOLFSSL_LIB="$(WOLFSSL_LIB)" \
	CA_ENV="$(CA_ENV)" TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" ./scripts/test_trust.sh

# Network enrollment end to end on loopback: device console `enroll` -> ca/tools/enroll_server.py ->
# ca_tool sign -> `enroll-fetch` (scripts/test_enroll.sh).
test-enroll: ca_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" WOLFSSL_INC="$(WOLFSSL_INC)" WOLFSSL_LIB="$(WOLFSSL_LIB)" \
	CA_ENV="$(CA_ENV)" TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" ./scripts/test_enroll.sh

# The embedded / ESP32 configuration, checked on this machine: the client built
# against the MINIMAL wolfCrypt (wolfcrypt_min/) with the "none" port, then driven
# through its console with real certificates (scripts/test_wolfcrypt_min.sh).
# Layer-2 stream + pump unit tests (no root, no hardware): lossy-link transfer, restart and
# dead-peer detection, and the socketpair pump over AF_UNIX datagrams.
test-l2:
	@mkdir -p build
	$(CC) $(CFLAGS) -I. -o build/test_l2_stream tests/test_l2_stream.c session-management/l2_stream.c
	./build/test_l2_stream
	$(CC) $(CFLAGS) -I. -o build/test_l2_link tests/test_l2_link.c $(L2_SRCS) -lpthread
	./build/test_l2_link
	$(CC) $(CFLAGS) -I. -o build/test_l2_stale tests/test_l2_stale.c session-management/l2_stream.c -lpthread
	./build/test_l2_stale

# The routing label, the idle-timeout rules (with their research basis) and the AP station-list parser.
test-router-units:
	@mkdir -p build
	$(CC) $(CFLAGS) -I. -o build/test_router_units tests/test_router_units.c $(L2_SRCS) -lpthread
	./build/test_router_units

# Devices <-> gateway (--router) <-> servers (--router) on this PC: names from certificates, labels,
# the classical / PQ connections per server, idle timeouts, finding an offline device, queues.
# One router gateway, three devices of different classes, per-stream decisions on each device hop (P1-1). PC only: the
# devices are apps/server.c in its --l2 device role, so no wolfSSL is needed.
test-router-streams: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" 	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" 	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" 	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" 	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" 	./scripts/test_router_streams.sh

# Fleet simulation (P1-2): N devices of many classes, M servers, one router gateway. `make sim-fleet FLEET_ARGS="12 3 --duration 90"`;
# `make test-fleet` = 8 devices, 2 servers, 60 s, with the checks (no drop, oracle agreement, PQ only on PQ hops).
FLEET_ARGS ?= 8 2 --duration 60
FLEET_ENV = CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" 	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" 	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" 	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" 	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)"
sim-fleet: ca_tool rv2_manifest_tool
	$(FLEET_ENV) ./scripts/sim_fleet.sh $(FLEET_ARGS)

# The full PoC demo as one continuous run (demo-ui/docs/RUNBOOK.md): `make demo-full DEMO_ARGS="--record full-demo-pc"`.
DEMO_ARGS ?=
demo-full: ca_tool rv2_manifest_tool
	$(FLEET_ENV) ./scripts/demo_full.sh $(DEMO_ARGS)

# The live demo rig: gateway + servers + JEV, devices started by the UI's buttons (demo-ui/docs/RUNBOOK.md).
demo-live: ca_tool rv2_manifest_tool
	$(FLEET_ENV) ./scripts/demo_live.sh $(DEMO_ARGS)

test-fleet: ca_tool rv2_manifest_tool
	$(FLEET_ENV) ./scripts/sim_fleet.sh 8 2 --duration 60 --assert

test-router-e2e: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" WOLFSSL_ROOT="$(abspath $(WOLFSSL_SRC_CACHE))" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	./scripts/test_router_e2e.sh

# Many devices and servers at once through one router gateway (LOAD_DEVICES, LOAD_MESSAGES)
test-router-load: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" WOLFSSL_ROOT="$(abspath $(WOLFSSL_SRC_CACHE))" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	./scripts/test_router_load.sh

# The PQ handshake's message sizes (5.4 KB certificates, 3.3 KB CertVerify, 2.3 KB KeyExchange; ~22 KB per run)
# through the L2 stream under loss: fragmentation across L2 frames and the send queue (no root, no hardware).
test-l2-pq-messages:
	@mkdir -p build
	$(CC) $(CFLAGS) -I. -o build/test_l2_pq_messages tests/test_l2_pq_messages.c session-management/l2_stream.c
	./build/test_l2_pq_messages

test-esp32-port: ca_tool $(WOLFSSL_MARKER)
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" WOLFSSL_ROOT="$(WOLFSSL_SRC_CACHE)" ./scripts/test_wolfcrypt_min.sh

# Full Gateway <-> Server handshake over loopback with certs from a scratch PKI,
# plus negative runs (scripts/test_e2e.sh).
test-e2e: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	./scripts/test_e2e.sh

# kdf_derive known-answer test, same source against both implementations: kdf.c (libsodium) and
# crypto_api_wolf.c (wolfCrypt, the ESP32 device). Needs the wolfSSL source cache (deps-wolfssl).
test-kdf-kat: $(LIBOQS_MARKER) $(SODIUM_MARKER)
	@mkdir -p build
	$(CC) $(CFLAGS) $(INCLUDES) -o build/test_kdf_kat_sodium tests/test_kdf_kat.c Crypto/src/kdf.c Crypto/src/utils.c \
	    $(LIBDIRS) -Wl,-Bstatic -lsodium -Wl,-Bdynamic
	./build/test_kdf_kat_sodium
	$(CC) -std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -I. -I./session-management -I./Crypto/include \
	    -I./firmware/esp32_console/components/wolfcrypt_min/include -I./wolfcrypt_min -I$(abspath $(WOLFSSL_SRC_CACHE)) \
	    -o build/test_kdf_kat_wolf tests/test_kdf_kat.c Crypto/src/crypto_api_wolf.c \
	    $(TRUST_CORE_SRCS) $(TRUST_PORT_POSIX) trust/src/trust_backend_wolfssl.c \
	    $(addprefix $(abspath $(WOLFSSL_SRC_CACHE))/wolfcrypt/src/,$(addsuffix .c,$(shell grep -E '^[a-z0-9_]+$$' wolfcrypt_min/sources.txt))) \
	    -lm -lpthread
	./build/test_kdf_kat_wolf

# ML-KEM-768 and ML-DSA-65 interoperability, liboqs <-> wolfCrypt (tests only; the device build config is
# not touched). Uses the full wolfSSL install (extern/wolfssl/install), which has its own RNG.
PQI_CFLAGS = $(CFLAGS) -I$(OQS_INC) -I$(WOLFSSL_INC)
PQI_LIBS   = -L$(OQS_LIB) -L$(WOLFSSL_LIB) -Wl,-Bstatic -loqs -lwolfssl -Wl,-Bdynamic -lcrypto -lpthread -lm
test-pq-interop: $(LIBOQS_MARKER) $(WOLFSSL_MARKER) tests/pq_interop/pq_interop_info.c tests/pq_interop/pq_interop_kem.c tests/pq_interop/pq_interop_dsa.c
	@mkdir -p build
	$(CC) $(PQI_CFLAGS) -o build/pq_interop_info tests/pq_interop/pq_interop_info.c $(PQI_LIBS)
	$(CC) $(PQI_CFLAGS) -o build/pq_interop_kem  tests/pq_interop/pq_interop_kem.c  $(PQI_LIBS)
	$(CC) $(PQI_CFLAGS) -o build/pq_interop_dsa  tests/pq_interop/pq_interop_dsa.c  $(PQI_LIBS)
	./build/pq_interop_info
	./build/pq_interop_kem
	./build/pq_interop_dsa

# Gateway mode negotiation: the policy helper (pure unit test) and the handshake-level tests that
# drive apps/gateway.c's step4 / rekey functions over a socketpair (apps/gateway.c is #included, main renamed).
test-gateway-negotiate: apps/gateway.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) $(TRUST_CAPI_SRCS) $(RISK_SRCS) \
        tests/test_gateway_negotiate.c tests/test_gateway_modes.c \
        $(TRUST_GEN)/ca_pk.h $(TRUST_GEN)/gateway/node_cert.h $(LIBOQS_MARKER) $(SODIUM_MARKER)
	@mkdir -p build
	$(CC) $(CFLAGS) -I. -o build/test_gateway_negotiate tests/test_gateway_negotiate.c
	./build/test_gateway_negotiate
	$(CC) $(CFLAGS) -Wno-unused-function $(INCLUDES) -I$(TRUST_GEN) -I$(TRUST_GEN)/gateway -o build/test_gateway_modes \
	    tests/test_gateway_modes.c $(L2_SRCS) $(CRYPTO_SRCS) $(TRUST_CORE_SRCS) $(TRUST_ANCHOR_SRC) $(TRUST_PORT_POSIX) \
	    $(TRUST_CAPI_SRCS) $(RISK_SRCS) $(LIBDIRS) $(LDFLAGS)
	./build/test_gateway_modes

# Device-side ML-KEM-768 (Crypto/src/crypto_api_wolf.c with the DEVICE wolfcrypt_min config and DEVICE_PQ_KEM):
# the real crypto_api.h entry points against liboqs, plus the kdf_derive known-answer test with PQ-sized
# public values on both implementations. Needs the wolfSSL source cache (deps-wolfssl).
WOLF_DEV_SRCS = $(addprefix $(abspath $(WOLFSSL_SRC_CACHE))/wolfcrypt/src/,$(addsuffix .c,$(shell grep -E '^[a-z0-9_]+$$' wolfcrypt_min/sources.txt)))
WOLF_DEV_CFLAGS = -std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -DDEVICE_PQ_KEM -I. -I./session-management -I./Crypto/include \
    -I./firmware/esp32_console/components/wolfcrypt_min/include -I./wolfcrypt_min -I$(abspath $(WOLFSSL_SRC_CACHE)) -I$(OQS_INC)
test-wolf-mlkem: $(LIBOQS_MARKER) tests/test_wolf_mlkem.c
	@mkdir -p build
	$(CC) $(WOLF_DEV_CFLAGS) -Wl,--wrap=malloc,--wrap=free -o build/test_wolf_mlkem tests/test_wolf_mlkem.c Crypto/src/crypto_api_wolf.c \
	    $(TRUST_CORE_SRCS) $(TRUST_PORT_POSIX) trust/src/trust_backend_wolfssl.c $(WOLF_DEV_SRCS) \
	    -L$(OQS_LIB) -loqs -lcrypto -lm -lpthread
	./build/test_wolf_mlkem

# Device-side ML-DSA-65 sign / verify / keygen through the crypto_api.h entry points against liboqs.
test-wolf-mldsa: $(LIBOQS_MARKER) tests/test_wolf_mldsa.c
	@mkdir -p build
	$(CC) $(WOLF_DEV_CFLAGS) -Wl,--wrap=malloc,--wrap=free -o build/test_wolf_mldsa tests/test_wolf_mldsa.c Crypto/src/crypto_api_wolf.c \
	    $(TRUST_CORE_SRCS) $(TRUST_PORT_POSIX) trust/src/trust_backend_wolfssl.c $(WOLF_DEV_SRCS) \
	    -L$(OQS_LIB) -loqs -lcrypto -lm -lpthread
	./build/test_wolf_mldsa

# Certificates issued by ca/ (both modes, including the 5.4 KB ML-DSA-65 ones) checked by the device's wolfCrypt
# verifier: accept, reject (foreign CA, tampering, truncation, wrong CN, wrong algorithm), buffer sizes.
test-pq-certs: ca_tool
	CC="$(CC)" CA_ENV="$(CA_ENV)" WOLF_DEV_CFLAGS="$(WOLF_DEV_CFLAGS)" WOLF_DEV_SRCS="$(WOLF_DEV_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" sh ./scripts/test_pq_certs.sh

# What cert_verify signs ("PQ-IoT CertVerify v2": domain | label | algorithm id | transcript hash), pinned
# independently and checked with wolfCrypt (device) and liboqs (gateway).
test-cert-verify-v2: $(LIBOQS_MARKER) tests/test_cert_verify_v2.c
	@mkdir -p build
	$(CC) $(WOLF_DEV_CFLAGS) -o build/test_cert_verify_v2 tests/test_cert_verify_v2.c trust/src/cert_verify.c Crypto/src/crypto_api_wolf.c \
	    $(TRUST_CORE_SRCS) $(TRUST_PORT_POSIX) trust/src/trust_backend_wolfssl.c $(WOLF_DEV_SRCS) \
	    -L$(OQS_LIB) -loqs -lcrypto -lm -lpthread
	./build/test_cert_verify_v2

test-kdf-kat-pq: $(LIBOQS_MARKER) $(SODIUM_MARKER)
	@mkdir -p build
	$(CC) $(CFLAGS) $(INCLUDES) -o build/test_kdf_kat_pq_sodium tests/test_kdf_kat_pq.c Crypto/src/kdf.c Crypto/src/utils.c \
	    $(LIBDIRS) -Wl,-Bstatic -lsodium -Wl,-Bdynamic
	./build/test_kdf_kat_pq_sodium
	$(CC) $(WOLF_DEV_CFLAGS) -o build/test_kdf_kat_pq_wolf tests/test_kdf_kat_pq.c Crypto/src/crypto_api_wolf.c \
	    $(TRUST_CORE_SRCS) $(TRUST_PORT_POSIX) trust/src/trust_backend_wolfssl.c $(WOLF_DEV_SRCS) -lm -lpthread
	./build/test_kdf_kat_pq_wolf

# Full Gateway <-> Server handshake and data over the layer-2 transport (no root needed).
test-l2-e2e: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" WOLFSSL_ROOT="$(abspath $(WOLFSSL_SRC_CACHE))" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	./scripts/test_l2_e2e.sh

# The device's PQ key exchange end to end against the real gateway over layer 2 (no root needed):
# PQ KEM + classical signatures, fallbacks, mixed cases and in-flight tamper tests.
test-l2-e2e-pq: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" WOLFSSL_ROOT="$(abspath $(WOLFSSL_SRC_CACHE))" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	sh ./scripts/test_l2_e2e_pq.sh

# ── Run convenience targets ─────────────────────────────────────────────────
# Both nodes read their secret key from $(PKI_DIR)/<node>_identity_*.key
# (override with PQ_PKI_DIR) and carry the CA public key + their own cert baked
# in — see `make pki-demo`.

# SERVER_HOST lets `make run-gateway` target a remote server, e.g.:
#   make run-gateway SERVER_HOST=34.201.xx.xx
SERVER_HOST ?= 127.0.0.1

run-gateway: gateway
	PQ_PKI_DIR=$(PKI_DIR) ./gateway $(SERVER_HOST) 9000

run-server: server
	PQ_PKI_DIR=$(PKI_DIR) ./server 9000

# The hybrid risk model end to end through the real binaries (no root, no GPU): a device (server --l2 in its
# device role) opens a known stream and an "undefined" one; the gateway decides the first by registry + rho,
# has the second labelled by enroll_type.py against the MOCK Jev server, and escalates to PQ live.
test-risk-e2e: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	sh ./scripts/test_risk_e2e.sh

# On-path attacker between the real gateway and device over layer 2 (tools/l2_mitm.py):
# tampered / forged / dropped / replayed frames at every phase; nothing tampered is ever accepted.
test-l2-attacks: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	sh ./scripts/test_l2_attacks.sh

# Statistics and stress tests of the layer-2 stream and the end-to-end system (tools/l2stats/run.py).
# STATS = overhead latency impair attacks scale | all ; L2STATS_ARGS e.g. --quick, --reps 50, --max-devices 256.
# Results in build/l2stats/<test>-<date>/ (CSV, JSON, LaTeX). Long: see tools/l2stats/README.md.
STATS ?= all
L2STATS_ARGS ?=
stats-l2: ca_tool rv2_manifest_tool
	CC="$(CC)" CFLAGS="$(CFLAGS)" CA_ENV="$(CA_ENV)" L2_SRCS="$(L2_SRCS)" WOLFSSL_ROOT="$(abspath $(WOLFSSL_SRC_CACHE))" \
	INCLUDES="$(INCLUDES)" SERVER_INCLUDES="$(SERVER_INCLUDES)" LIBDIRS="$(LIBDIRS)" LDFLAGS="$(LDFLAGS)" \
	CRYPTO_SRCS="$(CRYPTO_SRCS)" RISK_SRCS="$(RISK_SRCS)" \
	TRUST_CORE_SRCS="$(TRUST_CORE_SRCS)" TRUST_ANCHOR_SRC="$(TRUST_ANCHOR_SRC)" TRUST_CAPI_SRCS="$(TRUST_CAPI_SRCS)" \
	TRUST_PORT_SRC="$(TRUST_PORT_POSIX)" \
	python3 tools/l2stats/run.py $(STATS) $(L2STATS_ARGS)

# The stream alone: loss / delay / jitter sweeps on a simulated wire, CPU throughput, cost of rejecting forged frames.
stats-l2-bench: $(SODIUM_MARKER)
	@mkdir -p build
	$(CC) -O2 -Wall -Wextra -std=gnu11 -I. -I$(SODIUM_INC) -o build/bench_l2_stream tests/bench_l2_stream.c \
	    session-management/l2_stream.c $(SODIUM_LIB)/libsodium.a -lpthread
	./build/bench_l2_stream build/l2stats/bench-$$(date +%Y%m%d-%H%M%S) $(L2STATS_ARGS)

# The real ESP32 over Wi-Fi (gateway already running on the board): needs pyserial (the ESP-IDF python has it).
stats-l2-esp32:
	python3 tools/l2stats/run.py esp32 $(L2STATS_ARGS)
