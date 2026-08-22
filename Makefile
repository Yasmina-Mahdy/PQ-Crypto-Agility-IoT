# ── Paths (Local extern libraries) ────────────────────────────────────────
SODIUM_INC  := extern/libsodium/install/include
SODIUM_LIB  := extern/libsodium/install/lib
OQS_INC     := extern/liboqs/build/include
OQS_LIB     := extern/liboqs/build/lib
WOLFSSL_INC := extern/wolfssl/install/include
WOLFSSL_LIB := extern/wolfssl/install/lib

CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11
# -lcrypto here is NOT for ca.h/X.509 (server.c has no ca.h dependency at all
# — see below) — it's because this project's liboqs build has
# OQS_USE_SHA2_OPENSSL=ON, so liboqs itself links libcrypto for SHA2
# acceleration. That's an orthogonal, pre-existing characteristic of the
# liboqs build, independent of the CA/X.509 layer.
LDFLAGS = -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto -lpthread -lm

INCLUDES = \
    -I. \
    -I./session-management \
    -I./ca/include \
    -I./risk_engine/include \
    -I./Crypto/include \
    -I$(SODIUM_INC) \
    -I$(OQS_INC)

# server.c has zero ca.h/X.509 dependency (see ca/include/ca.h and
# server.c's header comment — the Gateway is the only node that calls into
# ca.h) — no -I./ca/include needed for it.
SERVER_INCLUDES = \
    -I. \
    -I./session-management \
    -I./risk_engine/include \
    -I./Crypto/include \
    -I$(SODIUM_INC) \
    -I$(OQS_INC)

LIBDIRS = -L$(SODIUM_LIB) -L$(OQS_LIB)

# ── Shared source groups ──────────────────────────────────────────────────────
CRYPTO_SRCS = \
    Crypto/src/crypto_api.c \
    Crypto/src/kdf.c \
    Crypto/src/kem.c \
    Crypto/src/utils.c

RISK_SRCS = \
    risk_engine/src/risk_api.c \
    risk_engine/src/risk_collect.c \
    risk_engine/src/risk_config.c \
    risk_engine/src/risk_decision.c \
    risk_engine/src/risk_ers.c \
    risk_engine/src/risk_scores.c \
    risk_engine/src/risk_session.c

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

SODIUM_DIR      := extern/libsodium
SODIUM_MARKER   := $(SODIUM_LIB)/libsodium.a

OQSPROV_DIR     := extern/oqs-provider
OQSPROV_BUILD   := $(OQSPROV_DIR)/_build
OQSPROV_MODULE  := $(OQSPROV_BUILD)/lib/oqsprovider.so

# wolfSSL backs ca_wolfssl.c (see ca/src/ca_wolfssl.c) — the constrained/IoT
# client backend, as opposed to ca_openssl.c which server.c/gateway.c use.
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
.PHONY: all server gateway test_risk realtest clean \
        deps deps-liboqs deps-libsodium deps-oqsprovider deps-wolfssl clean-deps \
        run-gateway run-server test-ca-interop

all: server gateway

server: server.c $(CRYPTO_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(SERVER_INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

gateway: gateway.c $(CRYPTO_SRCS) ca/src/ca_openssl.c $(RISK_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

test_risk: test_risk.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ -lpthread -lm

realtest: test_realnet.c $(CRYPTO_SRCS) ca/src/ca_openssl.c $(RISK_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

# ── ca.h backend cross-check ────────────────────────────────────────────────
# test_ca.c (ca/tests/test_ca.c) is compiled twice — once per ca.h backend —
# to prove ca_openssl.c and ca_wolfssl.c are drop-in interchangeable behind
# the same header, and that certs either one issues verify under the other
# (Ed25519 and ML-DSA-65 both). See ca/tests/test_ca.c's usage comment.
test_ca_openssl: ca/tests/test_ca.c ca/src/ca_openssl.c Crypto/src/crypto_api.c $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) -I. -I./ca/include -I./Crypto/include -I./session-management \
	    -I$(SODIUM_INC) -I$(OQS_INC) \
	    -o $@ $(filter %.c,$^) -L$(SODIUM_LIB) -L$(OQS_LIB) \
	    -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto -lpthread -lm

test_ca_wolfssl: ca/tests/test_ca.c ca/src/ca_wolfssl.c Crypto/src/crypto_api.c $(WOLFSSL_MARKER) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) -I. -I./ca/include -I./Crypto/include -I./session-management \
	    -I$(WOLFSSL_INC) -I$(SODIUM_INC) -I$(OQS_INC) \
	    -o $@ $(filter %.c,$^) -L$(SODIUM_LIB) -L$(OQS_LIB) \
	    -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto \
	    -L$(WOLFSSL_LIB) -lwolfssl -lm -lpthread

# Runs both backends against each other's output — a self-contained regression
# check for cross-library PQ cert interop, no client.c required to exercise it.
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
	rm -f server gateway test_risk realtest test_ca_openssl test_ca_wolfssl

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

# ── Run convenience targets ─────────────────────────────────────────────────
# ca_global_init() loads "oqsprovider" via OpenSSL's provider search path,
# which reads $OPENSSL_MODULES — without it, PQ (ML-DSA-65) identity/cert
# generation fails ("algorithm 'mldsa65' not available") while Classical
# (Ed25519) mode keeps working. These targets set it for you; PQ mode still
# needs `make deps-oqsprovider` to have been run at least once.

# SERVER_HOST lets `make run-gateway` target a remote server, e.g.:
#   make run-gateway SERVER_HOST=34.201.xx.xx
SERVER_HOST ?= 127.0.0.1

run-gateway: gateway
	@if [ -f $(OQSPROV_MODULE) ]; then \
	    OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./gateway $(SERVER_HOST) 9000; \
	else \
	    echo "[make] oqsprovider not built — PQ (ML-DSA-65) mode unavailable, Classical still works."; \
	    echo "[make] run 'make deps-oqsprovider' to enable PQ mode."; \
	    ./gateway $(SERVER_HOST) 9000; \
	fi

run-server: server
	@if [ -f $(OQSPROV_MODULE) ]; then \
	    OPENSSL_MODULES=$(abspath $(OQSPROV_BUILD))/lib ./server 9000; \
	else \
	    echo "[make] oqsprovider not built — PQ (ML-DSA-65) mode unavailable, Classical still works."; \
	    echo "[make] run 'make deps-oqsprovider' to enable PQ mode."; \
	    ./server 9000; \
	fi
