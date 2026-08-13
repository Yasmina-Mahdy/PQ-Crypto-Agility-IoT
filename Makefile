# ── Paths (Local extern libraries) ────────────────────────────────────────
SODIUM_INC  := extern/libsodium/install/include
SODIUM_LIB  := extern/libsodium/install/lib
OQS_INC     := extern/liboqs/build/include
OQS_LIB     := extern/liboqs/build/lib

CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11
LDFLAGS = -Wl,-Bstatic -lsodium -loqs -Wl,-Bdynamic -lcrypto -lpthread -lm

INCLUDES = \
    -I. \
    -I./session-management \
    -I./ca/include \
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

# ── Targets ───────────────────────────────────────────────────────────────────
.PHONY: all server gateway test_risk realtest clean \
        deps deps-liboqs deps-libsodium deps-oqsprovider clean-deps \
        run-gateway run-server

all: server gateway

server: server.c $(CRYPTO_SRCS) ca/src/ca.c $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

gateway: gateway.c $(CRYPTO_SRCS) ca/src/ca.c $(RISK_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

test_risk: test_risk.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ -lpthread -lm

realtest: test_realnet.c $(CRYPTO_SRCS) ca/src/ca.c $(RISK_SRCS) $(LIBOQS_MARKER) $(SODIUM_MARKER)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(filter %.c,$^) $(LIBDIRS) $(LDFLAGS)

clean:
	rm -f server gateway test_risk realtest

# ── Dependency builds ───────────────────────────────────────────────────────
# Each target is keyed off a marker file that its build produces, so `make`
# only pays the (multi-minute) build cost once — reruns are no-ops until you
# `make clean-deps`.

deps: deps-liboqs deps-libsodium deps-oqsprovider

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

# Only needed for PQ (ML-DSA-65) cert support — see ca_global_init() in ca/src/ca.c.
deps-oqsprovider: $(OQSPROV_MODULE)

$(OQSPROV_MODULE): $(LIBOQS_MARKER)
	@[ -d $(OQSPROV_DIR) ] || git clone --branch $(OQSPROVIDER_TAG) --depth 1 \
	    https://github.com/open-quantum-safe/oqs-provider.git $(OQSPROV_DIR)
	rm -rf $(OQSPROV_BUILD)
	cmake -S $(OQSPROV_DIR) -B $(OQSPROV_BUILD) \
	    -Dliboqs_DIR=$(abspath $(LIBOQS_INSTALL))/lib/cmake/liboqs
	cmake --build $(OQSPROV_BUILD) --parallel $$(nproc)

clean-deps:
	rm -rf $(LIBOQS_BUILD) $(LIBOQS_INSTALL) $(SODIUM_DIR)/install $(OQSPROV_BUILD)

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
