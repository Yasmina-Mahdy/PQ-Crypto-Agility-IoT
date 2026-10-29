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

# ── SHA-3/SHAKE on the FPGA (Keccak accelerator) is the default. At run time the HAL falls back to
#    the software implementation whenever the FPGA is missing or fails its self-test (and retries
#    later). Build a software-only binary with `make KECCAK_HW=0`.
KECCAK_HW ?= 1
ifeq ($(KECCAK_HW),1)
CFLAGS      += -DUSE_KECCAK_HW
CRYPTO_SRCS += hal_keccak/keccak_sw.c hal_keccak/keccak_hw.c hal_keccak/hal_keccak.c hal_keccak/oqs_sha3_hw.c
endif

# ── Targets ───────────────────────────────────────────────────────────────────
.PHONY: all server gateway test_risk realtest clean

all: server gateway

server: server.c $(CRYPTO_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ $(LIBDIRS) $(LDFLAGS)

gateway: gateway.c $(CRYPTO_SRCS) ca/src/ca.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ $(LIBDIRS) $(LDFLAGS)

test_risk: test_risk.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ -lpthread -lm

realtest: test_realnet.c $(CRYPTO_SRCS) ca/src/ca.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ $(LIBDIRS) $(LDFLAGS)

clean:
	rm -f server gateway test_risk realtest
