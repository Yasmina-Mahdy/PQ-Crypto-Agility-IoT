# ── Paths (Homebrew on Apple Silicon) ────────────────────────────────────────
BREW        := /opt/homebrew
SODIUM_INC  := $(BREW)/include
SODIUM_LIB  := $(BREW)/lib
OQS_INC     := $(BREW)/include
OQS_LIB     := $(BREW)/lib

CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11
LDFLAGS = -lsodium -loqs -lcrypto -lpthread -lm

INCLUDES = \
    -I. \
    -I./session-management \
    -I./ca/include \
    -I./risk_engine/include \
    -I./Crypto/include \
    -I$(BREW)/include

LIBDIRS = -L$(BREW)/lib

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

# ── Targets ───────────────────────────────────────────────────────────────────
.PHONY: all server gateway clean

all: server gateway

server: server.c $(CRYPTO_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ $(LIBDIRS) $(LDFLAGS)

gateway: gateway.c $(CRYPTO_SRCS) ca/src/ca.c $(RISK_SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ $(LIBDIRS) $(LDFLAGS)

clean:
	rm -f server gateway
