# Risk v2 build: standalone, does not touch root Makefile / v1 targets.
# Core is portable C11 (no gnu extensions); root repo uses gnu11 (see docs/risk_v2/REPO_MAP.md).
CC      ?= cc
CFLAGS  ?= -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -O1 -D_FILE_OFFSET_BITS=64
ROOT    := ..
INC     := -Iinclude
BUILD   := build
LIB_SRC := $(wildcard src/*/*.c)
LIB_OBJ := $(patsubst src/%.c,$(BUILD)/%.o,$(LIB_SRC))
CLI     := $(BUILD)/rv2_explain $(BUILD)/rv2_registry_report
TESTS   := $(patsubst $(ROOT)/tests/risk_v2/unit/%.c,$(BUILD)/%,$(wildcard $(ROOT)/tests/risk_v2/unit/test_*.c))

.PHONY: all test clean check-adapter
all: $(BUILD)/librisk_v2.a $(CLI)

$(BUILD)/%.o: src/%.c $(wildcard include/*.h src/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INC) -c -o $@ $<

$(BUILD)/librisk_v2.a: $(LIB_OBJ)
	ar rcs $@ $^

HDRS := $(wildcard include/*.h src/*/*.h $(ROOT)/tests/risk_v2/unit/*.h)
$(BUILD)/test_%: $(ROOT)/tests/risk_v2/unit/test_%.c $(HDRS) $(BUILD)/librisk_v2.a
	$(CC) $(CFLAGS) $(INC) -Isrc/core -DRV2_ROOT='"$(abspath $(ROOT))"' -o $@ $< $(BUILD)/librisk_v2.a -lpthread -lm

$(BUILD)/rv2_%: tools/rv2_%.c $(BUILD)/librisk_v2.a
	$(CC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/librisk_v2.a -lm

test: $(CLI) $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -rf $(BUILD)

# Syntax-only check of the optional crypto_api adapter (needs no libsodium/liboqs).
check-adapter:
	$(CC) -std=gnu11 -fsyntax-only -Wall -Wextra $(INC) -I$(ROOT) -I$(ROOT)/Crypto/include -I$(ROOT)/session-management optional/manifest_verify_cryptoapi.c

# ── Crypto-backed tests (real Crypto API; need libsodium + liboqs) ─────────────
# Override PREFIX for a non-standard install: make test-crypto PREFIX=/usr/local
PREFIX      ?= $(firstword $(wildcard /opt/homebrew /usr/local /usr))
SSL_PREFIX  ?= $(firstword $(wildcard /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3 /usr))
CRY_SRCS    := $(ROOT)/Crypto/src/crypto_api.c $(ROOT)/Crypto/src/kdf.c $(ROOT)/Crypto/src/kem.c $(ROOT)/Crypto/src/utils.c \
               $(ROOT)/hal/hal.c $(ROOT)/hal/aes_gcm_sw.c $(ROOT)/hal/aes_gcm_hw.c $(ROOT)/hal/aes_gcm_dma.c optional/manifest_verify_cryptoapi.c
CRY_CFLAGS  := -std=gnu11 -Wall -Wextra -O1 $(INC) -I$(ROOT)/tests/risk_v2/unit -Isrc/core -Ioptional -I$(ROOT) -I$(ROOT)/Crypto/include -I$(ROOT)/hal -I$(ROOT)/session-management \
               -I$(PREFIX)/include -I$(SSL_PREFIX)/include -DRV2_ROOT='"$(abspath $(ROOT))"'
CRY_LIBS    := -L$(PREFIX)/lib -L$(SSL_PREFIX)/lib -lsodium -loqs -lcrypto -lpthread -lm
CRY_TESTS   := $(patsubst $(ROOT)/tests/risk_v2/crypto/%.c,$(BUILD)/crypto_%,$(wildcard $(ROOT)/tests/risk_v2/crypto/test_*.c))

.PHONY: crypto-available test-crypto
crypto-available:
	@test -f $(PREFIX)/include/sodium.h -a -d $(PREFIX)/include/oqs

$(BUILD)/crypto_%: $(ROOT)/tests/risk_v2/crypto/%.c $(CRY_SRCS) $(BUILD)/librisk_v2.a $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CRY_CFLAGS) -o $@ $< $(CRY_SRCS) $(BUILD)/librisk_v2.a $(CRY_LIBS)

test-crypto: $(CRY_TESTS)
	@for t in $(CRY_TESTS); do ./$$t || exit 1; done

# Manifest signing tool (dev/demo): make -C risk_v2 tool-manifest  ->  build/rv2_manifest_tool
.PHONY: tool-manifest
tool-manifest: $(BUILD)/rv2_manifest_tool
$(BUILD)/rv2_manifest_tool: tools/rv2_manifest_tool.c $(CRY_SRCS) $(BUILD)/librisk_v2.a $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CRY_CFLAGS) -o $@ $< $(CRY_SRCS) $(BUILD)/librisk_v2.a $(CRY_LIBS)

# Hospital trace replayer (T-31, NFR-8): make -C risk_v2 tool-replay && risk_v2/build/rv2_replay
.PHONY: tool-replay
tool-replay: $(BUILD)/rv2_replay
$(BUILD)/rv2_replay: tools/rv2_replay.c $(CRY_SRCS) $(BUILD)/librisk_v2.a $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CRY_CFLAGS) -o $@ $< $(CRY_SRCS) $(BUILD)/librisk_v2.a $(CRY_LIBS)

# Guided scenario demo: make -C risk_v2 demo
.PHONY: demo
demo: $(BUILD)/rv2_demo
	@$(BUILD)/rv2_demo
