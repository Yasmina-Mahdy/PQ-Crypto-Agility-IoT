# Risk v2 build: standalone, does not touch root Makefile / v1 targets.
#
# ── Building the crypto-backed targets for the PYNQ-Z2 (armv7, native on the board) ───────────────────────────────
# Targets affected: test-crypto, tool-manifest, tool-replay, demo (everything that links CRY_SRCS). The pure-C targets
# (all, test) need no switch. PC and KR260 builds are unchanged: with none of the variables below set, the commands
# are byte-identical to what this Makefile produced before they existed (checked with `make -nB` diffs).
#
# Why a switch: libsodium has no AES-GCM on the PYNQ-Z2's Cortex-A9, so the HAL software AES falls back to OpenSSL
# (hal/aes_gcm_sw_openssl.c). That file is compiled in ONLY with -DHAL_SW_AES_OPENSSL; the source list below is by hand.
#
#   HAL_OPENSSL=1   adds $(ROOT)/hal/aes_gcm_sw_openssl.c to CRY_SRCS and "-DHAL_SW_AES_OPENSSL -D_FILE_OFFSET_BITS=64"
#                   to CRY_CFLAGS (CRY_CFLAGS does not inherit CFLAGS; the board builds use the 64-bit off_t define).
#                   -lcrypto is already in CRY_LIBS (the board's system OpenSSL 3). Default 0; there is no "auto".
#   EXTRA_INC       extra compiler flags, put FIRST in CRY_CFLAGS: header dirs of libraries that are not under PREFIX.
#   EXTRA_LIB       extra linker flags, put FIRST in CRY_LIBS: library dirs / archives not under PREFIX.
#                   (PREFIX is ONE prefix; the board keeps each library in its own: $P/libsodium, $P/liboqs, $P/wolfssl.)
#   Both are empty by default and then add nothing at all to the commands.
#
# Keccak: nothing in this Makefile uses the Keccak accelerator (no hal_keccak sources, no -DUSE_KECCAK_HW; liboqs
# uses its own SHA-3), so there is nothing to switch off. There is no Z2 Keccak bitstream yet.
#
# Full PYNQ command (run ON the board, in the repo checkout; P=$HOME/pq-deps/armv7 from tools/build_deps_armv7.sh):
#   P=$HOME/pq-deps/armv7
#   make -C risk_v2 test-crypto HAL_OPENSSL=1 \
#        EXTRA_INC="-I$P/libsodium/include -I$P/liboqs/include" \
#        EXTRA_LIB="-L$P/libsodium/lib -L$P/liboqs/lib -Wl,-rpath,$P/libsodium/lib"
#   liboqs is a static archive only (OQS_USE_OPENSSL=OFF), found by -loqs. libsodium was built with --enable-static
#   AND --enable-shared, so -lsodium picks the .so: the -rpath finds it at run time. For a static libsodium, add
#   $P/libsodium/lib/libsodium.a at the start of EXTRA_LIB instead of the -L/-rpath for libsodium.
#   Run the 19 Nov smoke test style checks with PQ_BOARD=pynqz2 if any test touches hardware; these tests do not.
#   Verified on the PC only (HAL_OPENSSL=0 and 1 against extern/libsodium + extern/liboqs, see docs/PYNQ_BUILD.md);
#   NOT verified on the board.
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

# PYNQ / non-standard layouts (see the comment block at the top). Each block adds nothing when its variable is unset.
HAL_OPENSSL ?= 0
ifeq ($(HAL_OPENSSL),1)
CRY_SRCS   += $(ROOT)/hal/aes_gcm_sw_openssl.c
CRY_CFLAGS += -DHAL_SW_AES_OPENSSL -D_FILE_OFFSET_BITS=64
endif
EXTRA_INC ?=
EXTRA_LIB ?=
ifneq ($(strip $(EXTRA_INC)),)
CRY_CFLAGS := $(EXTRA_INC) $(CRY_CFLAGS)
endif
ifneq ($(strip $(EXTRA_LIB)),)
CRY_LIBS := $(EXTRA_LIB) $(CRY_LIBS)
endif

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
