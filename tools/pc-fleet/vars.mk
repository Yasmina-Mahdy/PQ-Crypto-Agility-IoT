# Included after the repo's Makefile:  make -f Makefile -f <this file> pcfleet-vars
# Prints the build variables `make stats-l2` hands to tools/l2stats (one KEY=VALUE per line, raw, no shell
# quoting), so build.py can reuse common.Rig with exactly the repo's flags.
pcfleet-vars:
	$(info CC=$(CC))
	$(info CFLAGS=$(CFLAGS))
	$(info CA_ENV=$(CA_ENV))
	$(info L2_SRCS=$(L2_SRCS))
	$(info WOLFSSL_ROOT=$(abspath $(WOLFSSL_SRC_CACHE)))
	$(info INCLUDES=$(INCLUDES))
	$(info SERVER_INCLUDES=$(SERVER_INCLUDES))
	$(info LIBDIRS=$(LIBDIRS))
	$(info LDFLAGS=$(LDFLAGS))
	$(info CRYPTO_SRCS=$(CRYPTO_SRCS))
	$(info RISK_SRCS=$(RISK_SRCS))
	$(info TRUST_CORE_SRCS=$(TRUST_CORE_SRCS))
	$(info TRUST_ANCHOR_SRC=$(TRUST_ANCHOR_SRC))
	$(info TRUST_CAPI_SRCS=$(TRUST_CAPI_SRCS))
	$(info TRUST_PORT_SRC=$(TRUST_PORT_POSIX))
	@:
