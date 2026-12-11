CC     = gcc
CFLAGS = -Wall -Wextra -O0 -g

all: aes_test gcm_test aes_vector_dump

aes_test: aes256_ecb.c aes256_ecb_test.c aes256_ecb.h
	$(CC) $(CFLAGS) -o aes_test aes256_ecb.c aes256_ecb_test.c

gcm_test: aes256_ecb.c aes256_gcm.c aes256_gcm_test.c aes256_ecb.h aes256_gcm.h
	$(CC) $(CFLAGS) -o gcm_test aes256_ecb.c aes256_gcm.c aes256_gcm_test.c

aes_vector_dump: aes256_ecb.c aes256_gcm.c aes_vector_dump.c aes256_ecb.h aes256_gcm.h gcm_cases.h
	$(CC) $(CFLAGS) -o aes_vector_dump aes256_ecb.c aes256_gcm.c aes_vector_dump.c

# Cross-check every case in gcm_cases.h against libsodium (and NIST values).
# SODIUM points at a libsodium source tree with a built .libs/libsodium.a
# (default: the repo's extern/libsodium); override with  make verify SODIUM=...
SODIUM ?= $(abspath ../../extern/libsodium/src/libsodium)
verify_vs_libsodium: aes256_ecb.c aes256_gcm.c verify_vs_libsodium.c aes256_ecb.h aes256_gcm.h gcm_cases.h
	$(CC) $(CFLAGS) -I$(SODIUM)/include -o verify_vs_libsodium aes256_ecb.c aes256_gcm.c verify_vs_libsodium.c $(SODIUM)/.libs/libsodium.a

verify: verify_vs_libsodium
	./verify_vs_libsodium

clean:
	rm -f aes_test gcm_test aes_vector_dump verify_vs_libsodium

.PHONY: all clean verify
