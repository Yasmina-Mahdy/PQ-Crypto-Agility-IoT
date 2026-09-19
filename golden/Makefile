CC     = gcc
CFLAGS = -Wall -Wextra -O0 -g

all: aes_test gcm_test aes_vector_dump

aes_test: aes256_ecb.c aes256_ecb_test.c aes256_ecb.h
	$(CC) $(CFLAGS) -o aes_test aes256_ecb.c aes256_ecb_test.c

gcm_test: aes256_ecb.c aes256_gcm.c aes256_gcm_test.c aes256_ecb.h aes256_gcm.h
	$(CC) $(CFLAGS) -o gcm_test aes256_ecb.c aes256_gcm.c aes256_gcm_test.c

aes_vector_dump: aes256_ecb.c aes256_gcm.c aes_vector_dump.c aes256_ecb.h aes256_gcm.h
	$(CC) $(CFLAGS) -o aes_vector_dump aes256_ecb.c aes256_gcm.c aes_vector_dump.c

clean:
	rm -f aes_test gcm_test aes_vector_dump

.PHONY: all clean
