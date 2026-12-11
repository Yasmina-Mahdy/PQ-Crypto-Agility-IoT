# hal/keccak/Makefile - Keccak HAL, board test and liboqs integration test
#
#   make host        # host simulation (no FPGA) - logic + reference check
#   make board       # on the KR260 (native aarch64 build)
#   make oqs OQS=../../extern/liboqs/build   # liboqs integration test
#
CC     ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=gnu11
HAL_SRCS = keccak_sw.c keccak_hw.c hal_keccak.c

host: keccak_board_test_sim keccak_sw_test
board: keccak_board_test keccak_nist_test
nist: keccak_nist_test
oqs: keccak_oqs_test
bench: keccak_oqs_bench
diag: keccak_dma_diag

keccak_board_test_sim: keccak_board_test.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -DKECCAK_SIM -o $@ $^ -lpthread

keccak_sw_test: keccak_sw_test.c keccak_sw.c
	$(CC) $(CFLAGS) -o $@ $^

keccak_nist_test: keccak_nist_test.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ -lpthread

keccak_board_test: keccak_board_test.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ -lpthread

# raw DMA / output-layout diagnostic, independent of the HAL (make diag && sudo ./keccak_dma_diag)
keccak_dma_diag: keccak_dma_diag.c
	$(CC) $(CFLAGS) -o $@ $^

OQS ?= ../../extern/liboqs/build
keccak_oqs_test: keccak_oqs_test.c oqs_sha3_hw.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -I$(OQS)/include -o $@ $^ -L$(OQS)/lib -loqs -lcrypto -lpthread

clean:
	rm -f keccak_nist_test keccak_board_test keccak_board_test_sim keccak_sw_test keccak_oqs_test keccak_oqs_test_sim keccak_oqs_bench keccak_dma_diag
.PHONY: host board nist oqs diag clean

# liboqs integration test with the simulated FPGA layer (host only; exercises the HW code path)
keccak_oqs_test_sim: keccak_oqs_test.c oqs_sha3_hw.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -DKECCAK_SIM -I$(OQS)/include -o $@ $^ -L$(OQS)/lib -loqs -lcrypto -lpthread
oqs_sim: keccak_oqs_test_sim
.PHONY: oqs_sim

# liboqs software vs FPGA timing (part 1 raw hashing, part 2 ML-KEM/ML-DSA, part 3 overlap)
keccak_oqs_bench: keccak_oqs_bench.c oqs_sha3_hw.c $(HAL_SRCS)
	$(CC) $(CFLAGS) -I$(OQS)/include -o $@ $^ -L$(OQS)/lib -loqs -lcrypto -lpthread
.PHONY: bench
