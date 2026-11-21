/* keccak_out.c - K10, NOT part of the repo. Default Keccak HAL (no cached option exists), SHAKE128 of a 64-byte message
 * with 32 B, 4 KB and 64 KB output, 1000 hal_keccak_hash calls per cell. Per call: wall time of the HAL call only; the
 * path (FPGA or software) from the HAL counters; EVERY output compared with OpenSSL outside the timed part; one sample
 * per cell written to VECFILE for Python hashlib. Note: hal_keccak_hash serves outputs > 1016 B (127 lanes) in software.
 * Run with KECCAK_PROFILE=1 to get keccak_hw's per-call split (printed at shutdown, covers FPGA calls only).
 *   gcc -O2 -Wall -pthread -I. -o ~/k10/keccak_out ~/k10/keccak_out.c hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c \
 *       hal_keccak/keccak_sw.c -lcrypto       (from ~/pq-60d98a8)
 *   sudo env PQ_BOARD=kr260_combined KECCAK_PROFILE=1 taskset -c 2 ./keccak_out VECFILE */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include "hal_keccak/hal_keccak.h"

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: keccak_out VECFILE\n"); return 2; }
    FILE *vf = fopen(argv[1], "w"); if (!vf) { perror(argv[1]); return 2; }
    keccak_backend_t b = hal_keccak_init(KECCAK_BACKEND_HW);
    printf("hal_keccak_init: %s\n", b == KECCAK_BACKEND_HW ? "FPGA" : "software");
    static const size_t outs[] = {32, 4096, 65536};
    static uint8_t msg[64], out[65536], ref[65536];
    for (int i = 0; i < 64; i++) msg[i] = (uint8_t)(i * 37 + 11);
    EVP_MD_CTX *e = EVP_MD_CTX_new();
    int bad = 0;
    for (int k = 0; k < 3; k++) {
        size_t ol = outs[k];
        EVP_DigestInit_ex(e, EVP_shake128(), NULL); EVP_DigestUpdate(e, msg, 64); EVP_DigestFinalXOF(e, ref, ol);
        hal_keccak_stats s0, s1; hal_keccak_get_stats(&s0);
        double tsum = 0; int mism = 0;
        for (int i = 0; i < 1000; i++) {
            memset(out, 0x5C, ol);
            double t0 = now_s();
            int rc = hal_keccak_hash(KECCAK_MODE_SHAKE128, msg, 64, out, ol);
            tsum += now_s() - t0;
            if (rc != 0 || memcmp(out, ref, ol)) mism++;
        }
        hal_keccak_get_stats(&s1);
        bad += mism;
        for (int i = 0; i < 64; i++) fprintf(vf, "%02x", msg[i]);
        fprintf(vf, " %zu ", ol);
        for (size_t i = 0; i < ol; i++) fprintf(vf, "%02x", out[i]);
        fprintf(vf, "\n");
        printf("SHAKE128, 64 B in, %6zu B out: %.2f us/call, %.2f MB/s of output | FPGA calls %lu, software calls %lu, hw_fail %lu | "
               "every output vs OpenSSL: %d mismatches\n", ol, tsum / 1000 * 1e6, (double)ol * 1000 / tsum / 1e6,
               s1.hw_calls - s0.hw_calls, s1.sw_calls - s0.sw_calls, s1.hw_fail - s0.hw_fail, mism);
        fflush(stdout);
    }
    EVP_MD_CTX_free(e);
    fclose(vf);
    hal_keccak_shutdown();                             /* prints the KECCAK_PROFILE split */
    printf("RESULT: %s\n", bad ? "FAIL" : "PASS");
    return bad ? 1 : 0;
}
