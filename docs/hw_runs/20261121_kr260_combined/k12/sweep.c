/* sweep.c - K12 step 4, NOT part of the repo. AXI-Lite vs DMA crossover: times the two hardware backends directly
 * (hal_aes_gcm_hw_encrypt and hal_aes_gcm_dma_encrypt; the DMA in whatever buffer mode the HAL picks, i.e. the new default when
 * AES_GCM_DMA_CACHED is unset), so hal.c's size threshold does not decide the path. 1000 calls per backend and size, each with
 * its own random plaintext; median and mean per call; EVERY ciphertext+tag checked against OpenSSL after the timed loop.
 * Holds the HAL's AES lock (hal.c is not linked, so no per-call flock either way).
 *   gcc -O2 -Wall -pthread -I$REPO/hal -I$REPO -o sweep sweep.c $REPO/hal/aes_gcm_hw.c $REPO/hal/aes_gcm_dma.c -lcrypto
 *   sudo env PQ_BOARD=kr260_combined taskset -c 2 ./sweep [N=1000] */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "hal_flock.h"

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static unsigned long long rs = 0xFEEDBEEFull;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }
typedef int (*encfn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    take_hw_lock();
    if (hal_aes_gcm_dma_init() != CRYPTO_OK) { fprintf(stderr, "DMA backend unavailable\n"); return 2; }
    static const size_t sizes[] = {16, 32, 64, 128, 256, 512, 1024, 2048, 4096};
    static const char *bn[2] = {"AXI-Lite", "DMA"};
    encfn fn[2] = {hal_aes_gcm_hw_encrypt, hal_aes_gcm_dma_encrypt};
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i * 13 + 7);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0x61 + i);
    double *t = malloc(n * sizeof *t);
    int fail = 0;
    printf("%6s | %-9s %10s %10s %9s | %-9s %10s %10s %9s | %s\n", "size", "AXI-Lite", "median us", "mean us", "MB/s", "DMA", "median us", "mean us", "MB/s", "faster");
    for (unsigned s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t len = sizes[s], slot = len + 16, ol;
        uint8_t *pt = malloc((size_t)n * len), *ct = malloc((size_t)n * slot), ref[4096 + 16];
        double med[2], mean[2]; int mism[2] = {0, 0};
        for (int b = 0; b < 2; b++) {
            for (size_t i = 0; i < (size_t)n * len; i++) pt[i] = rnd8();
            for (int w = 0; w < 20; w++) { c.seq_num_enc = 5000000 + w; fn[b](&c, pt, len, NULL, 0, ct, &ol); }
            double sum = 0;
            for (int i = 0; i < n; i++) {
                c.seq_num_enc = (uint64_t)(s * 100000 + b * 10000 + i);
                double t0 = now_us();
                int rc = fn[b](&c, pt + (size_t)i * len, len, NULL, 0, ct + (size_t)i * slot, &ol);
                t[i] = now_us() - t0; sum += t[i];
                if (rc != CRYPTO_OK || ol != slot) mism[b]++;
            }
            EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new();
            for (int i = 0; i < n; i++) {
                uint8_t iv[12]; int l; uint64_t seq = (uint64_t)(s * 100000 + b * 10000 + i);
                memcpy(iv, c.iv_seed_enc, 12);
                for (int k = 0; k < 8; k++) iv[4 + k] ^= (uint8_t)(seq >> (8 * k));
                EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, c.aes_key_enc, iv);
                EVP_EncryptUpdate(e, ref, &l, pt + (size_t)i * len, (int)len); EVP_EncryptFinal_ex(e, ref + len, &l);
                EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, ref + len);
                if (memcmp(ref, ct + (size_t)i * slot, slot)) mism[b]++;
            }
            EVP_CIPHER_CTX_free(e);
            qsort(t, n, sizeof *t, cmpd);
            med[b] = t[n / 2]; mean[b] = sum / n;
        }
        fail += mism[0] + mism[1];
        printf("%6zu | %-9s %10.2f %10.2f %9.2f | %-9s %10.2f %10.2f %9.2f | %s%s\n", len, "", med[0], mean[0], len / med[0], "", med[1], mean[1], len / med[1],
               med[0] < med[1] ? bn[0] : bn[1], (mism[0] || mism[1]) ? "  MISMATCH" : "");
        fflush(stdout);
        free(pt); free(ct);
    }
    printf("every ciphertext+tag vs OpenSSL: %d mismatches (%d calls)\nRESULT: %s\n", fail, n * 2 * 9, fail ? "FAIL" : "PASS");
    return fail ? 1 : 0;
}
