/* phases.c - K11, NOT part of the repo. Drives the SCRATCH COPY aes_gcm_dma_phases.c (hal/aes_gcm_dma.c + timestamps)
 * directly through its hal_aes_gcm_dma_encrypt (the DMA backend itself, no hal.c dispatch, so no flock per call), holding
 * the HAL's cross-process lock (/run/aes_gcm_hw.lock, as hal/hal_flock.h) for the whole run. AES_GCM_DMA_CACHED is read by
 * the copy exactly as by the HAL. Per call: the 8 phase durations (k11_ph[1..8] - previous mark) and the wall time of the
 * whole call; medians of N calls. Every call has its own random plaintext; after the timed loop EVERY ciphertext and tag
 * is checked against OpenSSL with that call's IV.
 *   gcc -O2 -Wall -pthread -I$REPO/hal -I$REPO -o phases phases.c aes_gcm_dma_phases.c -lcrypto [-DK11_CEILING ...]
 *   sudo env PQ_BOARD=kr260_combined AES_GCM_DMA_CACHED=1 taskset -c 2 ./phases [N=1000] */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "hal_flock.h"

extern uint64_t k11_ph[9];
#define K11_STR2(x) #x
#define K11_STR(x) K11_STR2(x)
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
static int cmpu(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return (x > y) - (x < y); }
static unsigned long long rs = 0xC0DEC0DEull;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }
static const char *PHN[9] = {"", "zero input area", "write input", "sync_for_device", "registers + INIT + kick",
                             "wait (S2MM, MM2S, STATUS)", "sync_for_cpu", "read out (CT + tag)", "wipe"};

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    take_hw_lock();
    const char *cm = getenv("AES_GCM_DMA_CACHED");
#ifdef K11_CEILING
    printf("build: CEILING EXPERIMENT on a scratch copy (no input zeroing, no wipe, read loop " K11_STR(K11_READ) ")\n");
#else
    printf("build: scratch copy of hal/aes_gcm_dma.c with timestamps only (same code path as the HAL)\n");
#endif
    printf("mode: AES_GCM_DMA_CACHED=%s, polling, %d calls per size, CPU %d\n", cm ? cm : "(unset)", n, sched_getcpu());
    if (hal_aes_gcm_dma_init() != CRYPTO_OK) { fprintf(stderr, "DMA backend unavailable\n"); return 2; }
    session_ctx_t c; memset(&c, 0, sizeof c);
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i * 5 + 3);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0x50 + i);
    static const size_t sizes[] = {65536, 4096};
    int fail = 0;
    for (unsigned k = 0; k < 2; k++) {
        size_t len = sizes[k], slot = len + 16, ol;
        uint8_t *pt = malloc((size_t)n * len), *ct = malloc((size_t)n * slot), ref[65536 + 16];
        uint64_t *ph[9], *wall = malloc(n * sizeof *wall);
        for (int p = 1; p < 9; p++) ph[p] = malloc(n * sizeof **ph);
        for (size_t i = 0; i < (size_t)n * len; i++) pt[i] = rnd8();
        memset(ct, 0x5C, (size_t)n * slot);
        for (int w = 0; w < 20; w++) { c.seq_num_enc = 900000 + w; hal_aes_gcm_dma_encrypt(&c, pt, len, NULL, 0, ct, &ol); }   /* warm-up */
        int rcbad = 0;
        for (int i = 0; i < n; i++) {
            c.seq_num_enc = (uint64_t)i;
            uint64_t t0 = now_ns();
            int rc = hal_aes_gcm_dma_encrypt(&c, pt + (size_t)i * len, len, NULL, 0, ct + (size_t)i * slot, &ol);
            wall[i] = now_ns() - t0;
            if (rc != CRYPTO_OK || ol != slot) rcbad++;
            for (int p = 1; p < 9; p++) ph[p][i] = k11_ph[p] - k11_ph[p - 1];
        }
        int mism = 0, first = -1;
        EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new();
        for (int i = 0; i < n; i++) {
            uint8_t iv[12]; int l;
            memcpy(iv, c.iv_seed_enc, 12);
            for (int b = 0; b < 8; b++) iv[4 + b] ^= (uint8_t)((uint64_t)i >> (8 * b));
            EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, c.aes_key_enc, iv);
            EVP_EncryptUpdate(e, ref, &l, pt + (size_t)i * len, (int)len); EVP_EncryptFinal_ex(e, ref + len, &l);
            EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, ref + len);
            if (memcmp(ref, ct + (size_t)i * slot, slot)) { mism++; if (first < 0) first = i; }
        }
        EVP_CIPHER_CTX_free(e);
        fail += mism + rcbad;
        qsort(wall, n, sizeof *wall, cmpu);
        double sum = 0;
        printf("\n%zu B: every ciphertext+tag vs OpenSSL: %d mismatches (first %d), %d bad return codes\n", len, mism, first, rcbad);
        printf("  %-28s %10s %7s\n", "phase", "median us", "share");
        double med[9];
        for (int p = 1; p < 9; p++) { qsort(ph[p], n, sizeof **ph, cmpu); med[p] = ph[p][n / 2] / 1e3; sum += med[p]; }
        double w = wall[n / 2] / 1e3;
        for (int p = 1; p < 9; p++) printf("  %-28s %10.2f %6.1f%%\n", PHN[p], med[p], med[p] / w * 100);
        printf("  %-28s %10.2f %6.1f%%\n", "sum of phase medians", sum, sum / w * 100);
        printf("  %-28s %10.2f  (median wall per call; %.2f MB/s)\n", "measured call", w, len / w);
        free(pt); free(ct); free(wall); for (int p = 1; p < 9; p++) free(ph[p]);
    }
    printf("\nRESULT: %s\n", fail ? "FAIL" : "PASS");
    return fail ? 1 : 0;
}
