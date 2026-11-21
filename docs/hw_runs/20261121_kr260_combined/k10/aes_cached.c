/* aes_cached.c - K10, NOT part of the repo (based on ~/k9/aes_split.c). Times whole hal_aes_gcm_encrypt calls
 * (BACKEND_HW, the gateway's path) with CPU time and context switches, default mode vs AES_GCM_DMA_CACHED=1 (the env var
 * is read by the HAL itself; nothing here changes the mapping). Every call has its OWN random plaintext and its own
 * output slot, so stale input (cache not flushed before the DMA) or stale output (cache not invalidated after it) would
 * show as a mismatch. After the timed loop EVERY ciphertext and tag is checked against OpenSSL with that call's IV
 * (seed ^ seq). The HAL path counters confirm every timed call ran on the DMA path.
 *   build (from ~/pq-60d98a8): gcc -O2 -Wall -pthread -DHAL_SW_AES_OPENSSL -I. -o ~/k10/aes_cached ~/k10/aes_cached.c \
 *         hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -I$SI $SA -lcrypto
 *   sudo env PQ_BOARD=kr260_combined [AES_GCM_DMA_CACHED=1] taskset -c 2 ./aes_cached [N=1000] */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sched.h>
#include <sys/resource.h>
#include <openssl/evp.h>
#include "hal/hal.h"

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static void ctxsw(unsigned long *v, unsigned long *iv) {
    FILE *f = fopen("/proc/self/status", "r"); char l[256]; *v = *iv = 0;
    if (f) { while (fgets(l, sizeof l, f)) { sscanf(l, "voluntary_ctxt_switches: %lu", v); sscanf(l, "nonvoluntary_ctxt_switches: %lu", iv); } fclose(f); }
}
static double cpu(int sys) { struct rusage r; getrusage(RUSAGE_SELF, &r); struct timeval t = sys ? r.ru_stime : r.ru_utime; return t.tv_sec + t.tv_usec * 1e-6; }
static unsigned long long rs = 0x5EED5EEDull;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    const char *cm = getenv("AES_GCM_DMA_CACHED");
    static const size_t sizes[] = {65536, 4096};
    session_ctx_t c; memset(&c, 0, sizeof c);
    c.backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i * 7 + 1);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0x30 + i);
    printf("mode: AES_GCM_DMA_CACHED=%s, polling, %d calls per size, CPU %d\n", cm ? cm : "(unset: default write-combine)", n, sched_getcpu());
    int fail = 0;
    for (unsigned k = 0; k < 2; k++) {
        size_t len = sizes[k], slot = len + 16, ol;
        uint8_t *pt = malloc((size_t)n * len), *ct = malloc((size_t)n * slot), *ref = malloc(slot);
        if (!pt || !ct || !ref) { fprintf(stderr, "out of memory\n"); return 2; }
        for (size_t i = 0; i < (size_t)n * len; i++) pt[i] = rnd8();
        memset(ct, 0x5C, (size_t)n * slot);
        uint8_t w[64]; for (int i = 0; i < 20; i++) { c.seq_num_enc = 1000000 + i; hal_aes_gcm_encrypt(&c, pt, len, NULL, 0, ct, &ol); }   /* warm-up */
        (void)w;
        hal_stats_t h0, h1; unsigned long v0, iv0, v1, iv1;
        hal_get_stats(&h0); ctxsw(&v0, &iv0);
        double u0 = cpu(0), s0 = cpu(1), t0 = now_s();
        int rcbad = 0;
        for (int i = 0; i < n; i++) {
            c.seq_num_enc = (uint64_t)i;
            if (hal_aes_gcm_encrypt(&c, pt + (size_t)i * len, len, NULL, 0, ct + (size_t)i * slot, &ol) != CRYPTO_OK || ol != slot) rcbad++;
        }
        double wall = now_s() - t0, ut = cpu(0) - u0, st = cpu(1) - s0;
        ctxsw(&v1, &iv1); hal_get_stats(&h1);
        /* check every call against OpenSSL (outside the timed loop) */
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
        printf("\n%zu B: %d calls, every ciphertext+tag checked vs OpenSSL: %d mismatches%s, %d bad return codes\n", len, n, mism,
               first >= 0 ? " (FIRST at call shown below)" : "", rcbad);
        if (first >= 0) printf("  first mismatching call: %d\n", first);
        printf("  paths during the timed loop: dma_enc %llu, axi_enc %llu, sw_fallback %llu\n",
               (unsigned long long)(h1.dma_enc - h0.dma_enc), (unsigned long long)(h1.axi_enc - h0.axi_enc),
               (unsigned long long)(h1.sw_fallback_enc - h0.sw_fallback_enc));
        printf("  wall %.1f us/call, %.2f MB/s | user %.1f us/call | system %.1f us/call | CPU busy %.1f %% | switches vol %lu invol %lu\n",
               wall / n * 1e6, (double)len * n / wall / 1e6, ut / n * 1e6, st / n * 1e6, (ut + st) / wall * 100, v1 - v0, iv1 - iv0);
        if (h1.dma_enc - h0.dma_enc != (unsigned long long)n) { printf("  NOT all timed calls on the DMA path\n"); fail++; }
        free(pt); free(ct); free(ref);
    }
    printf("\nRESULT: %s\n", fail ? "FAIL" : "PASS");
    return fail ? 1 : 0;
}
