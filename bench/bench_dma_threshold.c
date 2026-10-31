/*
 * bench/bench_dma_threshold.c - AXI-Lite vs DMA encrypt latency for small requests (pt_len + aad_len = 16..64 B),
 * to locate the crossover that sets HAL_DMA_MIN_BYTES. Calls the two backends directly (hal_aes_gcm_hw_encrypt,
 * hal_aes_gcm_dma_encrypt), alternating AXI-Lite and DMA calls so drift hits both equally. Median of RUNS single
 * calls (each timed with CLOCK_MONOTONIC), for two splits of the total: all plaintext, and 16 B AAD + rest plaintext.
 * Build (board, repo root):
 *   SOD=extern/libsodium/src/libsodium
 *   gcc -O2 -Wall -o bench_dma_threshold bench/bench_dma_threshold.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c \
 *       -Ihal -I$SOD/include $SOD/.libs/libsodium.a -lpthread
 * Run: sudo ./bench_dma_threshold [runs=200]    (stage-2/3b bitstream, u-dma-buf loaded, sync_mode 2)
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hal.h"
#include "aes_gcm_dma.h"

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double med(double *v, int n) { qsort(v, n, sizeof *v, cmp); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }

static void ctx_init(session_ctx_t *c) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_SW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = (uint8_t)(0xA0 + i);
}

int main(int argc, char **argv) {
    int runs = argc > 1 ? atoi(argv[1]) : 200;
    static const size_t T[] = {16, 24, 32, 40, 48, 64};
    uint8_t pt[64], ad[64], out[64 + 16];
    for (int i = 0; i < 64; i++) { pt[i] = (uint8_t)(i * 7 + 3); ad[i] = (uint8_t)(i * 5 + 1); }
    double *a = malloc(sizeof(double) * runs), *d = malloc(sizeof(double) * runs);
    printf("# AXI-Lite vs DMA, single-call latency, median of %d calls (interleaved), us\n", runs);
    printf("%-8s %-10s | %-10s %-10s | %-10s %s\n", "total_B", "split", "AXI-Lite", "DMA", "DMA-AXI", "faster");
    for (int split = 0; split < 2; split++) {
        for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
            size_t tot = T[k], al = split ? 16 : 0, pl = tot - al; size_t ol;
            session_ctx_t ca, cd; ctx_init(&ca); ctx_init(&cd);
            for (int i = 0; i < 50; i++) {
                if (hal_aes_gcm_hw_encrypt(&ca, pt, pl, ad, al, out, &ol) || hal_aes_gcm_dma_encrypt(&cd, pt, pl, ad, al, out, &ol)) { printf("ERROR warm-up %zu\n", tot); return 1; }
            }
            for (int i = 0; i < runs; i++) {
                double t0 = now_us(); int r1 = hal_aes_gcm_hw_encrypt(&ca, pt, pl, ad, al, out, &ol); a[i] = now_us() - t0;
                t0 = now_us(); int r2 = hal_aes_gcm_dma_encrypt(&cd, pt, pl, ad, al, out, &ol); d[i] = now_us() - t0;
                if (r1 || r2) { printf("ERROR %zu rc %d/%d\n", tot, r1, r2); return 1; }
            }
            double ma = med(a, runs), md = med(d, runs);
            printf("%-8zu %-10s | %10.2f %10.2f | %+10.2f %s\n", tot, split ? "aad16+pt" : "pt only", ma, md, md - ma, md < ma ? "DMA" : (md > ma ? "AXI-Lite" : "tie"));
        }
    }
    return 0;
}
