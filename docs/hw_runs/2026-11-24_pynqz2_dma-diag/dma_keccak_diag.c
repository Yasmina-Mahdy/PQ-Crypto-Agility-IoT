/* dma_keccak_diag.c - does the Keccak engine (same design, shared interconnect, 58.82 MHz clock) change the AES DMA rate?
 * usage: dma_keccak_diag never|idle|busy [size=65536] [iters=200] [reps=3]
 *   never : only the AES DMA path runs; the Keccak engine is never opened by this process
 *   idle  : the Keccak engine is opened and does one forced-hardware hash (SHA3-256, 1 KiB), then sits idle during the AES runs
 *   busy  : a second thread hashes 64 KiB SHA3-256 on the Keccak engine back to back while the AES runs
 * Build (on the board, in ~/pq):
 *   gcc -O2 -Wall -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Ihal -Ihal_keccak tools/... dma_keccak_diag.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c \
 *       hal_keccak/keccak_sw.c hal_keccak/keccak_hw.c hal_keccak/hal_keccak.c -lpthread
 * Run: sudo env PQ_BOARD=pynqz2 KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 [AES_GCM_DMA_CACHED=0|1] ./dma_keccak_diag busy */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "hal_keccak.h"
#include "../hal/hal_flock.h"

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static volatile int stop; static unsigned long khash;
static void *kloop(void *a) {
    (void)a; static uint8_t in[65536], out[32];
    for (size_t i = 0; i < sizeof in; i++) in[i] = (uint8_t)i;
    while (!stop) { hal_keccak_hash(KECCAK_MODE_SHA3_256, in, sizeof in, out, 32); khash++; }
    return NULL;
}
int main(int argc, char **argv) {
    take_hw_lock();
    const char *mode = argc > 1 ? argv[1] : "never";
    size_t len = argc > 2 ? strtoul(argv[2], 0, 0) : 65536; int iters = argc > 3 ? atoi(argv[3]) : 200, reps = argc > 4 ? atoi(argv[4]) : 3;
    pthread_t th; int busy = !strcmp(mode, "busy");
    if (!strcmp(mode, "idle") || busy) {
        hal_keccak_init(KECCAK_BACKEND_HW);
        uint8_t in[1024] = {0}, out[32]; hal_keccak_hash(KECCAK_MODE_SHA3_256, in, sizeof in, out, 32);
        hal_keccak_stats s; hal_keccak_get_stats(&s); printf("keccak touched: hw_calls=%lu sw_calls=%lu hw_fail=%lu\n", s.hw_calls, s.sw_calls, s.hw_fail);
    }
    uint8_t key[32] = {1,2,3}, iv[12] = {4,5,6}, *pt = calloc(1, len), *ct = malloc(len + 16); size_t olen;
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
    memcpy(c.aes_key_enc, key, 32); memcpy(c.aes_key_dec, key, 32); memcpy(c.iv_seed_enc, iv, 12); memcpy(c.iv_seed_dec, iv, 12);
    if (hal_aes_gcm_dma_encrypt(&c, pt, len, NULL, 0, ct, &olen)) { printf("warm-up encrypt failed\n"); return 1; }
    if (busy) pthread_create(&th, NULL, kloop, NULL);
    for (int r = 0; r < reps; r++) {
        unsigned long k0 = khash; int bad = 0; double t0 = now_s();
        for (int i = 0; i < iters; i++) bad |= hal_aes_gcm_dma_encrypt(&c, pt, len, NULL, 0, ct, &olen) != 0;
        double dt = now_s() - t0;
        printf("mode=%s size=%zu rep%d: AES DMA %.2f MB/s %.1f us/op%s  (keccak 64K hashes during this rep: %lu)\n", mode, len, r + 1,
               (double)len * iters / dt / 1e6, dt / iters * 1e6, bad ? " ERRORS" : "", khash - k0);
    }
    if (busy) { stop = 1; pthread_join(th, NULL); hal_keccak_hash(KECCAK_MODE_SHA3_256, pt, 64, ct, 32); hal_keccak_stats s; hal_keccak_get_stats(&s);
                printf("keccak after: hw_calls=%lu sw_calls=%lu hw_fail=%lu hw_busy=%lu\n", s.hw_calls, s.sw_calls, s.hw_fail, s.hw_busy); }
    return 0;
}
