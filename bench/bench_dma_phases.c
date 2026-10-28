/*
 * bench_dma_phases.c — where does the time of one DMA AES-GCM encrypt go?
 *
 * Bench-only: #includes hal/aes_gcm_dma.c to reuse its static helpers and re-implements
 * dma_gcm() / hal_aes_gcm_dma_encrypt() with clock_gettime(CLOCK_MONOTONIC) between the phases.
 * The committed HAL is not changed; the sequence is the same (S2MM armed first, config, INIT,
 * STREAM, MM2S start, wait for S2MM then MM2S IOC).
 *
 *   (1) copy input + AAD into the buffer (incl. zero padding memset)
 *   (2) arm the DMA and write the accelerator config (S2MM arm, KEY/NONCE/lengths, INIT + BUSY wait,
 *       STREAM, MM2S arm and start)
 *   (3) wait for completion (S2MM IOC, MM2S IOC, status check)
 *   (4) copy output and tag out of the buffer
 *   (5) clear the buffer after use
 * For 1024, 4096 and 65536 B (no AAD), RUNS runs each, median per phase.
 *
 * Build (repo root, on the board):
 *   SOD=extern/libsodium/src/libsodium
 *   gcc -O2 -Wall -o bench_dma_phases bench/bench_dma_phases.c -Ihal -I$SOD/include -lpthread
 * Run:  sudo ./bench_dma_phases     (u-dma-buf loaded, sync_mode 2, stage-2 bitstream)
 */
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include "../hal/aes_gcm_dma.c"
#include "../hal/hal_flock.h"

#define RUNS 30
#define NPH 5

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double median(double *v, int n) { qsort(v, n, sizeof *v, cmp); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }

/* same sequence as dma_gcm() + hal_aes_gcm_dma_encrypt(), timed; ph[0..4] in us */
static int timed_encrypt(dma_dev_t *d, session_ctx_t *ctx, const uint8_t *pt, size_t len, uint8_t *ct_out, double ph[NPH]) {
    const uint8_t *in = pt; size_t aad_len = 0; const uint8_t *aad = NULL;
    uint8_t iv[12]; build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);
    size_t in_len = PAD16(aad_len) + PAD16(len), out_off = (in_len + 63) & ~(size_t)63, out_len = PAD16(len) + TAG_BYTES;
    if (out_off + out_len > d->buf_size) return CRYPTO_ERR_UNSUPPORTED;

    double t0 = now_us();
    memset(d->buf, 0, in_len);
    if (aad_len) memcpy(d->buf, aad, aad_len);
    if (len)     memcpy(d->buf + PAD16(aad_len), in, len);
    uint64_t in_pa = d->buf_phys, out_pa = d->buf_phys + out_off;
    double t1 = now_us();

    dma_wr(d, DMA_S2MM_DMACR, DMACR_RS);
    dma_wr(d, DMA_S2MM_DA, (uint32_t)out_pa);
    dma_wr(d, DMA_S2MM_DA_MSB, (uint32_t)(out_pa >> 32));
    dma_wr(d, DMA_S2MM_LENGTH, (uint32_t)out_len);
    gcm_words(d, AES_REG_KEY0, ctx->aes_key_enc, 8);
    gcm_words(d, AES_REG_NONCE0, iv, 3);
    gcm_wr(d, AES_REG_NONCE3, 0x00000001);
    gcm_wr(d, AES_REG_AAD_LEN, (uint32_t)aad_len);
    gcm_wr(d, AES_REG_MSG_LEN, (uint32_t)len);
    gcm_cmd(d, AES_CTRL_INIT);
    for (long t = 0; gcm_rd(d, AES_REG_STATUS) & AES_STATUS_BUSY; t++) if (t > POLL_TIMEOUT) { dma_recover(d); return CRYPTO_ERR_BACKEND; }
    gcm_cmd(d, AES_CTRL_STREAM);
    dma_wr(d, DMA_MM2S_DMACR, DMACR_RS);
    dma_wr(d, DMA_MM2S_SA, (uint32_t)in_pa);
    dma_wr(d, DMA_MM2S_SA_MSB, (uint32_t)(in_pa >> 32));
    dma_wr(d, DMA_MM2S_LENGTH, (uint32_t)in_len);                  /* data flow starts here */
    double t2 = now_us();

    if (dma_wait(d, DMA_S2MM_DMASR) != CRYPTO_OK || dma_wait(d, DMA_MM2S_DMASR) != CRYPTO_OK ||
        (gcm_rd(d, AES_REG_STATUS) & AES_STATUS_ERR)) { dma_recover(d); return CRYPTO_ERR_BACKEND; }
    double t3 = now_us();

    const uint8_t *res = d->buf + out_off;
    memcpy(ct_out, res, len);
    memcpy(ct_out + len, res + PAD16(len), TAG_BYTES);
    double t4 = now_us();

    memset(d->buf, 0, PAD16(aad_len) + PAD16(len));
    double t5 = now_us();
    ph[0] = t1 - t0; ph[1] = t2 - t1; ph[2] = t3 - t2; ph[3] = t4 - t3; ph[4] = t5 - t4;
    ctx->seq_num_enc++;
    return CRYPTO_OK;
}

int main(void) {
    take_hw_lock();
    static const size_t sizes[] = {1024, 4096, 65536};
    static const char *names[NPH] = { "(1) copy in + zero pad", "(2) arm DMA + config", "(3) wait for IOC", "(4) copy out + tag", "(5) clear buffer" };
    dma_dev_t d;
    if (dev_open(&d) != CRYPTO_OK) { fprintf(stderr, "dev_open failed (root? u-dma-buf loaded? sync_mode 2?)\n"); return 1; }
    uint8_t *pt = malloc(65536), *ct = malloc(65536 + 16);
    for (int i = 0; i < 65536; i++) pt[i] = (uint8_t)(i * 7 + 3);

    printf("=== DMA encrypt phase timing (median of %d runs, us), no AAD ===\n", RUNS);
    printf("buffer %zu B at phys 0x%llx\n\n", d.buf_size, (unsigned long long)d.buf_phys);
    printf("%-26s", "phase");
    for (size_t s = 0; s < 3; s++) printf(" | %9zu B  %5s", sizes[s], "share");
    printf("\n");
    double med[3][NPH + 1];
    for (size_t s = 0; s < 3; s++) {
        double samples[NPH + 1][RUNS];
        session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_SW;
        for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i + 1);
        for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0xA0 + i);
        double ph[NPH];
        for (int w = 0; w < 5; w++) timed_encrypt(&d, &c, pt, sizes[s], ct, ph);        /* warm-up */
        for (int r = 0; r < RUNS; r++) {
            if (timed_encrypt(&d, &c, pt, sizes[s], ct, ph) != CRYPTO_OK) { fprintf(stderr, "encrypt failed\n"); return 1; }
            double tot = 0; for (int p = 0; p < NPH; p++) { samples[p][r] = ph[p]; tot += ph[p]; }
            samples[NPH][r] = tot;
        }
        for (int p = 0; p <= NPH; p++) med[s][p] = median(samples[p], RUNS);
    }
    for (int p = 0; p < NPH; p++) {
        printf("%-26s", names[p]);
        for (size_t s = 0; s < 3; s++) printf(" | %11.2f  %4.0f%%", med[s][p], 100 * med[s][p] / med[s][NPH]);
        printf("\n");
    }
    printf("%-26s", "total (median per run)");
    for (size_t s = 0; s < 3; s++) printf(" | %11.2f  %4s", med[s][NPH], "100%");
    printf("\n\nE2: hardware throughput implied by phase (3) alone (bytes / wait time, MM2S+S2MM complete):\n");
    for (size_t s = 0; s < 3; s++)
        printf("  %6zu B: wait %9.2f us -> %8.1f MB/s   (%.1f ns/B); whole op %8.1f MB/s (%.1f ns/B)\n", sizes[s], med[s][2],
               sizes[s] / med[s][2], 1000 * med[s][2] / sizes[s], sizes[s] / med[s][NPH], 1000 * med[s][NPH] / sizes[s]);
    {
        double wait = 0, cpu = 0;
        for (int p = 0; p < NPH; p++) { if (p == 2) wait = med[2][p]; else cpu += med[2][p]; }
        printf("\n64 KiB: wait %.0f us (%.0f%%), CPU-side copy/clear/config %.0f us (%.0f%%)\n", wait, 100 * wait / med[2][NPH], cpu, 100 * cpu / med[2][NPH]);
    }
    return 0;
}
