/* aes_split.c - K9 test B, NOT part of the repo. hal/aes_gcm_dma.c exposes no phase timestamps, so this times whole
 * calls of the public HAL entry point (hal_aes_gcm_encrypt, BACKEND_HW: the gateway's path; hal.c picks DMA for >= 17 B
 * and honours AES_GCM_DMA_IRQ) and reads CPU time and context switches around each batch:
 *   /proc/self/stat utime/stime (clock ticks), getrusage (microseconds), /proc/self/status voluntary/nonvoluntary switches.
 * The HAL sources are linked unchanged. Each ciphertext+tag is checked against OpenSSL once per size, outside the timed
 * loop; the HAL path counters confirm every timed call ran on the DMA path.
 *   build (from ~/pq-60d98a8): gcc -O2 -Wall -pthread -DHAL_SW_AES_OPENSSL -I. -o ~/k9/aes_split ~/k9/aes_split.c \
 *         hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -I$SI $SA -lcrypto
 *   sudo env PQ_BOARD=kr260_combined [AES_GCM_DMA_IRQ=1 PQ_IRQ_POLL_US=0] taskset -c 2 ./aes_split [N=1000] */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <openssl/evp.h>
#include "hal/hal.h"

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

typedef struct { unsigned long ut, st, vcs, ivcs; double ru_u, ru_s; } snap_t;
static void snap(snap_t *s) {
    FILE *f = fopen("/proc/self/stat", "r"); char b[1024] = "";
    if (f) { if (!fgets(b, sizeof b, f)) b[0] = 0; fclose(f); }
    char *p = strrchr(b, ')');                           /* fields after "(comm)": state is field 3, utime 14, stime 15 */
    s->ut = s->st = 0;
    if (p) { int fld = 2; for (char *q = p + 1; *q && fld < 15; q++) if (*q == ' ') { fld++; if (fld == 14) s->ut = strtoul(q + 1, NULL, 10); if (fld == 15) s->st = strtoul(q + 1, NULL, 10); } }
    s->vcs = s->ivcs = 0;
    f = fopen("/proc/self/status", "r");
    if (f) { char l[256]; while (fgets(l, sizeof l, f)) { sscanf(l, "voluntary_ctxt_switches: %lu", &s->vcs); sscanf(l, "nonvoluntary_ctxt_switches: %lu", &s->ivcs); } fclose(f); }
    struct rusage ru; getrusage(RUSAGE_SELF, &ru);
    s->ru_u = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6; s->ru_s = ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    long hz = sysconf(_SC_CLK_TCK);
    static const size_t sizes[] = {65536, 4096};
    static uint8_t pt[65536], ct[65536 + 16], ref[65536 + 16];
    for (size_t i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)(i * 29 + 3);
    session_ctx_t c; memset(&c, 0, sizeof c);
    c.backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0xA0 + i);
    const char *irq = getenv("AES_GCM_DMA_IRQ"), *pu = getenv("PQ_IRQ_POLL_US");
    printf("mode: AES_GCM_DMA_IRQ=%s PQ_IRQ_POLL_US=%s, %d calls per size, CPU %d, CLK_TCK %ld\n",
           irq ? irq : "(unset: polling)", pu ? pu : "(unset)", n, sched_getcpu(), hz);
    int bad = 0;
    for (unsigned k = 0; k < 2; k++) {
        size_t len = sizes[k], ol;
        /* correctness once, outside the timed loop: HAL vs OpenSSL with the same IV (seed ^ seq) */
        c.seq_num_enc = 0;
        int rc = hal_aes_gcm_encrypt(&c, pt, len, NULL, 0, ct, &ol);
        uint8_t iv[12]; memcpy(iv, c.iv_seed_enc, 12);           /* seq 0: IV = seed */
        EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new(); int l;
        EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, c.aes_key_enc, iv);
        EVP_EncryptUpdate(e, ref, &l, pt, (int)len); EVP_EncryptFinal_ex(e, ref + len, &l);
        EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, ref + len); EVP_CIPHER_CTX_free(e);
        int ok = rc == CRYPTO_OK && ol == len + 16 && !memcmp(ct, ref, len + 16);
        bad += !ok;
        for (int w = 0; w < 20; w++) hal_aes_gcm_encrypt(&c, pt, len, NULL, 0, ct, &ol);   /* warm-up */
        hal_stats_t h0, h1; hal_get_stats(&h0);
        snap_t a, b; snap(&a);
        double t0 = now_s();
        for (int i = 0; i < n; i++) if (hal_aes_gcm_encrypt(&c, pt, len, NULL, 0, ct, &ol) != CRYPTO_OK) bad++;
        double wall = now_s() - t0;
        snap(&b); hal_get_stats(&h1);
        double ut = (double)(b.ut - a.ut) / hz, st = (double)(b.st - a.st) / hz, ru_u = b.ru_u - a.ru_u, ru_s = b.ru_s - a.ru_s;
        printf("\n%zu B: check vs OpenSSL %s; paths during the timed loop: dma_enc %llu, axi_enc %llu, sw_fallback %llu\n",
               len, ok ? "OK" : "MISMATCH", (unsigned long long)(h1.dma_enc - h0.dma_enc), (unsigned long long)(h1.axi_enc - h0.axi_enc),
               (unsigned long long)(h1.sw_fallback_enc - h0.sw_fallback_enc));
        printf("  wall %.4f s = %.1f us/call, %.2f MB/s\n", wall, wall / n * 1e6, (double)len * n / wall / 1e6);
        printf("  /proc/self/stat: utime %.2f s, stime %.2f s  (ticks of 1/%ld s)\n", ut, st, hz);
        printf("  getrusage:       utime %.4f s (%.1f us/call), stime %.4f s (%.1f us/call); CPU busy %.1f %% of wall\n",
               ru_u, ru_u / n * 1e6, ru_s, ru_s / n * 1e6, (ru_u + ru_s) / wall * 100);
        printf("  context switches during the loop: voluntary %lu, involuntary %lu\n", b.vcs - a.vcs, b.ivcs - a.ivcs);
    }
    printf("\nRESULT: %s\n", bad ? "FAIL" : "PASS");
    return bad ? 1 : 0;
}
