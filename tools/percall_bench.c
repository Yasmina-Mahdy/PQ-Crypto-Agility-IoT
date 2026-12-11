/* percall_bench.c - per-call CPU cost of the two accelerators, old path vs new path (docs/hardware/PERCALL_OVERHEAD.md). BOARD tool (needs
 * /dev/mem, root); it builds on the PC too, where it only fails to open the hardware.
 *
 * For each size (default 16 64 256 1024) and each engine it times N back-to-back hardware calls (median / mean / p99 in us), counts
 * the register writes / reads, flock calls and cache-maintenance calls per call (the always-on counters of both drivers), and checks
 * EVERY result against software (OpenSSL AES-256-GCM, keccak_sw) after the timed loop. The path is chosen by the environment, NOT by
 * this program: PQ_PERCALL=old (everything off), unset (new), PQ_SINGLE_OWNER=1, PQ_CACHE_SYNC=sysfs|user, PQ_SMALL_UNCACHED_BYTES=N;
 * tools/percall_board.sh runs the variants.
 *   AES    : hal_aes_gcm_dma_encrypt, called directly (hal.c's size threshold does not decide the path), with the HAL's lock around it
 *            (hal_hw_lock_try / hal_hw_unlock, i.e. the flock is part of the cost unless PQ_SINGLE_OWNER=1).
 *   Keccak : keccak_hw_run (SHA3-256, 4 lanes), which takes its own lock.
 *   gcc -O2 -Wall -pthread -Ihal -Ihal_keccak -o percall_bench tools/percall_bench.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c \
 *       hal/aes_gcm_dma.c hal/keccak/keccak_hw.c hal/keccak/hal_keccak.c hal/keccak/keccak_sw.c <libsodium.a> -lcrypto
 * Keccak rows: `keccak` = the driver (keccak_hw_run), `keccak_hal` = hal_keccak_hash (queue, statistics, copies on top of the driver), `keccak_sw` = the
 * unaccelerated software hash on this CPU, the number the FPGA has to beat. KECCAK_PROFILE=1 (driver) prints where the driver's time goes at close,
 * lock+unlock and cache maintenance included.
 *   sudo env PQ_BOARD=kr260_combined taskset -c 2 ./percall_bench [N=2000] [sizes...] */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "keccak_hw.h"
#include "hal_keccak.h"
#include "keccak_sw.h"
#include "keccak_regs.h"
#include "pq_percall.h"

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static void stats(double *v, int n, double *med, double *mean, double *p99) {
    qsort(v, (size_t)n, sizeof *v, cmpd);
    double s = 0; for (int i = 0; i < n; i++) s += v[i];
    *med = v[n / 2]; *mean = s / n; *p99 = v[(int)(n * 0.99)];
}
static unsigned long long rs = 0xFEEDBEEFull;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }

static int ref_aes(const session_ctx_t *c, const uint8_t *pt, size_t n, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new(); int l;
    EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, NULL, NULL); EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(e, NULL, NULL, c->aes_key_enc, iv);
    if (n) EVP_EncryptUpdate(e, out, &l, pt, (int)n);
    EVP_EncryptFinal_ex(e, out + n, &l); EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, out + n); EVP_CIPHER_CTX_free(e);
    return 1;
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 2000;
    size_t sizes[16]; int ns = 0;
    for (int i = 2; i < argc && ns < 16; i++) sizes[ns++] = (size_t)atol(argv[i]);
    if (!ns) { sizes[0] = 16; sizes[1] = 64; sizes[2] = 256; sizes[3] = 1024; ns = 4; }
    const char *pc = getenv("PQ_PERCALL"), *so = getenv("PQ_SINGLE_OWNER"), *cs = getenv("PQ_CACHE_SYNC"), *su = getenv("PQ_SMALL_UNCACHED_BYTES");
    printf("# percall_bench N=%d PQ_BOARD=%s PQ_PERCALL=%s PQ_SINGLE_OWNER=%s PQ_CACHE_SYNC=%s PQ_SMALL_UNCACHED_BYTES=%s\n", n,
           getenv("PQ_BOARD") ? getenv("PQ_BOARD") : "(unset)", pc ? pc : "-", so ? so : "-", cs ? cs : "-", su ? su : "-");
    printf("engine,bytes,median_us,mean_us,p99_us,writes_per_call,reads_per_call,flock_per_call,sync_sys_per_call,sync_user_per_call,mismatches\n");
    double *t = malloc(sizeof(double) * (size_t)n);
    uint8_t *pt = malloc(65536), *ct = malloc(65536 + 16), *rf = malloc(65536 + 16), *res = malloc((size_t)n * 0 + 65536);
    if (!t || !pt || !ct || !rf || !res) return 2;
    int rc = 0;

    /* ---- AES-GCM DMA backend ---- */
    hal_aes_gcm_dma_init();
    for (int si = 0; si < ns; si++) {
        size_t sz = sizes[si];
        session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
        for (int i = 0; i < 32; i++) c.aes_key_enc[i] = c.aes_key_dec[i] = (uint8_t)(0x11 * i + 5);
        for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = c.iv_seed_dec[i] = (uint8_t)(0x20 + i);
        for (size_t i = 0; i < sz; i++) pt[i] = rnd8();
        size_t cl; int fail = 0;
        for (int w = 0; w < 50; w++) { if (hal_hw_lock_try() == 0) { hal_aes_gcm_dma_encrypt(&c, pt, sz, NULL, 0, ct, &cl); hal_hw_unlock(); } }
        hal_aes_gcm_dma_counts_reset();
        for (int i = 0; i < n; i++) {
            double t0 = now_us();
            int l = hal_hw_lock_try();
            int r = l == 0 ? hal_aes_gcm_dma_encrypt(&c, pt, sz, NULL, 0, ct, &cl) : -1;
            if (l == 0) hal_hw_unlock();
            t[i] = now_us() - t0;
            if (r != CRYPTO_OK) { fail++; continue; }
        }
        hal_aes_counts_t k; hal_aes_gcm_dma_counts_get(&k);
        /* correctness: the last 200 distinct calls (fresh seq numbers) against OpenSSL, outside the timed loop */
        int bad = 0;
        for (int i = 0; i < 200; i++) {
            for (size_t j = 0; j < sz; j++) pt[j] = rnd8();
            session_ctx_t c2 = c;
            if (hal_hw_lock_try() != 0) { bad++; continue; }
            int r = hal_aes_gcm_dma_encrypt(&c, pt, sz, NULL, 0, ct, &cl);
            hal_hw_unlock();
            ref_aes(&c2, pt, sz, rf);
            if (r != CRYPTO_OK || cl != sz + 16 || memcmp(ct, rf, sz + 16)) bad++;
        }
        double med, mean, p99; stats(t, n, &med, &mean, &p99);
        printf("aes,%zu,%.3f,%.3f,%.3f,%.2f,%.2f,%.2f,%.2f,%.2f,%d\n", sz, med, mean, p99,
               (double)k.reg_wr / n, (double)k.reg_rd / n, -1.0 /* hal.c does not count its flock calls */, (double)k.sync_sys / n, (double)k.sync_user / n, bad + fail);
        if (bad + fail) rc = 1;
        (void)res;
    }

    /* ---- Keccak ---- */
    int ko = keccak_hw_open();
    if (ko != KECCAK_OK) { fprintf(stderr, "keccak_hw_open: %d %s\n", ko, keccak_hw_last_error()); return rc ? rc : 3; }   /* no FPGA: nothing to compare */
    for (int si = 0; si < ns; si++) {
        size_t sz = sizes[si]; int fail = 0;
        for (size_t i = 0; i < sz; i++) pt[i] = rnd8();
        uint8_t out[KECCAK_MAX_OUT_BYTES], ref[KECCAK_MAX_OUT_BYTES];
        for (int w = 0; w < 50; w++) keccak_hw_run(KECCAK_MODE_SHA3_256, pt, sz, out, 4);
        keccak_hw_counts_reset();
        for (int i = 0; i < n; i++) {
            double t0 = now_us();
            int r = keccak_hw_run(KECCAK_MODE_SHA3_256, pt, sz, out, 4);
            t[i] = now_us() - t0;
            if (r != KECCAK_OK) fail++;
        }
        keccak_counts_t k; keccak_hw_counts_get(&k);
        int bad = 0;
        for (int i = 0; i < 200; i++) {
            for (size_t j = 0; j < sz; j++) pt[j] = rnd8();
            int r = keccak_hw_run(KECCAK_MODE_SHA3_256, pt, sz, out, 4);
            keccak_sw_hash(KECCAK_MODE_SHA3_256, pt, sz, ref, 32);
            if (r != KECCAK_OK || memcmp(out, ref, 32)) bad++;
        }
        double med, mean, p99; stats(t, n, &med, &mean, &p99);
        printf("keccak,%zu,%.3f,%.3f,%.3f,%.2f,%.2f,%.2f,%.2f,%.2f,%d\n", sz, med, mean, p99,
               (double)k.reg_wr / n, (double)k.reg_rd / n, (double)k.flock / n, (double)k.sync_sys / n, (double)k.sync_user / n, bad + fail);
        if (bad + fail) rc = 1;
    }
    keccak_hw_close();

    /* ---- Keccak through the HAL, and the software hash ---- */
    if (hal_keccak_init(KECCAK_BACKEND_HW) == KECCAK_BACKEND_HW) {
        for (int si = 0; si < ns; si++) {
            size_t sz = sizes[si]; int fail = 0;
            for (size_t i = 0; i < sz; i++) pt[i] = rnd8();
            uint8_t out[32], ref[32];
            for (int w = 0; w < 50; w++) hal_keccak_hash(KECCAK_MODE_SHA3_256, pt, sz, out, 32);
            keccak_hw_counts_reset();
            for (int i = 0; i < n; i++) {
                double t0 = now_us();
                int r = hal_keccak_hash(KECCAK_MODE_SHA3_256, pt, sz, out, 32);
                t[i] = now_us() - t0;
                if (r != 0) fail++;
            }
            keccak_counts_t k; keccak_hw_counts_get(&k);
            int bad = 0;
            for (int i = 0; i < 200; i++) {
                for (size_t j = 0; j < sz; j++) pt[j] = rnd8();
                int r = hal_keccak_hash(KECCAK_MODE_SHA3_256, pt, sz, out, 32);
                keccak_sw_hash(KECCAK_MODE_SHA3_256, pt, sz, ref, 32);
                if (r != 0 || memcmp(out, ref, 32)) bad++;
            }
            double med, mean, p99; stats(t, n, &med, &mean, &p99);
            printf("keccak_hal,%zu,%.3f,%.3f,%.3f,%.2f,%.2f,%.2f,%.2f,%.2f,%d\n", sz, med, mean, p99,
                   (double)k.reg_wr / n, (double)k.reg_rd / n, (double)k.flock / n, (double)k.sync_sys / n, (double)k.sync_user / n, bad + fail);
            if (bad + fail) rc = 1;
        }
        hal_keccak_shutdown();
    }
    for (int si = 0; si < ns; si++) {                       /* software: no hardware involved */
        size_t sz = sizes[si];
        uint8_t out[32];
        for (size_t i = 0; i < sz; i++) pt[i] = rnd8();
        for (int w = 0; w < 50; w++) keccak_sw_hash(KECCAK_MODE_SHA3_256, pt, sz, out, 32);
        for (int i = 0; i < n; i++) { double t0 = now_us(); keccak_sw_hash(KECCAK_MODE_SHA3_256, pt, sz, out, 32); t[i] = now_us() - t0; }
        double med, mean, p99; stats(t, n, &med, &mean, &p99);
        printf("keccak_sw,%zu,%.3f,%.3f,%.3f,0,0,0,0,0,0\n", sz, med, mean, p99);
    }
    { char b[300]; pq_owner_format(b, sizeof b); keccak_counts_t kc; keccak_hw_counts_get(&kc);
      printf("# %s keccak_mp_fallbacks=%lu keccak_marker_loads=%lu\n", b, kc.mp_fallbacks, kc.mem_rd); }
    return rc;
}
