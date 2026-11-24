/* aes_y10.c - AES-256-GCM encrypt AND decrypt per path on the PYNQ-Z2: software (HAL's OpenSSL backend, OpenSSL 3.5.5 static, baseline mask armcap=0x1),
 * AXI-Lite (hal_aes_gcm_hw_*) and DMA (hal_aes_gcm_dma_*; the copy mode comes from the environment: default = fast memcpy, AES_GCM_DMA_COPY=word = F2 word-wise).
 *   aes_y10 sw|axi|dma [reps=3]
 * Known-answer test first, for every size: ciphertext||tag of the path == OpenSSL EVP (independent reference), decrypt of the reference gives the plaintext,
 * a flipped tag bit is rejected with CRYPTO_ERR_AUTH. Any mismatch exits 3 (hard stop). Then, per rep, direction and size: `iter` back-to-back calls, each timed with
 * CLOCK_MONOTONIC (median / p10 / p90 per call, tag included), total-time throughput, and user+system CPU time (getrusage) over the whole loop.
 * Output CSV on stdout. The IV counter is reset before every call (benchmark only; the KAT uses distinct random keys/IVs).
 * Build: gcc -O2 -Wall -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -DPQ_BASELINE_STRICT=1 -Ihal -I<openssl>/include aes_y10.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c \
 *        hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/fpga_personality.c <libsodium.a> <libcrypto.a> -ldl -lpthread -lm
 * Run:   sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 [AES_GCM_DMA_COPY=word] taskset -c 1 ./aes_y10 dma */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <sys/resource.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "../hal/hal_flock.h"

typedef int (*fn_t)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
static fn_t ENC, DEC;
static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static double pct(const double *v, int n, double p) { int i = (int)(p * (n - 1) + 0.5); return v[i < 0 ? 0 : i >= n ? n - 1 : i]; }
static uint64_t rs = 0x9E3779B97F4A7C15ull;
static void rb(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; b[i] = (uint8_t)(rs >> 32); } }
static int ref_enc(const uint8_t k[32], const uint8_t iv[12], const uint8_t *pt, size_t n, uint8_t *ct) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l;
    int ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, k, iv) && (n == 0 || EVP_EncryptUpdate(c, ct, &l, pt, (int)n)) &&
             EVP_EncryptFinal_ex(c, ct + n, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, ct + n);
    EVP_CIPHER_CTX_free(c); return ok ? 0 : -1;
}
static void ctx_set(session_ctx_t *c, const uint8_t k[32], const uint8_t iv[12]) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    memcpy(c->aes_key_enc, k, 32); memcpy(c->aes_key_dec, k, 32); memcpy(c->iv_seed_enc, iv, 12); memcpy(c->iv_seed_dec, iv, 12);
}
static const size_t SIZES[] = {16, 64, 128, 256, 512, 1024, 1500, 4096, 65536};
#define NSZ ((int)(sizeof SIZES / sizeof *SIZES))
static int iters_for(const char *path, size_t n) {
    int sw = !strcmp(path, "sw"), axi = !strcmp(path, "axi");
    if (n <= 256) return 3000; if (n <= 1500) return 1500; if (n <= 4096) return 600;
    return axi ? 40 : (sw ? 60 : 120);
}
int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "dma"; int reps = argc > 2 ? atoi(argv[2]) : 3;
    if (!strcmp(path, "sw")) { ENC = hal_aes_gcm_sw_encrypt; DEC = hal_aes_gcm_sw_decrypt; }
    else if (!strcmp(path, "axi")) { ENC = hal_aes_gcm_hw_encrypt; DEC = hal_aes_gcm_hw_decrypt; take_hw_lock(); }
    else if (!strcmp(path, "dma")) { ENC = hal_aes_gcm_dma_encrypt; DEC = hal_aes_gcm_dma_decrypt; take_hw_lock(); }
    else { fprintf(stderr, "usage: aes_y10 sw|axi|dma [reps]\n"); return 2; }
    const char *cp = getenv("AES_GCM_DMA_COPY");
    printf("# path=%s sw_backend=%s copy_env=%s reps=%d\n", path, hal_sw_aes_backend_name(), cp && *cp ? cp : "(board default)", reps);
    static uint8_t pt[65536 + 64], ref[65536 + 64], ct[65536 + 64], out[65536 + 64];
    long kat = 0;
    for (int s = 0; s < NSZ; s++) for (int k = 0; k < 3; k++) {                 /* known-answer: 3 random key/IV/message sets per size */
        size_t n = SIZES[s]; uint8_t key[32], iv[12]; rb(key, 32); key[0] |= 1; rb(iv, 12); rb(pt, n);
        if (ref_enc(key, iv, pt, n, ref)) { fprintf(stderr, "OpenSSL reference failed\n"); return 2; }
        session_ctx_t c; ctx_set(&c, key, iv); size_t cl = 0, pl = 0;
        int rc = ENC(&c, pt, n, NULL, 0, ct, &cl); kat++;
        if (rc != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, n + 16)) { printf("KAT MISMATCH: %s encrypt n=%zu rc=%d (ciphertext||tag differs from OpenSSL)\n", path, n, rc); return 3; }
        session_ctx_t d; ctx_set(&d, key, iv); memset(out, 0xEE, n + 1);
        rc = DEC(&d, ref, n + 16, NULL, 0, out, &pl); kat++;
        if (rc != CRYPTO_OK || pl != n || memcmp(out, pt, n)) { printf("KAT MISMATCH: %s decrypt n=%zu rc=%d\n", path, n, rc); return 3; }
        memcpy(ct, ref, n + 16); ct[n + 5] ^= 4; ctx_set(&d, key, iv);
        rc = DEC(&d, ct, n + 16, NULL, 0, out, &pl); kat++;
        if (rc != CRYPTO_ERR_AUTH) { printf("KAT MISMATCH: %s tampered tag accepted n=%zu rc=%d\n", path, n, rc); return 3; }
    }
    printf("# KAT: %ld checks vs OpenSSL EVP (encrypt, decrypt, tampered tag), 0 mismatches\n", kat);
    printf("path,dir,size_B,rep,iter,lat_median_us,lat_p10_us,lat_p90_us,MBps_by_median,MBps_total_time,cpu_us_per_op,cpu_ms_per_MB\n");
    uint8_t key[32] = {1, 2, 3}, iv[12] = {4, 5, 6};
    for (int rep = 1; rep <= reps; rep++) for (int dir = 0; dir < 2; dir++) for (int s = 0; s < NSZ; s++) {
        size_t n = SIZES[s]; int it = iters_for(path, n); double *lat = malloc(sizeof(double) * it);
        rb(pt, n); ref_enc(key, iv, pt, n, ref);
        session_ctx_t c; ctx_set(&c, key, iv); size_t ol; int bad = 0;
        for (int i = 0; i < 5; i++) { c.seq_num_enc = c.seq_num_dec = 0; if (dir == 0) ENC(&c, pt, n, NULL, 0, ct, &ol); else DEC(&c, ref, n + 16, NULL, 0, out, &ol); }
        struct rusage r0, r1; getrusage(RUSAGE_SELF, &r0); double t0 = now_us();
        for (int i = 0; i < it; i++) {
            c.seq_num_enc = c.seq_num_dec = 0; double a = now_us();
            int rc = dir == 0 ? ENC(&c, pt, n, NULL, 0, ct, &ol) : DEC(&c, ref, n + 16, NULL, 0, out, &ol);
            lat[i] = now_us() - a; if (rc != CRYPTO_OK) bad++;
        }
        double tot = now_us() - t0; getrusage(RUSAGE_SELF, &r1);
        double cpu = (r1.ru_utime.tv_sec - r0.ru_utime.tv_sec) * 1e6 + (r1.ru_utime.tv_usec - r0.ru_utime.tv_usec) + (r1.ru_stime.tv_sec - r0.ru_stime.tv_sec) * 1e6 + (r1.ru_stime.tv_usec - r0.ru_stime.tv_usec);
        if (bad) { printf("ERRORS: %s dir=%d n=%zu %d failed calls\n", path, dir, n, bad); return 3; }
        if (dir == 0 && memcmp(ct, ref, n + 16)) { printf("KAT MISMATCH after loop: %s n=%zu\n", path, n); return 3; }
        if (dir == 1 && memcmp(out, pt, n)) { printf("KAT MISMATCH after loop (decrypt): %s n=%zu\n", path, n); return 3; }
        qsort(lat, it, sizeof(double), cmpd); double med = pct(lat, it, .5);
        printf("%s,%s,%zu,%d,%d,%.2f,%.2f,%.2f,%.3f,%.3f,%.2f,%.3f\n", path, dir ? "dec" : "enc", n, rep, it, med, pct(lat, it, .1), pct(lat, it, .9), n / med, (double)n * it / tot, cpu / it, cpu / 1e3 / ((double)n * it / 1e6));
        fflush(stdout); free(lat);
    }
    return 0;
}
