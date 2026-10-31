/*
 * bench_hw_backends.c
 * AES-256-GCM encrypt latency / throughput on the KR260 for:
 *   - OpenSSL EVP (software, per-call context; the reference hal_hw_test uses)
 *   - libsodium via the HAL SW backend (hal_aes_gcm_sw_encrypt)
 *   - HW AXI-Lite backend (hal_aes_gcm_hw_encrypt)   needs /dev/mem, root, stage-1/2 bitstream
 *   - HW DMA backend (hal_aes_gcm_dma_encrypt)       needs stage-2 bitstream, u-dma-buf
 * at 16, 64, 256, 1024, 4096 and 65536 bytes (no AAD), then a least-squares fit
 *   latency = fixed + slope * bytes   per backend.
 *
 * Before timing, the first output of every backend is compared with libsodium
 * called directly; a mismatch aborts (exit 1).
 *
 * Build (on the board, from the repo root):
 *   SOD=extern/libsodium/src/libsodium
 *   gcc -O2 -Wall -o bench_hw_backends bench/bench_hw_backends.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c \
 *       hal/aes_gcm_dma.c -Ihal -I$SOD/include $SOD/.libs/libsodium.a -lcrypto -lpthread -lm
 * Run:  sudo ./bench_hw_backends [--no-dma] [--no-lite]
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"

#define NSIZES 6
static const size_t SIZES[NSIZES] = {16, 64, 256, 1024, 4096, 65536};
#define MAXPT 65536

typedef int (*enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }

static void ctx_init(session_ctx_t *c) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_SW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = (uint8_t)(0xA0 + i);
}

/* OpenSSL reference as an enc_fn: same IV scheme, new context per call */
static int openssl_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out, size_t *ol) {
    (void)ad; (void)al;
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); int l, ok;
    ok = x && EVP_EncryptInit_ex(x, EVP_aes_256_gcm(), NULL, c->aes_key_enc, iv) &&
         EVP_EncryptUpdate(x, out, &l, pt, (int)n) && EVP_EncryptFinal_ex(x, out + l, &l) &&
         EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, 16, out + n);
    EVP_CIPHER_CTX_free(x);
    if (!ok) return -1;
    *ol = n + 16; c->seq_num_enc++;
    return 0;
}

static int iters_for(const char *name, size_t n) {
    if (!strcmp(name, "HW AXI-Lite")) return n <= 1024 ? 2000 : (n <= 4096 ? 500 : 50);
    if (!strcmp(name, "HW DMA"))      return n <= 4096 ? 2000 : 100;
    return n <= 4096 ? 2000 : 200;
}

int main(int argc, char **argv) {
    int use_dma = 1, use_lite = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--no-dma")) use_dma = 0;
        else if (!strcmp(argv[i], "--no-lite")) use_lite = 0;
        else { fprintf(stderr, "usage: %s [--no-dma] [--no-lite]\n", argv[0]); return 2; }
    }
    if (sodium_init() < 0) return 2;

    struct { const char *name; enc_fn fn; int on; } B[] = {
        { "SW OpenSSL",  openssl_enc,              1 },
        { "SW libsodium", hal_aes_gcm_sw_encrypt,  1 },
        { "HW AXI-Lite", hal_aes_gcm_hw_encrypt,   use_lite },
        { "HW DMA",      hal_aes_gcm_dma_encrypt,  use_dma },
    };
    const int NB = 4;
    static uint8_t pt[MAXPT], out[MAXPT + 16], ref[MAXPT + 16];
    for (int i = 0; i < MAXPT; i++) pt[i] = (uint8_t)(i * 7 + 3);
    double lat[4][NSIZES]; memset(lat, 0, sizeof lat);

    printf("=== AES-256-GCM encrypt, no AAD (fixed key, seq_num increments per call) ===\n");
    for (int b = 0; b < NB; b++) {
        if (!B[b].on) continue;
        for (int s = 0; s < NSIZES; s++) {
            size_t n = SIZES[s], ol = 0; unsigned long long rl;
            /* correctness first: seq 0 against libsodium called directly */
            session_ctx_t c0; ctx_init(&c0);
            uint8_t iv[12]; memcpy(iv, c0.iv_seed_enc, 12);
            crypto_aead_aes256gcm_encrypt(ref, &rl, pt, n, NULL, 0, NULL, iv, c0.aes_key_enc);
            int r = B[b].fn(&c0, pt, n, NULL, 0, out, &ol);
            if (r != 0 || ol != n + 16 || memcmp(out, ref, ol) != 0) {
                printf("MISMATCH/ERROR: %s %zu B rc=%d\n", B[b].name, n, r);
                return 1;
            }
            int it = iters_for(B[b].name, n);
            session_ctx_t c; ctx_init(&c);
            for (int i = 0; i < 20; i++) B[b].fn(&c, pt, n, NULL, 0, out, &ol);   /* warm-up */
            double t0 = now_us();
            for (int i = 0; i < it; i++) if (B[b].fn(&c, pt, n, NULL, 0, out, &ol) != 0) { printf("ERROR in timing: %s %zu B\n", B[b].name, n); return 1; }
            lat[b][s] = (now_us() - t0) / it;
        }
    }

    printf("\n%-8s", "bytes");
    for (int b = 0; b < NB; b++) if (B[b].on) printf(" | %-24s", B[b].name);
    printf("\n");
    for (int s = 0; s < NSIZES; s++) {
        printf("%-8zu", SIZES[s]);
        for (int b = 0; b < NB; b++) if (B[b].on) printf(" | %9.2f us %8.2f MB/s", lat[b][s], SIZES[s] / lat[b][s]);
        printf("\n");
    }

    printf("\nLeast-squares fit  latency = fixed + slope*bytes  (6 sizes) and two-point fit (16 B, 65536 B):\n");
    for (int b = 0; b < NB; b++) {
        if (!B[b].on) continue;
        double sx = 0, sy = 0, sxx = 0, sxy = 0;
        for (int s = 0; s < NSIZES; s++) { double x = (double)SIZES[s]; sx += x; sy += lat[b][s]; sxx += x * x; sxy += x * lat[b][s]; }
        double n = NSIZES, slope = (n * sxy - sx * sy) / (n * sxx - sx * sx), fixed = (sy - slope * sx) / n;
        double sl2 = (lat[b][NSIZES - 1] - lat[b][0]) / (double)(SIZES[NSIZES - 1] - SIZES[0]);
        printf("  %-13s LSQ: fixed %8.2f us, slope %8.2f ns/B (%7.1f MB/s)   2-point: fixed %8.2f us, slope %8.2f ns/B\n",
               B[b].name, fixed, slope * 1000, 1e3 / (slope * 1000), lat[b][0] - 16 * sl2, sl2 * 1000);
    }
    if (use_lite && use_dma) {
        printf("\nDMA vs AXI-Lite (lower latency wins):\n");
        for (int s = 0; s < NSIZES; s++)
            printf("  %6zu B: AXI-Lite %9.2f us, DMA %9.2f us -> %s (%.2fx)\n", SIZES[s], lat[2][s], lat[3][s],
                   lat[3][s] < lat[2][s] ? "DMA faster" : "AXI-Lite faster",
                   lat[3][s] < lat[2][s] ? lat[2][s] / lat[3][s] : lat[3][s] / lat[2][s]);
    }
    return 0;
}
