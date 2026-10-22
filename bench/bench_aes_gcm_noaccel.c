/*
 * bench_aes_gcm_noaccel.c
 * AES-256-GCM benchmark — OpenSSL EVP on ARM Cortex-A53 (KR260)
 *
 * Mirrors bench_aes_gcm_sw.c (same payload sizes, warmup/call counts, timing
 * method, seq_num/IV handling and output format) but calls OpenSSL EVP
 * directly. libsodium cannot serve as the no-acceleration baseline: without
 * the ARMv8 crypto extensions its AES-256-GCM is unavailable
 * (crypto_aead_aes256gcm_is_available() == 0). OpenSSL falls back to
 * portable code instead.
 *
 * Run it twice:
 *   ./bench_noaccel                      default: ARMv8 crypto extensions used
 *   OPENSSL_armcap=0 ./bench_noaccel     extensions masked off in OpenSSL
 * If both runs give similar latency, the mask did not take effect.
 *
 * Two modes, to separate per-call setup cost from AES cost:
 *   (default) / --mode=percall   EVP_CIPHER_CTX_new + EVP_aes_256_gcm() + init +
 *                                free on every call (same shape as the one-shot
 *                                libsodium call)
 *   --mode=fetch                 EVP_CIPHER_fetch() once, one EVP_CIPHER_CTX
 *                                reused for all calls; each call only re-keys
 *                                (EVP_EncryptInit_ex2 with key + IV), encrypts
 *                                and reads the tag
 * Each run also prints a least-squares fit  latency = fixed + slope * bytes.
 *
 * Compile (from bench/):
 *   gcc -O2 -o bench_noaccel bench_aes_gcm_noaccel.c -lcrypto -lm   (OpenSSL >= 3.0)
 *
 * METHODOLOGY (identical to bench_aes_gcm_sw.c):
 *   - N_WARMUP calls before timing
 *   - N_CALLS timed calls per payload size
 *   - CLOCK_MONOTONIC for nanosecond resolution
 *   - seq_num reset after warmup, fresh session state per payload size
 *   - IV = iv_seed with bytes 4..11 XORed with seq_num (little-endian),
 *     as in hal/aes_gcm_sw.c
 *   - every call does a full EVP init (key schedule included), like the
 *     one-shot libsodium call, and appends the 16-byte tag to the output
 */

#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

#define N_WARMUP    100
#define N_CALLS     1000
#define MAX_PAYLOAD 4096

static size_t payload_sizes[] = {64, 128, 256, 512, 1024, 4096};
#define N_SIZES (sizeof(payload_sizes) / sizeof(payload_sizes[0]))

typedef struct {
    uint8_t  aes_key_enc[32];
    uint8_t  iv_seed_enc[12];
    uint64_t seq_num_enc;
} session_t;

/* ----------------------------------------------------------------
 * Timing helpers
 * ---------------------------------------------------------------- */
static inline double timespec_to_ns(struct timespec *t) {
    return (double)t->tv_sec * 1e9 + (double)t->tv_nsec;
}

static double get_time_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return timespec_to_ns(&t);
}

/* ----------------------------------------------------------------
 * Session setup (same key / IV seed pattern as bench_aes_gcm_sw.c)
 * ---------------------------------------------------------------- */
static void init_session(session_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));

    for (int i = 0; i < 32; i++) ctx->aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) ctx->iv_seed_enc[i] = (uint8_t)(0xA0 + i);

    ctx->seq_num_enc = 0;
}

static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

static int mode_fetch = 0;
static EVP_CIPHER     *fetched_cipher;
static EVP_CIPHER_CTX *reused_ctx;

/* ct_out = ciphertext || 16-byte tag, *ct_len_out = pt_len + 16 */
static int aes_gcm_encrypt(session_t *ctx, const uint8_t *pt, size_t pt_len,
                           uint8_t *ct_out, size_t *ct_len_out) {
    uint8_t iv[12];
    int len = 0, ok = 0;
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);

    if (mode_fetch) {
        EVP_CIPHER_CTX *c = reused_ctx;
        ok = EVP_EncryptInit_ex2(c, fetched_cipher, ctx->aes_key_enc, iv, NULL) &&
             EVP_EncryptUpdate(c, ct_out, &len, pt, (int)pt_len) &&
             EVP_EncryptFinal_ex(c, ct_out + len, &len) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, ct_out + pt_len);
    } else {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        if (!c) return -1;
        ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, ctx->aes_key_enc, iv) &&
             EVP_EncryptUpdate(c, ct_out, &len, pt, (int)pt_len) &&
             EVP_EncryptFinal_ex(c, ct_out + len, &len) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, ct_out + pt_len);
        EVP_CIPHER_CTX_free(c);
    }
    if (!ok) return -1;

    *ct_len_out = pt_len + 16;
    ctx->seq_num_enc++;
    return 0;
}

/* ----------------------------------------------------------------
 * Benchmark one payload size
 * Returns mean latency in nanoseconds
 * ---------------------------------------------------------------- */
static double bench_payload(size_t payload_size) {
    session_t ctx;
    init_session(&ctx);

    uint8_t pt[MAX_PAYLOAD];
    uint8_t ct[MAX_PAYLOAD + 16];
    size_t ct_len;

    for (size_t i = 0; i < payload_size; i++)
        pt[i] = (uint8_t)(i & 0xFF);

    for (int i = 0; i < N_WARMUP; i++) {
        if (aes_gcm_encrypt(&ctx, pt, payload_size, ct, &ct_len) != 0) {
            fprintf(stderr, "encrypt failed (warmup)\n");
            exit(1);
        }
    }

    ctx.seq_num_enc = 0;

    double t_start = get_time_ns();
    for (int i = 0; i < N_CALLS; i++) {
        if (aes_gcm_encrypt(&ctx, pt, payload_size, ct, &ct_len) != 0) {
            fprintf(stderr, "encrypt failed\n");
            exit(1);
        }
    }
    double t_end = get_time_ns();

    double total_ns = t_end - t_start;
    return total_ns / N_CALLS;  /* mean latency per call */
}

/* ----------------------------------------------------------------
 * Main
 * ---------------------------------------------------------------- */
int main(int argc, char **argv) {
    const char *armcap = getenv("OPENSSL_armcap");

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mode=fetch"))        mode_fetch = 1;
        else if (!strcmp(argv[i], "--mode=percall")) mode_fetch = 0;
        else { fprintf(stderr, "usage: %s [--mode=percall|--mode=fetch]\n", argv[0]); return 2; }
    }
    if (mode_fetch) {
        fetched_cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
        reused_ctx = EVP_CIPHER_CTX_new();
        if (!fetched_cipher || !reused_ctx) { fprintf(stderr, "EVP_CIPHER_fetch failed\n"); return 1; }
    }

    printf("=== AES-256-GCM No-Acceleration Benchmark ===\n");
    printf("Platform:  AMD Kria KR260, ARM Cortex-A53\n");
    printf("Backend:   OpenSSL EVP (%s)\n", OpenSSL_version(OPENSSL_VERSION));
    printf("Mode:      %s\n", mode_fetch ? "fetch-once, ctx reused (--mode=fetch)"
                                         : "per-call ctx + cipher lookup (--mode=percall)");
    printf("Env:       OPENSSL_armcap=%s\n", armcap ? armcap : "(unset)");
    printf("Calls:     %d timed + %d warmup per payload size\n\n",
           N_CALLS, N_WARMUP);

    printf("%-16s  %14s  %14s\n",
           "Payload (bytes)", "Latency (ns)", "Throughput (MB/s)");
    printf("%-16s  %14s  %14s\n",
           "---------------", "------------", "-----------------");

    double latencies[N_SIZES];
    double throughputs[N_SIZES];

    for (size_t s = 0; s < N_SIZES; s++) {
        size_t psz = payload_sizes[s];
        double lat_ns = bench_payload(psz);
        double tput_mbs = (psz / (lat_ns / 1e9)) / 1e6;

        latencies[s]   = lat_ns;
        throughputs[s] = tput_mbs;

        printf("%-16zu  %14.1f  %14.1f\n", psz, lat_ns, tput_mbs);
        fflush(stdout);
    }

    printf("\n=== Summary ===\n");
    printf("Best throughput:  %.1f MB/s at %zu bytes\n",
           throughputs[N_SIZES-1], payload_sizes[N_SIZES-1]);
    printf("Lowest latency:   %.1f ns at %zu bytes\n",
           latencies[0], payload_sizes[0]);

    /* least-squares fit: latency_ns = fixed + slope * bytes */
    double sx = 0, sy = 0, sxx = 0, sxy = 0;
    for (size_t s = 0; s < N_SIZES; s++) {
        double x = (double)payload_sizes[s];
        sx += x; sy += latencies[s]; sxx += x * x; sxy += x * latencies[s];
    }
    double n = (double)N_SIZES;
    double slope = (n * sxy - sx * sy) / (n * sxx - sx * sx);
    double fixed = (sy - slope * sx) / n;
    printf("Fit:              latency = %.1f ns fixed per call + %.3f ns/byte (%.1f MB/s asymptotic)\n",
           fixed, slope, 1e3 / slope);

    printf("\n=== CSV ===\n");
    printf("payload_bytes,latency_ns,throughput_MBps\n");
    for (size_t s = 0; s < N_SIZES; s++) {
        printf("%zu,%.1f,%.1f\n",
               payload_sizes[s], latencies[s], throughputs[s]);
    }

    if (mode_fetch) { EVP_CIPHER_CTX_free(reused_ctx); EVP_CIPHER_free(fetched_cipher); }
    return 0;
}
