/*
 * bench_aes_gcm_sw.c
 * AES-256-GCM software benchmark — libsodium on ARM Cortex-A53 (KR260)
 *
 * Measures latency (ns/call) and throughput (MB/s) for AES-256-GCM encrypt
 * using the HAL SW path (libsodium) across multiple payload sizes.
 *
 * Compile:
 *   (from bench/)
 *   gcc -O2 -o bench_sw bench_aes_gcm_sw.c ../hal/hal.c ../hal/aes_gcm_sw.c ../hal/aes_gcm_hw.c \
 *     -I../hal -I../session-management \
 *     -I$HOME/PQ-Crypto-Agility-IoT/extern/libsodium/src/libsodium/include \
 *     $HOME/PQ-Crypto-Agility-IoT/extern/libsodium/src/libsodium/.libs/libsodium.a \
 *     -lm
 *
 * Run:
 *   ./bench_sw
 *   ./bench_sw
 *
 * NOTE: Use -O2 not -O0. The benchmark should reflect realistic deployment
 * performance, not artificially slow debug builds.
 *
 * METHODOLOGY:
 *   - N_WARMUP calls before timing to prime caches and libsodium internal state
 *   - N_CALLS timed calls per payload size
 *   - CLOCK_MONOTONIC for nanosecond resolution
 *   - seq_num reset between payload sizes to avoid IV exhaustion concerns
 *   - Each payload size gets a fresh session context
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>
#include "../session-management/session_ctx.h"
#include "../hal/hal.h"

#define N_WARMUP    100
#define N_CALLS     1000
#define MAX_PAYLOAD 4096

static size_t payload_sizes[] = {64, 128, 256, 512, 1024, 4096};
#define N_SIZES (sizeof(payload_sizes) / sizeof(payload_sizes[0]))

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
 * Session setup
 * ---------------------------------------------------------------- */
static void init_session(session_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->backend = BACKEND_SW;

    /* Fixed non-zero key for realistic benchmark
     * (all-zero key has trivial key schedule, not representative) */
    for (int i = 0; i < 32; i++) ctx->aes_key_enc[i] = (uint8_t)(i + 1);

    /* Fixed IV seed — seq_num increments per call, ensuring unique IV */
    for (int i = 0; i < 12; i++) ctx->iv_seed_enc[i] = (uint8_t)(0xA0 + i);

    ctx->seq_num_enc = 0;
}

/* ----------------------------------------------------------------
 * Benchmark one payload size
 * Returns mean latency in nanoseconds
 * ---------------------------------------------------------------- */
static double bench_payload(size_t payload_size) {
    session_ctx_t ctx;
    init_session(&ctx);

    uint8_t pt[MAX_PAYLOAD];
    uint8_t ct[MAX_PAYLOAD + 16];
    size_t ct_len;

    /* Fill plaintext with non-zero pattern */
    for (size_t i = 0; i < payload_size; i++)
        pt[i] = (uint8_t)(i & 0xFF);

    /* Warmup — prime caches, libsodium AES-NI key expansion */
    for (int i = 0; i < N_WARMUP; i++) {
        hal_aes_gcm_encrypt(&ctx, pt, payload_size, NULL, 0, ct, &ct_len);
    }

    /* Reset seq_num after warmup so timing calls start from a clean state */
    ctx.seq_num_enc = 0;

    /* Timed calls */
    double t_start = get_time_ns();
    for (int i = 0; i < N_CALLS; i++) {
        hal_aes_gcm_encrypt(&ctx, pt, payload_size, NULL, 0, ct, &ct_len);
    }
    double t_end = get_time_ns();

    double total_ns = t_end - t_start;
    return total_ns / N_CALLS;  /* mean latency per call */
}

/* ----------------------------------------------------------------
 * Main
 * ---------------------------------------------------------------- */
int main(void) {
    printf("=== AES-256-GCM Software Benchmark ===\n");
    printf("Platform:  AMD Kria KR260, ARM Cortex-A53\n");
    printf("Backend:   libsodium (BACKEND_SW)\n");
    printf("Calls:     %d timed + %d warmup per payload size\n\n",
           N_CALLS, N_WARMUP);

    /* Table header */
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

    /* Summary */
    printf("\n=== Summary ===\n");
    printf("Best throughput:  %.1f MB/s at %zu bytes\n",
           throughputs[N_SIZES-1], payload_sizes[N_SIZES-1]);
    printf("Lowest latency:   %.1f ns at %zu bytes\n",
           latencies[0], payload_sizes[0]);

    /* CSV output for copy-paste into results doc */
    printf("\n=== CSV (copy into docs/aes_gcm_hw_results.md) ===\n");
    printf("payload_bytes,latency_ns,throughput_MBps\n");
    for (size_t s = 0; s < N_SIZES; s++) {
        printf("%zu,%.1f,%.1f\n",
               payload_sizes[s], latencies[s], throughputs[s]);
    }

    return 0;
}
