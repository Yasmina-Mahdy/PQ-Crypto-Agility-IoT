/*
 * hal/keccak/keccak_oqs_bench.c
 * Timing: liboqs default SHA-3 (software) vs the same liboqs calls routed to the FPGA.
 *
 *   part 1  raw hashing   OQS_SHA3_sha3_256 / OQS_SHA3_shake128 at several sizes,
 *                         plus this project's keccak_sw as a third reference
 *   part 2  algorithms    ML-KEM-768 and ML-DSA-65 operations
 *   part 3  overlap       FPGA hashing message A while the CPU hashes message B
 *
 * Phase A (liboqs default) runs first, then oqs_sha3_hw_install() switches liboqs to the
 * FPGA for phase B (it cannot be switched back inside one process).
 *
 * Run as root on the board:   sudo ./keccak_oqs_bench [iterations]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>
#include "oqs_sha3_hw.h"
#include "keccak_sw.h"

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

/* deterministic RNG, reseeded before every operation so both phases do identical work */
static uint64_t g_rng;
static void det_rng(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17;
        out[i] = (uint8_t)(g_rng >> 32);
    }
}
static void reseed(void) { g_rng = 0x243F6A8885A308D3ULL; }

#define NSZ 5
static const size_t SIZES[NSZ] = {32, 168, 1024, 16384, 65536};
#define NOPS 6
static const char *OPNAME[NOPS] = {"ML-KEM-768 keygen", "ML-KEM-768 encaps", "ML-KEM-768 decaps",
                                   "ML-DSA-65 keygen", "ML-DSA-65 sign", "ML-DSA-65 verify"};

static int iters_for(size_t sz, int base) {
    int n = base * 1000 / (int)(sz / 32 + 1);
    return n < 20 ? 20 : n;
}

/* returns us/op */
static double bench_sha3_256(const uint8_t *in, size_t sz, int n, int use_sw) {
    uint8_t out[32];
    double t = now_s();
    for (int i = 0; i < n; i++) {
        if (use_sw) keccak_sw_hash(KECCAK_MODE_SHA3_256, in, sz, out, 32);
        else OQS_SHA3_sha3_256(out, in, sz);
    }
    return (now_s() - t) * 1e6 / n;
}
static double bench_shake128(const uint8_t *in, size_t sz, int n, int use_sw) {
    uint8_t out[168];
    double t = now_s();
    for (int i = 0; i < n; i++) {
        if (use_sw) keccak_sw_hash(KECCAK_MODE_SHAKE128, in, sz, out, sizeof out);
        else OQS_SHA3_shake128(out, sizeof out, in, sz);
    }
    return (now_s() - t) * 1e6 / n;
}

/* returns 0 on success; res[] gets us/op for the NOPS operations */
static int bench_algs(double res[NOPS], int n) {
    OQS_KEM *k = OQS_KEM_new("ML-KEM-768");
    OQS_SIG *s = OQS_SIG_new("ML-DSA-65");
    if (!k || !s) { printf("ML-KEM-768 / ML-DSA-65 not enabled in this liboqs build\n"); return -1; }
    uint8_t *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key),
            *ct = malloc(k->length_ciphertext), *ss1 = malloc(k->length_shared_secret),
            *ss2 = malloc(k->length_shared_secret);
    uint8_t *spk = malloc(s->length_public_key), *ssk = malloc(s->length_secret_key),
            *sig = malloc(s->length_signature);
    uint8_t msg[100]; for (int i = 0; i < 100; i++) msg[i] = (uint8_t)(i * 7);
    size_t sl = 0;
    double t[NOPS] = {0};
    int bad = 0;

    OQS_randombytes_custom_algorithm(det_rng);
    for (int i = 0; i < n; i++) {
        double a;
        reseed(); a = now_s(); bad |= OQS_KEM_keypair(k, pk, sk);                 t[0] += now_s() - a;
        reseed(); a = now_s(); bad |= OQS_KEM_encaps(k, ct, ss1, pk);             t[1] += now_s() - a;
        reseed(); a = now_s(); bad |= OQS_KEM_decaps(k, ss2, ct, sk);             t[2] += now_s() - a;
        bad |= memcmp(ss1, ss2, k->length_shared_secret) != 0;
        reseed(); a = now_s(); bad |= OQS_SIG_keypair(s, spk, ssk);               t[3] += now_s() - a;
        reseed(); a = now_s(); bad |= OQS_SIG_sign(s, sig, &sl, msg, sizeof msg, ssk); t[4] += now_s() - a;
        reseed(); a = now_s(); bad |= OQS_SIG_verify(s, msg, sizeof msg, sig, sl, spk); t[5] += now_s() - a;
    }
    for (int i = 0; i < NOPS; i++) res[i] = t[i] * 1e6 / n;
    free(pk); free(sk); free(ct); free(ss1); free(ss2); free(spk); free(ssk); free(sig);
    OQS_KEM_free(k); OQS_SIG_free(s);
    if (bad) printf("  operation or round trip FAILED\n");
    return bad ? -1 : 0;
}

/* Part 3: put the CPU time freed by the FPGA to use. Two independent messages A and B.
 *   software    both hashed by liboqs on the CPU, one after the other
 *   fpga+sw     A on the FPGA (blocking), then B in software, one after the other
 *   overlapped  A submitted to the FPGA, B hashed in software meanwhile, then A collected
 * Must run before oqs_sha3_hw_install(): liboqs is still on its default (software) SHA-3. */
#define NOV 3
static const size_t OV_SIZES[NOV] = {1024, 16384, 65536};
static int overlap_bench(double sw[NOV], double seq[NOV], double ovl[NOV], const uint8_t *a, const uint8_t *b) {
    if (hal_keccak_init(KECCAK_BACKEND_HW) != KECCAK_BACKEND_HW) return -1;
    for (int i = 0; i < NOV; i++) {
        size_t sz = OV_SIZES[i];
        int n = 20000000 / (int)(sz * 8 + 20000); if (n < 30) n = 30;
        uint8_t oa[32], ob[32], ra[32], rb[32];
        OQS_SHA3_sha3_256(ra, a, sz); OQS_SHA3_sha3_256(rb, b, sz);

        double t = now_s();
        for (int k = 0; k < n; k++) { OQS_SHA3_sha3_256(oa, a, sz); OQS_SHA3_sha3_256(ob, b, sz); }
        sw[i] = (now_s() - t) * 1e6 / n;

        t = now_s();
        for (int k = 0; k < n; k++) { hal_keccak_hash(KECCAK_MODE_SHA3_256, a, sz, oa, 32); OQS_SHA3_sha3_256(ob, b, sz); }
        seq[i] = (now_s() - t) * 1e6 / n;
        if (memcmp(oa, ra, 32) || memcmp(ob, rb, 32)) { printf("  overlap bench: sequential result WRONG\n"); return -1; }

        hal_keccak_job j;
        t = now_s();
        for (int k = 0; k < n; k++) {
            hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, a, sz, oa, 32);
            OQS_SHA3_sha3_256(ob, b, sz);
            hal_keccak_wait(&j);
        }
        ovl[i] = (now_s() - t) * 1e6 / n;
        if (memcmp(oa, ra, 32) || memcmp(ob, rb, 32)) { printf("  overlap bench: overlapped result WRONG\n"); return -1; }
    }
    return 0;
}

int main(int argc, char **argv) {
    int base = argc > 1 ? atoi(argv[1]) : 5;       /* scale factor for iteration counts */
    int alg_n = argc > 1 ? atoi(argv[1]) * 10 : 50;
    uint8_t *in = malloc(65536);
    for (size_t i = 0; i < 65536; i++) in[i] = (uint8_t)(i * 31 + 7);

    double a256[NSZ], aS[NSZ], sw256[NSZ], swS[NSZ], b256[NSZ], bS[NSZ], aalg[NOPS], balg[NOPS];

    printf("[A] liboqs default SHA-3 (software, generic build)\n");
    for (int i = 0; i < NSZ; i++) {
        int n = iters_for(SIZES[i], base);
        bench_sha3_256(in, SIZES[i], 5, 0); bench_shake128(in, SIZES[i], 5, 0);     /* warm-up */
        a256[i]  = bench_sha3_256(in, SIZES[i], n, 0);
        aS[i]    = bench_shake128(in, SIZES[i], n, 0);
        sw256[i] = bench_sha3_256(in, SIZES[i], n, 1);
        swS[i]   = bench_shake128(in, SIZES[i], n, 1);
    }
    int arc = bench_algs(aalg, alg_n);

    uint8_t *in2 = malloc(65536);
    for (size_t i = 0; i < 65536; i++) in2[i] = (uint8_t)(i * 17 + 3);
    double ov_sw[NOV], ov_seq[NOV], ov_ovl[NOV];
    int orc = overlap_bench(ov_sw, ov_seq, ov_ovl, in, in2);

    keccak_backend_t be = oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
    printf("[B] liboqs via Keccak HAL, backend=%s\n", be == KECCAK_BACKEND_HW ? "FPGA" : "software");
    if (be != KECCAK_BACKEND_HW) { printf("FPGA not available - results would not be hardware numbers.\n"); return 1; }
    hal_keccak_reset_stats();
    for (int i = 0; i < NSZ; i++) {
        int n = iters_for(SIZES[i], base);
        bench_sha3_256(in, SIZES[i], 5, 0); bench_shake128(in, SIZES[i], 5, 0);
        b256[i] = bench_sha3_256(in, SIZES[i], n, 0);
        bS[i]   = bench_shake128(in, SIZES[i], n, 0);
    }
    int brc = bench_algs(balg, alg_n);
    hal_keccak_stats st;
    hal_keccak_get_stats(&st);

    printf("\n==== raw hashing, us/op (lower is better) ====\n");
    printf("  %-22s %-9s %-11s %-11s %-9s\n", "function / bytes", "liboqs", "keccak_sw", "FPGA", "FPGA vs liboqs");
    for (int i = 0; i < NSZ; i++)
        printf("  SHA3-256   %-10zu %9.1f %11.1f %11.1f %9.2fx\n", SIZES[i], a256[i], sw256[i], b256[i], a256[i] / b256[i]);
    for (int i = 0; i < NSZ; i++)
        printf("  SHAKE128   %-10zu %9.1f %11.1f %11.1f %9.2fx   (168 B out)\n", SIZES[i], aS[i], swS[i], bS[i], aS[i] / bS[i]);

    if (!arc && !brc) {
        printf("\n==== ML-KEM-768 / ML-DSA-65, us/op (%d iterations) ====\n", alg_n);
        printf("  %-20s %-12s %-12s %-9s\n", "operation", "liboqs", "FPGA", "FPGA vs liboqs");
        for (int i = 0; i < NOPS; i++)
            printf("  %-20s %12.1f %12.1f %9.2fx\n", OPNAME[i], aalg[i], balg[i], aalg[i] / balg[i]);
    }
    if (!orc) {
        printf("\n==== two independent SHA3-256 hashes A and B, us per pair (lower is better) ====\n");
        printf("  %-10s %-18s %-22s %-18s %-10s\n", "bytes each", "both in software", "A on FPGA, then B sw", "A on FPGA || B sw", "vs software");
        for (int i = 0; i < NOV; i++)
            printf("  %-10zu %18.1f %22.1f %18.1f %9.2fx\n", OV_SIZES[i], ov_sw[i], ov_seq[i], ov_ovl[i], ov_sw[i] / ov_ovl[i]);
    } else printf("\n(overlap benchmark skipped: FPGA unavailable or a result was wrong)\n");
    printf("\nHAL stats: hw_calls=%lu hw_fail=%lu sw_calls=%lu\n", st.hw_calls, st.hw_fail, st.sw_calls);
    printf("(ratio > 1 means the FPGA is faster; < 1 means liboqs software is faster)\n");
    hal_keccak_shutdown();
    return 0;
}
