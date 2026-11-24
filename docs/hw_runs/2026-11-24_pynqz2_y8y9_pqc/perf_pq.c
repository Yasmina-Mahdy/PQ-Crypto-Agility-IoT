/*
 * perf_pq.c -- run ONE ML-KEM-768 / ML-DSA-65 operation in a loop, for `perf record` and for per-operation latency with spread.
 * Run script of docs/hw_runs/2026-11-24_kr260_pqc (not part of the library or the HAL; links them unchanged).
 *
 *   perf_pq OP N ROUTING
 *     OP      kem_keygen | kem_encaps | kem_decaps | sig_keygen | sig_sign | sig_verify
 *     N       timed iterations (after 20 uncounted warm-up calls)
 *     ROUTING native  liboqs' own SHA-3 (no callbacks installed)
 *             hal     oqs_sha3_hw_install(KECCAK_BACKEND_AUTO): liboqs SHA-3 -> hal_keccak, which follows KECCAK_BACKEND,
 *                     KECCAK_MIN_HW_BYTES and the board preset (PQ_BOARD) exactly as the gateway does
 *
 * Output (stdout, one line): op, routing, n, median/p10/p90/min/max latency in us, and with ROUTING=hal the hal_keccak call
 * counts per operation (hw_calls, sw_calls, hw_fail, hw_busy over the timed loop / N). Every result is checked once before
 * the loop (KEM shared secrets equal; signature verifies, tampered message fails); a wrong result exits 3 and nothing is timed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <oqs/oqs.h>
#include "hal_keccak.h"
#include "oqs_sha3_hw.h"
#ifdef KTIME
/* timed build (-DKTIME, ktime.c, linked with -Wl,--wrap=hal_keccak_*): nanoseconds spent inside the HAL Keccak entry points the liboqs hooks call */
extern unsigned long long kt_ns, kt_calls; extern double kt_pair_ovh_ns(void);
#endif

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static double pct(const double *v, int n, double p) { int i = (int)(p * (n - 1) + 0.5); return v[i < 0 ? 0 : i >= n ? n - 1 : i]; }

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s OP N native|hal\n", argv[0]); return 2; }
    const char *op = argv[1]; int n = atoi(argv[2]); int hal = !strcmp(argv[3], "hal");
    if (n < 1 || (!hal && strcmp(argv[3], "native"))) { fprintf(stderr, "bad arguments\n"); return 2; }
    keccak_backend_t kb = KECCAK_BACKEND_SW;
    if (hal) kb = oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
    OQS_init();
    int is_kem = !strncmp(op, "kem_", 4);
    OQS_KEM *kem = is_kem ? OQS_KEM_new(OQS_KEM_alg_ml_kem_768) : NULL;
    OQS_SIG *sig = is_kem ? NULL : OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if ((is_kem && !kem) || (!is_kem && !sig)) { fprintf(stderr, "algorithm not available\n"); return 2; }
    uint8_t *pk = malloc(is_kem ? kem->length_public_key : sig->length_public_key);
    uint8_t *sk = malloc(is_kem ? kem->length_secret_key : sig->length_secret_key);
    uint8_t *ct = malloc(is_kem ? kem->length_ciphertext : 1), *ss = malloc(64), *ss2 = malloc(64);
    uint8_t *sg = malloc(is_kem ? 1 : sig->length_signature), msg[64]; size_t sl = 0;
    for (int i = 0; i < 64; i++) msg[i] = (uint8_t)(i * 7 + 3);
    int ok;
    if (is_kem) ok = OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS && OQS_KEM_encaps(kem, ct, ss, pk) == OQS_SUCCESS &&
                     OQS_KEM_decaps(kem, ss2, ct, sk) == OQS_SUCCESS && !memcmp(ss, ss2, kem->length_shared_secret);
    else {
        ok = OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS && OQS_SIG_sign(sig, sg, &sl, msg, 64, sk) == OQS_SUCCESS &&
             OQS_SIG_verify(sig, msg, 64, sg, sl, pk) == OQS_SUCCESS;
        if (ok) { msg[0] ^= 1; ok = OQS_SIG_verify(sig, msg, 64, sg, sl, pk) != OQS_SUCCESS; msg[0] ^= 1; }
    }
    if (!ok) { printf("RESULT,%s,%s,WRONG RESULT\n", op, argv[3]); return 3; }
    double *lat = malloc(sizeof(double) * n);
    hal_keccak_stats s0 = {0}, s1 = {0};
    int bad = 0;
    for (int i = -20; i < n; i++) {
        if (i == 0 && hal) hal_keccak_get_stats(&s0);
#ifdef KTIME
        if (i == 0) { kt_ns = 0; kt_calls = 0; }
#endif
        double t0 = now_us(); int r = 0;
        if      (!strcmp(op, "kem_keygen")) r = OQS_KEM_keypair(kem, pk, sk);
        else if (!strcmp(op, "kem_encaps")) r = OQS_KEM_encaps(kem, ct, ss, pk);
        else if (!strcmp(op, "kem_decaps")) r = OQS_KEM_decaps(kem, ss2, ct, sk);
        else if (!strcmp(op, "sig_keygen")) r = OQS_SIG_keypair(sig, pk, sk);
        else if (!strcmp(op, "sig_sign"))   r = OQS_SIG_sign(sig, sg, &sl, msg, 64, sk);
        else if (!strcmp(op, "sig_verify")) r = OQS_SIG_verify(sig, msg, 64, sg, sl, pk);
        else { fprintf(stderr, "unknown op %s\n", op); return 2; }
        double t1 = now_us();
        if (r != OQS_SUCCESS) bad++;
        if (i >= 0) lat[i] = t1 - t0;
    }
    if (hal) hal_keccak_get_stats(&s1);
    /* the keygen loops overwrite pk/sk: re-check the round trip at the end so a wrong result after the loop is also caught */
    if (is_kem) ok = OQS_KEM_encaps(kem, ct, ss, pk) == OQS_SUCCESS && OQS_KEM_decaps(kem, ss2, ct, sk) == OQS_SUCCESS && !memcmp(ss, ss2, kem->length_shared_secret);
    else ok = OQS_SIG_sign(sig, sg, &sl, msg, 64, sk) == OQS_SUCCESS && OQS_SIG_verify(sig, msg, 64, sg, sl, pk) == OQS_SUCCESS;
    qsort(lat, n, sizeof(double), cmpd);
    printf("RESULT,%s,%s,keccak_backend=%s,n=%d,median_us=%.2f,p10_us=%.2f,p90_us=%.2f,min_us=%.2f,max_us=%.2f,failed_calls=%d,final_check=%s",
           op, argv[3], hal ? (kb == KECCAK_BACKEND_HW ? "fpga" : "hal_sw") : "liboqs_native", n, pct(lat, n, .5), pct(lat, n, .1), pct(lat, n, .9),
           lat[0], lat[n - 1], bad, ok ? "pass" : "FAIL");
    if (hal) printf(",hw_calls_per_op=%.2f,sw_calls_per_op=%.2f,hw_bytes_per_op=%.0f,hw_fail=%lu,hw_busy=%lu",
                    (double)(s1.hw_calls - s0.hw_calls) / n, (double)(s1.sw_calls - s0.sw_calls) / n, (double)(s1.hw_bytes_in - s0.hw_bytes_in) / n,
                    s1.hw_fail - s0.hw_fail, s1.hw_busy - s0.hw_busy);
#ifdef KTIME
    { double ovh = kt_pair_ovh_ns();
      printf(",keccak_timed_calls_per_op=%.2f,keccak_time_raw_us_per_op=%.2f,timer_pair_overhead_ns=%.0f,keccak_time_corrected_us_per_op=%.2f",
             (double)kt_calls / n, kt_ns / 1e3 / n, ovh, (kt_ns - kt_calls * ovh) / 1e3 / n); }
#endif
    printf("\n");
    return (bad || !ok) ? 3 : 0;
}
