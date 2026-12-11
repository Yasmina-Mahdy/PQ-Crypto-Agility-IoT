/*
 * test_oqs_mlkem.c - checks that the ARMv7 liboqs build can run an ML-KEM-768 key exchange, and times it.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
int main(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) { puts("ML-KEM-768 not enabled"); return 1; }
    uint8_t pk[OQS_KEM_ml_kem_768_length_public_key], sk[OQS_KEM_ml_kem_768_length_secret_key];
    uint8_t ct[OQS_KEM_ml_kem_768_length_ciphertext], ss1[32], ss2[32];
    const int N = 20; double tk = 0, te = 0, td = 0; int ok = 1;
    for (int i = 0; i < N; i++) {
        double a = now(); ok &= OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS;
        double b = now(); ok &= OQS_KEM_encaps(kem, ct, ss1, pk) == OQS_SUCCESS;
        double c = now(); ok &= OQS_KEM_decaps(kem, ss2, ct, sk) == OQS_SUCCESS;
        double d = now(); ok &= !memcmp(ss1, ss2, 32);
        tk += b - a; te += c - b; td += d - c;
    }
    printf("liboqs %s ML-KEM-768 round trip: %s | keygen %.2f ms, encaps %.2f ms, decaps %.2f ms (avg of %d)\n",
           OQS_version(), ok ? "PASS" : "FAIL", tk / N, te / N, td / N, N);
    /* ML-DSA present? */
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    printf("ML-DSA-65 enabled: %s\n", sig ? "yes" : "NO"); if (sig) OQS_SIG_free(sig);
    OQS_KEM_free(kem);
    return ok && sig ? 0 : 1;
}
