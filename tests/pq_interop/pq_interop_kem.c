/*
 * pq_interop_kem.c — ML-KEM-768 interoperability, liboqs <-> wolfCrypt, both directions.
 *   a. wolfCrypt keygen, liboqs encapsulates, wolfCrypt decapsulates: secrets equal
 *   b. liboqs keygen, wolfCrypt encapsulates, liboqs decapsulates: secrets equal
 *   c. flip one ciphertext byte: the decapsulated secret must differ from the real one, in both
 *      libraries (ML-KEM implicit rejection returns a pseudo-random secret, not an error)
 * 20 random runs per test. Test build only: uses the full wolfSSL install (with its RNG), NOT the
 * device's wolfcrypt_min config, so this validates the algorithms and encodings, not that config.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#define RUNS 20
#define PK  1184
#define SK  2400
#define CT  1088
#define SS  32

static int fails;
static void ok(int cond, const char *what, int run)
{
    if (!cond) { printf("  FAIL: %s (run %d)\n", what, run); fails++; }
}

static int wolf_new(MlKemKey *k) { return wc_MlKemKey_Init(k, WC_ML_KEM_768, NULL, INVALID_DEVID); }

int main(void)
{
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem || kem->length_public_key != PK || kem->length_secret_key != SK || kem->length_ciphertext != CT) {
        puts("FAIL: liboqs ML-KEM-768 missing or unexpected sizes"); return 2;
    }
    WC_RNG rng;
    if (wc_InitRng(&rng) != 0) { puts("FAIL: wc_InitRng"); return 2; }

    uint8_t pk[PK], sk[SK], ct[CT], ss1[SS], ss2[SS], ss3[SS], ss4[SS];
    int f0;

    /* a. wolfCrypt generates, liboqs encapsulates, wolfCrypt decapsulates */
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        MlKemKey w;
        ok(wolf_new(&w) == 0, "a: wolf init", i);
        ok(wc_MlKemKey_MakeKey(&w, &rng) == 0, "a: wolf keygen", i);
        ok(wc_MlKemKey_EncodePublicKey(&w, pk, PK) == 0, "a: wolf encode pk", i);
        ok(OQS_KEM_encaps(kem, ct, ss1, pk) == OQS_SUCCESS, "a: liboqs encaps to the wolf pk", i);
        memset(ss2, 0, SS);
        ok(wc_MlKemKey_Decapsulate(&w, ss2, ct, CT) == 0, "a: wolf decaps", i);
        ok(memcmp(ss1, ss2, SS) == 0, "a: shared secrets equal", i);
        wc_MlKemKey_Free(&w);
    }
    printf("  %s a. wolfCrypt keygen -> liboqs encaps -> wolfCrypt decaps (%d runs)\n", fails == f0 ? "PASS" : "FAIL", RUNS);

    /* b. liboqs generates, wolfCrypt encapsulates, liboqs decapsulates */
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        MlKemKey w;
        ok(OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS, "b: liboqs keygen", i);
        ok(wolf_new(&w) == 0, "b: wolf init", i);
        ok(wc_MlKemKey_DecodePublicKey(&w, pk, PK) == 0, "b: wolf decode liboqs pk", i);
        ok(wc_MlKemKey_Encapsulate(&w, ct, ss1, &rng) == 0, "b: wolf encaps", i);
        memset(ss2, 0, SS);
        ok(OQS_KEM_decaps(kem, ss2, ct, sk) == OQS_SUCCESS, "b: liboqs decaps", i);
        ok(memcmp(ss1, ss2, SS) == 0, "b: shared secrets equal", i);
        wc_MlKemKey_Free(&w);
    }
    printf("  %s b. liboqs keygen -> wolfCrypt encaps -> liboqs decaps (%d runs)\n", fails == f0 ? "PASS" : "FAIL", RUNS);

    /* c. tampered ciphertext: each library, on its own key pair, must yield a different secret.
     * One key pair per run is shared by both libraries (liboqs sk imported into wolfCrypt), so the
     * same tampered ct is also decapsulated by both and the two results are compared (info only). */
    f0 = fails;
    int same_reject = 0;
    for (int i = 0; i < RUNS; i++) {
        MlKemKey w;
        ok(OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS, "c: liboqs keygen", i);
        ok(OQS_KEM_encaps(kem, ct, ss1, pk) == OQS_SUCCESS, "c: liboqs encaps", i);
        ok(wolf_new(&w) == 0, "c: wolf init", i);
        ok(wc_MlKemKey_DecodePrivateKey(&w, sk, SK) == 0, "c: wolf import liboqs sk", i);

        /* sanity: the untampered ct gives the same secret in both */
        ok(wc_MlKemKey_Decapsulate(&w, ss2, ct, CT) == 0 && memcmp(ss1, ss2, SS) == 0,
           "c: untampered ct decapsulates equal in wolf", i);

        uint8_t bad[CT];
        memcpy(bad, ct, CT);
        uint8_t r[2];
        wc_RNG_GenerateBlock(&rng, r, 2);
        size_t pos = (i == 0) ? 0 : (i == 1) ? CT - 1 : (((size_t)r[0] << 8) | r[1]) % CT;
        bad[pos] ^= (uint8_t)(1u << (i % 8));

        ok(OQS_KEM_decaps(kem, ss3, bad, sk) == OQS_SUCCESS, "c: liboqs accepts the tampered ct (implicit rejection)", i);
        ok(memcmp(ss3, ss1, SS) != 0, "c: liboqs secret differs from the real one", i);
        ok(wc_MlKemKey_Decapsulate(&w, ss4, bad, CT) == 0, "c: wolf accepts the tampered ct (implicit rejection)", i);
        ok(memcmp(ss4, ss1, SS) != 0, "c: wolf secret differs from the real one", i);
        if (memcmp(ss3, ss4, SS) == 0) same_reject++;
        wc_MlKemKey_Free(&w);
    }
    printf("  %s c. tampered ciphertext gives a different secret in both libraries (%d runs)\n", fails == f0 ? "PASS" : "FAIL", RUNS);
    printf("  info: both libraries returned the SAME implicit-rejection secret in %d of %d runs\n", same_reject, RUNS);

    wc_FreeRng(&rng);
    OQS_KEM_free(kem);
    puts(fails ? "KEM INTEROP FAILED" : "KEM INTEROP PASSED");
    return fails ? 1 : 0;
}
