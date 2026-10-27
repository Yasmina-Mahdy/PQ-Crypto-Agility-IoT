/*
 * pq_interop_dsa.c — ML-DSA-65 interoperability, liboqs <-> wolfCrypt, both directions.
 *   d. wolfCrypt signs, liboqs verifies      e. liboqs signs, wolfCrypt verifies
 *   f. negatives: a tampered message and a tampered signature must be rejected by both libraries
 * Messages of length 0, 32 and 1000; empty context (FIPS 204 "pure" ML-DSA). 20 key pairs per
 * direction. Test build only: full wolfSSL install (with its RNG), not the device config.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#define RUNS 20
#define PK  1952
#define SKL 4032
#define SIGMAX 3309

static int fails;
static void ok(int cond, const char *what, int run, int mlen)
{
    if (!cond) { printf("  FAIL: %s (run %d, msg %d B)\n", what, run, mlen); fails++; }
}

static int wolf_new(wc_MlDsaKey *k)
{
    if (wc_MlDsaKey_Init(k, NULL, INVALID_DEVID) != 0) return -1;
    return wc_MlDsaKey_SetParams(k, WC_ML_DSA_65);
}

/* wolfCrypt verify, empty context: 1 = valid, 0 = rejected (including a decode/size error) */
static int wolf_verify(wc_MlDsaKey *k, const uint8_t *sig, size_t sl, const uint8_t *m, size_t ml)
{
    int res = 0;
    int rc = wc_MlDsaKey_VerifyCtx(k, sig, (word32)sl, NULL, 0, m, (word32)ml, &res);
    return rc == 0 && res == 1;
}

static int oqs_verify(OQS_SIG *s, const uint8_t *m, size_t ml, const uint8_t *sig, size_t sl, const uint8_t *pk)
{
    return OQS_SIG_verify(s, m, ml, sig, sl, pk) == OQS_SUCCESS;
}

int main(void)
{
    OQS_SIG *oqs = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!oqs || oqs->length_public_key != PK || oqs->length_secret_key != SKL || oqs->length_signature != SIGMAX) {
        puts("FAIL: liboqs ML-DSA-65 missing or unexpected sizes"); return 2;
    }
    WC_RNG rng;
    if (wc_InitRng(&rng) != 0) { puts("FAIL: wc_InitRng"); return 2; }

    static uint8_t pk[PK], sk[SKL], sig[SIGMAX], bad_sig[SIGMAX], msg[1000], bad_msg[1000];
    const size_t lens[3] = { 0, 32, 1000 };
    int f0;

    /* d. wolfCrypt signs, liboqs verifies */
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        wc_MlDsaKey w;
        ok(wolf_new(&w) == 0, "d: wolf init", i, 0);
        ok(wc_MlDsaKey_MakeKey(&w, &rng) == 0, "d: wolf keygen", i, 0);
        word32 pl = PK;
        ok(wc_MlDsaKey_ExportPubRaw(&w, pk, &pl) == 0 && pl == PK, "d: wolf export pk", i, 0);
        for (int li = 0; li < 3; li++) {
            size_t ml = lens[li];
            wc_RNG_GenerateBlock(&rng, msg, (word32)sizeof(msg));
            word32 sl = SIGMAX;
            ok(wc_MlDsaKey_SignCtx(&w, NULL, 0, sig, &sl, msg, (word32)ml, &rng) == 0, "d: wolf sign", i, (int)ml);
            ok(sl == SIGMAX, "d: wolf signature length is 3309", i, (int)ml);
            ok(oqs_verify(oqs, msg, ml, sig, sl, pk), "d: liboqs verifies the wolf signature", i, (int)ml);
        }
        wc_MlDsaKey_Free(&w);
    }
    printf("  %s d. wolfCrypt signs -> liboqs verifies (%d key pairs x 3 message lengths)\n", fails == f0 ? "PASS" : "FAIL", RUNS);

    /* e. liboqs signs, wolfCrypt verifies */
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        wc_MlDsaKey w;
        ok(OQS_SIG_keypair(oqs, pk, sk) == OQS_SUCCESS, "e: liboqs keygen", i, 0);
        ok(wolf_new(&w) == 0, "e: wolf init", i, 0);
        ok(wc_MlDsaKey_ImportPubRaw(&w, pk, PK) == 0, "e: wolf import liboqs pk", i, 0);
        for (int li = 0; li < 3; li++) {
            size_t ml = lens[li], sl = 0;
            wc_RNG_GenerateBlock(&rng, msg, (word32)sizeof(msg));
            ok(OQS_SIG_sign(oqs, sig, &sl, msg, ml, sk) == OQS_SUCCESS, "e: liboqs sign", i, (int)ml);
            ok(wolf_verify(&w, sig, sl, msg, ml), "e: wolf verifies the liboqs signature", i, (int)ml);
        }
        wc_MlDsaKey_Free(&w);
    }
    printf("  %s e. liboqs signs -> wolfCrypt verifies (%d key pairs x 3 message lengths)\n", fails == f0 ? "PASS" : "FAIL", RUNS);

    /* f. negatives, one key pair per run, signed by wolf and by liboqs, checked by BOTH libraries */
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        wc_MlDsaKey w;
        ok(wolf_new(&w) == 0, "f: wolf init", i, 0);
        ok(wc_MlDsaKey_MakeKey(&w, &rng) == 0, "f: wolf keygen", i, 0);
        word32 pl = PK;
        ok(wc_MlDsaKey_ExportPubRaw(&w, pk, &pl) == 0, "f: wolf export pk", i, 0);
        /* wolf's own key signs; liboqs's own key (separate pair) signs; both are verified by both
         * libraries using the matching public key */
        uint8_t opk[PK], osk[SKL];
        ok(OQS_SIG_keypair(oqs, opk, osk) == OQS_SUCCESS, "f: liboqs keygen", i, 0);
        wc_MlDsaKey wo;
        ok(wolf_new(&wo) == 0 && wc_MlDsaKey_ImportPubRaw(&wo, opk, PK) == 0, "f: wolf import liboqs pk", i, 0);

        for (int li = 1; li < 3; li++) {           /* the empty message has nothing to tamper with */
            size_t ml = lens[li];
            wc_RNG_GenerateBlock(&rng, msg, (word32)sizeof(msg));
            uint8_t r[4];
            wc_RNG_GenerateBlock(&rng, r, 4);
            size_t mpos = (((size_t)r[0] << 8) | r[1]) % ml;

            for (int who = 0; who < 2; who++) {    /* 0: wolf signed, 1: liboqs signed */
                size_t sl = SIGMAX;
                const uint8_t *vpk = who ? opk : pk;
                wc_MlDsaKey *vk = who ? &wo : &w;
                if (who) { ok(OQS_SIG_sign(oqs, sig, &sl, msg, ml, osk) == OQS_SUCCESS, "f: liboqs sign", i, (int)ml); }
                else { word32 s2 = SIGMAX; ok(wc_MlDsaKey_SignCtx(&w, NULL, 0, sig, &s2, msg, (word32)ml, &rng) == 0, "f: wolf sign", i, (int)ml); sl = s2; }

                /* control: untampered verifies in both */
                ok(oqs_verify(oqs, msg, ml, sig, sl, vpk) && wolf_verify(vk, sig, sl, msg, ml), "f: untampered control verifies in both", i, (int)ml);

                memcpy(bad_msg, msg, ml);
                bad_msg[mpos] ^= 0x01;
                ok(!oqs_verify(oqs, bad_msg, ml, sig, sl, vpk), "f: liboqs rejects the tampered message", i, (int)ml);
                ok(!wolf_verify(vk, sig, sl, bad_msg, ml), "f: wolf rejects the tampered message", i, (int)ml);

                memcpy(bad_sig, sig, sl);
                size_t spos = (((size_t)r[2] << 8) | r[3]) % sl;
                bad_sig[spos] ^= 0x01;
                ok(!oqs_verify(oqs, msg, ml, bad_sig, sl, vpk), "f: liboqs rejects the tampered signature", i, (int)ml);
                ok(!wolf_verify(vk, bad_sig, sl, msg, ml), "f: wolf rejects the tampered signature", i, (int)ml);
            }
        }
        /* the empty message: tampered signature must still be rejected */
        {
            size_t sl = SIGMAX; word32 s2 = SIGMAX;
            ok(wc_MlDsaKey_SignCtx(&w, NULL, 0, sig, &s2, msg, 0, &rng) == 0, "f: wolf sign (empty)", i, 0);
            sl = s2;
            memcpy(bad_sig, sig, sl);
            bad_sig[i % sl] ^= 0x80;
            ok(!oqs_verify(oqs, msg, 0, bad_sig, sl, pk), "f: liboqs rejects the tampered signature (empty msg)", i, 0);
            ok(!wolf_verify(&w, bad_sig, sl, msg, 0), "f: wolf rejects the tampered signature (empty msg)", i, 0);
        }
        wc_MlDsaKey_Free(&w);
        wc_MlDsaKey_Free(&wo);
    }
    printf("  %s f. tampered message / signature rejected by both libraries (%d key pairs)\n", fails == f0 ? "PASS" : "FAIL", RUNS);

    wc_FreeRng(&rng);
    OQS_SIG_free(oqs);
    puts(fails ? "DSA INTEROP FAILED" : "DSA INTEROP PASSED");
    return fails ? 1 : 0;
}
