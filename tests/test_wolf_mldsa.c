/*
 * test_wolf_mldsa.c — the device's ML-DSA-65 through the real crypto_api.h entry points
 * (sig_keygen / sign / verify in Crypto/src/crypto_api_wolf.c, device wolfcrypt_min config), against
 * liboqs (the gateway's library). FIPS 204 pure ML-DSA, empty context.
 *
 *   lengths      pk 1952, sk 4032, signature 3309
 *   d. wolf sign() -> liboqs verify         (message lengths 0, 32, 96, 1000; 20 key pairs from sig_keygen)
 *   e. liboqs sign -> wolf verify()
 *   g. a liboqs-generated secret key used by the wolf sign() (how the device uses ca_tool's key files)
 *   f. negatives: tampered message / signature / wrong key / short signature rejected by BOTH libraries
 *   resources    peak stack and heap of sig_keygen, sign, verify (painted stack, malloc wrapper)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ucontext.h>
#include <malloc.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"

#define RUNS 20
static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)
static void note(int c, const char *what, int run, size_t ml) { if (!c) { printf("  FAIL: %s (run %d, msg %zu B)\n", what, run, ml); fails++; } }

static size_t heap_now, heap_peak;
void *__real_malloc(size_t n);
void  __real_free(void *p);
void *__wrap_malloc(size_t n) { void *p = __real_malloc(n); if (p) { heap_now += malloc_usable_size(p); if (heap_now > heap_peak) heap_peak = heap_now; } return p; }
void __wrap_free(void *p) { if (p) heap_now -= malloc_usable_size(p); __real_free(p); }

#define STACK_SZ (512 * 1024)
static ucontext_t uc_main, uc_fn;
static void (*uc_target)(void);
static void uc_tramp(void) { uc_target(); }
static size_t measure(void (*fn)(void), size_t *heap_out)
{
    void *stk = NULL;
    if (posix_memalign(&stk, 4096, STACK_SZ)) return 0;
    memset(stk, 0xA5, STACK_SZ);
    getcontext(&uc_fn);
    uc_fn.uc_stack.ss_sp = stk; uc_fn.uc_stack.ss_size = STACK_SZ; uc_fn.uc_link = &uc_main;
    uc_target = fn;
    makecontext(&uc_fn, uc_tramp, 0);
    heap_peak = heap_now; size_t base = heap_now;
    swapcontext(&uc_main, &uc_fn);
    if (heap_out) *heap_out = heap_peak - base;
    size_t untouched = 0;
    while (untouched < STACK_SZ && ((uint8_t *)stk)[untouched] == 0xA5) untouched++;
    free(stk);
    return STACK_SZ - untouched;
}

static session_ctx_t g_ctx;
static uint8_t g_pk[DILITHIUM_PK_SIZE], g_sk[DILITHIUM_SK_SIZE], g_sig[DILITHIUM_SIG_SIZE], g_msg[1000];
static size_t g_siglen, g_msglen;
static int g_rc;
static void run_noop(void) {}
static void run_keygen(void) { g_rc = sig_keygen(&g_ctx, g_pk, g_sk); }
static void run_sign(void)   { g_siglen = sizeof g_sig; g_rc = sign(&g_ctx, g_msg, g_msglen, g_sk, g_sig, &g_siglen); }
static void run_verify(void) { g_rc = verify(&g_ctx, g_msg, g_msglen, g_pk, g_sig, g_siglen); }

int main(void)
{
    uint8_t sid[16] = {9};
    OQS_SIG *oqs = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!oqs) { puts("FAIL: liboqs ML-DSA-65"); return 2; }
    memset(&g_ctx, 0, sizeof g_ctx);
    session_init(&g_ctx, KEM_CLASSICAL, SIG_PQ, sid);

    puts("== lengths");
    CHECK("DILITHIUM_PK_SIZE == 1952 == liboqs", DILITHIUM_PK_SIZE == 1952 && oqs->length_public_key == 1952);
    CHECK("DILITHIUM_SK_SIZE == 4032 == liboqs", DILITHIUM_SK_SIZE == 4032 && oqs->length_secret_key == 4032);
    CHECK("DILITHIUM_SIG_SIZE == 3309 == liboqs == wolfCrypt", DILITHIUM_SIG_SIZE == 3309 && oqs->length_signature == 3309 && WC_MLDSA_65_SIG_SIZE == 3309);

    const size_t lens[4] = { 0, 32, 96, 1000 };
    static uint8_t sig[DILITHIUM_SIG_SIZE], bad[DILITHIUM_SIG_SIZE], msg[1000], bmsg[1000], pk[DILITHIUM_PK_SIZE], sk[DILITHIUM_SK_SIZE], pk2[DILITHIUM_PK_SIZE], sk2[DILITHIUM_SK_SIZE];
    size_t sl;
    int f0;

    puts("== d. wolf sign() -> liboqs verify (keys from the device's sig_keygen)");
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        note(sig_keygen(&g_ctx, pk, sk) == CRYPTO_OK, "sig_keygen", i, 0);
        for (int li = 0; li < 4; li++) {
            size_t ml = lens[li];
            for (size_t k = 0; k < ml; k++) msg[k] = (uint8_t)(i * 31 + k);
            sl = sizeof sig;
            note(sign(&g_ctx, msg, ml, sk, sig, &sl) == CRYPTO_OK, "wolf sign", i, ml);
            note(sl == 3309, "signature length 3309", i, ml);
            note(OQS_SIG_verify(oqs, msg, ml, sig, sl, pk) == OQS_SUCCESS, "liboqs verifies the wolf signature", i, ml);
            note(verify(&g_ctx, msg, ml, pk, sig, sl) == CRYPTO_OK, "wolf verify() accepts its own signature", i, ml);
        }
    }
    CHECK("20 key pairs x 4 message lengths", fails == f0);

    puts("== e. liboqs sign -> wolf verify()");
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        note(OQS_SIG_keypair(oqs, pk, sk) == OQS_SUCCESS, "liboqs keygen", i, 0);
        for (int li = 0; li < 4; li++) {
            size_t ml = lens[li];
            for (size_t k = 0; k < ml; k++) msg[k] = (uint8_t)(i * 17 + k);
            sl = 0;
            note(OQS_SIG_sign(oqs, sig, &sl, msg, ml, sk) == OQS_SUCCESS, "liboqs sign", i, ml);
            note(verify(&g_ctx, msg, ml, pk, sig, sl) == CRYPTO_OK, "wolf verify() accepts the liboqs signature", i, ml);
        }
    }
    CHECK("20 key pairs x 4 message lengths", fails == f0);

    puts("== g. liboqs-generated secret key used by the wolf sign() (ca_tool key files)");
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        note(OQS_SIG_keypair(oqs, pk, sk) == OQS_SUCCESS, "liboqs keygen", i, 0);
        for (int li = 0; li < 4; li++) {
            size_t ml = lens[li];
            for (size_t k = 0; k < ml; k++) msg[k] = (uint8_t)(i * 13 + k);
            sl = sizeof sig;
            note(sign(&g_ctx, msg, ml, sk, sig, &sl) == CRYPTO_OK, "wolf sign with a liboqs sk", i, ml);
            note(OQS_SIG_verify(oqs, msg, ml, sig, sl, pk) == OQS_SUCCESS, "liboqs verifies it", i, ml);
        }
    }
    CHECK("20 liboqs key pairs x 4 message lengths", fails == f0);

    puts("== f. negatives (both libraries must reject)");
    f0 = fails;
    for (int i = 0; i < RUNS; i++) {
        note(sig_keygen(&g_ctx, pk, sk) == CRYPTO_OK, "sig_keygen", i, 0);
        note(sig_keygen(&g_ctx, pk2, sk2) == CRYPTO_OK, "sig_keygen (second key)", i, 0);
        for (int li = 1; li < 4; li++) {
            size_t ml = lens[li];
            for (size_t k = 0; k < ml; k++) msg[k] = (uint8_t)(i * 7 + k);
            sl = sizeof sig;
            note(sign(&g_ctx, msg, ml, sk, sig, &sl) == CRYPTO_OK, "wolf sign", i, ml);
            note(verify(&g_ctx, msg, ml, pk, sig, sl) == CRYPTO_OK && OQS_SIG_verify(oqs, msg, ml, sig, sl, pk) == OQS_SUCCESS, "control: untampered verifies in both", i, ml);

            memcpy(bmsg, msg, ml); bmsg[(i * 5) % ml] ^= 1;
            note(verify(&g_ctx, bmsg, ml, pk, sig, sl) == CRYPTO_ERR_AUTH, "wolf rejects the tampered message", i, ml);
            note(OQS_SIG_verify(oqs, bmsg, ml, sig, sl, pk) != OQS_SUCCESS, "liboqs rejects the tampered message", i, ml);

            memcpy(bad, sig, sl); bad[(i * 211 + li * 997) % sl] ^= 0x01;
            note(verify(&g_ctx, msg, ml, pk, bad, sl) == CRYPTO_ERR_AUTH, "wolf rejects the tampered signature", i, ml);
            note(OQS_SIG_verify(oqs, msg, ml, bad, sl, pk) != OQS_SUCCESS, "liboqs rejects the tampered signature", i, ml);

            note(verify(&g_ctx, msg, ml, pk2, sig, sl) == CRYPTO_ERR_AUTH, "wolf rejects a signature under the wrong key", i, ml);
            note(OQS_SIG_verify(oqs, msg, ml, sig, sl, pk2) != OQS_SUCCESS, "liboqs rejects a signature under the wrong key", i, ml);

            note(verify(&g_ctx, msg, ml, pk, sig, sl - 1) == CRYPTO_ERR_AUTH, "wolf rejects a signature one byte short", i, ml);
            note(verify(&g_ctx, msg, ml, pk, sig, 0) == CRYPTO_ERR_AUTH, "wolf rejects an empty signature", i, ml);
        }
    }
    CHECK("tampered message / signature, wrong key, short signature: all rejected", fails == f0);
    CHECK("sign NULL sk -> INVALID", ({ size_t l = sizeof sig; sign(&g_ctx, msg, 32, NULL, sig, &l) == CRYPTO_ERR_INVALID; }));
    CHECK("verify NULL pk -> INVALID", verify(&g_ctx, msg, 32, NULL, sig, 3309) == CRYPTO_ERR_INVALID);

    puts("== resources (x86-64, this build's optimisation level; the board will differ)");
    session_init(&g_ctx, KEM_CLASSICAL, SIG_PQ, sid);
    size_t h0, hk = 0, hs = 0, hv = 0;
    size_t s0 = measure(run_noop, &h0);
    size_t sk_st = measure(run_keygen, &hk);   CHECK("sig_keygen (measured) ok", g_rc == CRYPTO_OK);
    g_msglen = 96; memset(g_msg, 0x42, g_msglen);   /* a CertVerify-sized message */
    size_t ss_st = measure(run_sign, &hs);     CHECK("sign (measured) ok", g_rc == CRYPTO_OK);
    size_t sv_st = measure(run_verify, &hv);   CHECK("verify (measured) ok", g_rc == CRYPTO_OK);
    printf("  RESOURCES baseline            : %zu B stack\n", s0);
    printf("  RESOURCES sig_keygen (ML-DSA-65) : peak stack %zu B, peak heap %zu B\n", sk_st, hk);
    printf("  RESOURCES sign       (ML-DSA-65) : peak stack %zu B, peak heap %zu B\n", ss_st, hs);
    printf("  RESOURCES verify     (ML-DSA-65) : peak stack %zu B, peak heap %zu B\n", sv_st, hv);
    printf("  RESOURCES sizeof(wc_MlDsaKey) = %zu B (on the stack in trust_backend_wolfssl.c)\n", sizeof(wc_MlDsaKey));

    OQS_SIG_free(oqs);
    puts(fails ? "WOLF ML-DSA FAILED" : "WOLF ML-DSA PASSED");
    return fails ? 1 : 0;
}
