/*
 * test_wolf_mlkem.c — the device's ML-KEM-768 through the real crypto_api.h entry points
 * (Crypto/src/crypto_api_wolf.c built with the DEVICE wolfcrypt_min config + DEVICE_PQ_KEM),
 * with liboqs as the encapsulating side (the gateway's library).
 *
 *   lengths           KYBER768_* constants vs liboqs vs wolfCrypt
 *   interop           kem_keypair -> liboqs encaps -> kem_decapsulate, 20 runs, secrets equal
 *   negatives         tampered ciphertext (implicit rejection), NULL arguments, KEM_PQ encapsulate
 *                     refused on the device, key pairs differ between runs
 *   classical         the X25519 path still round-trips through the same entry points
 *   resources         peak stack (painted-stack thread) and peak heap of kem_keypair / kem_decapsulate
 *
 * The crypto_api.h entry points carry no lengths (they are fixed by the mode), so "wrong length" is
 * not testable there; the kdf_derive length limits are covered by test_kdf_kat_pq.c.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ucontext.h>
#include <malloc.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"

#define RUNS 20
static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)

/* ---- heap accounting: every malloc/free in the process is wrapped (-Wl,--wrap=...) ---- */
static size_t heap_now, heap_peak;
void *__real_malloc(size_t n);
void  __real_free(void *p);
void *__wrap_malloc(size_t n)
{
    void *p = __real_malloc(n);
    if (p) { heap_now += malloc_usable_size(p); if (heap_now > heap_peak) heap_peak = heap_now; }
    return p;
}
void __wrap_free(void *p)
{
    if (p) heap_now -= malloc_usable_size(p);
    __real_free(p);
}

/* ---- peak stack: run a function on a painted stack (makecontext) and find how much was touched ---- */
#define STACK_SZ (512 * 1024)
static ucontext_t uc_main, uc_fn;
static void (*uc_target)(void *);
static void *uc_arg;
static void uc_tramp(void) { uc_target(uc_arg); }
static size_t measure_stack(void (*fn)(void *), void *arg, size_t *heap_out)
{
    void *stk = NULL;
    if (posix_memalign(&stk, 4096, STACK_SZ)) return 0;
    memset(stk, 0xA5, STACK_SZ);
    getcontext(&uc_fn);
    uc_fn.uc_stack.ss_sp = stk;
    uc_fn.uc_stack.ss_size = STACK_SZ;
    uc_fn.uc_link = &uc_main;
    uc_target = fn; uc_arg = arg;
    makecontext(&uc_fn, uc_tramp, 0);
    heap_peak = heap_now;
    size_t base = heap_now;
    swapcontext(&uc_main, &uc_fn);
    if (heap_out) *heap_out = heap_peak - base;
    size_t untouched = 0;
    while (untouched < STACK_SZ && ((uint8_t *)stk)[untouched] == 0xA5) untouched++;
    free(stk);
    return STACK_SZ - untouched;
}

static session_ctx_t g_ctx;
static uint8_t g_pk[KYBER768_PK_SIZE], g_sk[KYBER768_SK_SIZE], g_ct[KYBER768_CT_SIZE], g_ss[KYBER768_SHARED_SIZE];
static int g_rc;
static void run_keypair(void *a) { (void)a; g_rc = kem_keypair(&g_ctx, g_pk, g_sk); }
static void run_decaps(void *a)  { (void)a; g_rc = kem_decapsulate(&g_ctx, g_ct, g_sk, g_ss); }
static void run_noop(void *a)    { (void)a; }

int main(void)
{
    uint8_t sid[16] = {7};              /* session_id is 16 bytes (STUB_SESSION_ID_SIZE) */
    OQS_KEM *oqs = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!oqs) { puts("FAIL: liboqs ML-KEM-768"); return 2; }

    puts("== lengths");
    CHECK("KYBER768_PK_SIZE == 1184 == liboqs == wolfCrypt",
          KYBER768_PK_SIZE == 1184 && oqs->length_public_key == 1184 && WC_ML_KEM_768_PUBLIC_KEY_SIZE == 1184);
    CHECK("KYBER768_SK_SIZE == 2400 == liboqs == wolfCrypt",
          KYBER768_SK_SIZE == 2400 && oqs->length_secret_key == 2400 && WC_ML_KEM_768_PRIVATE_KEY_SIZE == 2400);
    CHECK("KYBER768_CT_SIZE == 1088 == liboqs == wolfCrypt",
          KYBER768_CT_SIZE == 1088 && oqs->length_ciphertext == 1088 && WC_ML_KEM_768_CIPHER_TEXT_SIZE == 1088);
    CHECK("KYBER768_SHARED_SIZE == 32 == liboqs", KYBER768_SHARED_SIZE == 32 && oqs->length_shared_secret == 32);

    puts("== interop through the real entry points (kem_keypair, kem_decapsulate; liboqs encapsulates)");
    memset(&g_ctx, 0, sizeof g_ctx);
    session_init(&g_ctx, KEM_PQ, SIG_CLASSICAL, sid);
    int bad_rc = 0, bad_eq = 0, bad_tamper = 0, bad_tamper_rc = 0, dup_pk = 0;
    static uint8_t prev_pk[KYBER768_PK_SIZE], ss_o[32], ss_d[32], bad[KYBER768_CT_SIZE];
    for (int i = 0; i < RUNS; i++) {
        if (kem_keypair(&g_ctx, g_pk, g_sk) != CRYPTO_OK) { bad_rc++; continue; }
        if (i && !memcmp(prev_pk, g_pk, sizeof g_pk)) dup_pk++;
        memcpy(prev_pk, g_pk, sizeof g_pk);
        if (OQS_KEM_encaps(oqs, g_ct, ss_o, g_pk) != OQS_SUCCESS) { bad_rc++; continue; }
        if (kem_decapsulate(&g_ctx, g_ct, g_sk, ss_d) != CRYPTO_OK) { bad_rc++; continue; }
        if (memcmp(ss_o, ss_d, 32) != 0) bad_eq++;

        memcpy(bad, g_ct, sizeof bad);
        bad[(i * 97) % KYBER768_CT_SIZE] ^= (uint8_t)(1u << (i % 8));
        uint8_t ss_t[32];
        int rc = kem_decapsulate(&g_ctx, bad, g_sk, ss_t);
        if (rc != CRYPTO_OK) bad_tamper_rc++;                  /* ML-KEM returns a pseudo-random secret, not an error */
        else if (!memcmp(ss_t, ss_o, 32)) bad_tamper++;
    }
    CHECK("20 runs: keypair, liboqs encaps and wolf decaps all succeed", bad_rc == 0);
    CHECK("20 runs: shared secrets equal", bad_eq == 0);
    CHECK("20 runs: consecutive key pairs differ", dup_pk == 0);
    CHECK("20 runs: a flipped ciphertext byte gives a DIFFERENT secret", bad_tamper == 0);
    CHECK("20 runs: a flipped ciphertext byte is not reported as an error (implicit rejection)", bad_tamper_rc == 0);

    puts("== negatives");
    CHECK("kem_keypair NULL pk -> INVALID",  kem_keypair(&g_ctx, NULL, g_sk) == CRYPTO_ERR_INVALID);
    CHECK("kem_keypair NULL sk -> INVALID",  kem_keypair(&g_ctx, g_pk, NULL) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate NULL ct -> INVALID", kem_decapsulate(&g_ctx, NULL, g_sk, ss_d) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate NULL sk -> INVALID", kem_decapsulate(&g_ctx, g_ct, NULL, ss_d) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate NULL out -> INVALID", kem_decapsulate(&g_ctx, g_ct, g_sk, NULL) == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate in PQ mode is refused on the device (UNSUPPORTED)",
          kem_encapsulate(&g_ctx, g_pk, g_ct, ss_d) == CRYPTO_ERR_UNSUPPORTED);
    {
        session_ctx_t c2; memset(&c2, 0, sizeof c2);
        session_init(&c2, KEM_PQ, SIG_CLASSICAL, sid);
        c2.kem_mode = (kem_mode_t)7;
        CHECK("unknown KEM mode -> UNSUPPORTED", kem_keypair(&c2, g_pk, g_sk) == CRYPTO_ERR_UNSUPPORTED);
    }
    {   /* a secret key that is garbage must not crash and must not equal the real secret */
        static uint8_t junk[KYBER768_SK_SIZE];
        memset(junk, 0x5a, sizeof junk);
        kem_keypair(&g_ctx, g_pk, g_sk);
        OQS_KEM_encaps(oqs, g_ct, ss_o, g_pk);
        int rc = kem_decapsulate(&g_ctx, g_ct, junk, ss_d);
        CHECK("garbage secret key: no crash, never the real secret", rc != CRYPTO_OK || memcmp(ss_d, ss_o, 32) != 0);
    }

    puts("== classical path unchanged (X25519 through the same entry points)");
    {
        session_ctx_t c; memset(&c, 0, sizeof c);
        session_init(&c, KEM_CLASSICAL, SIG_CLASSICAL, sid);
        uint8_t pk[X25519_PK_SIZE], sk[X25519_SK_SIZE], ct[X25519_CT_SIZE], s1[32], s2[32];
        CHECK("X25519 keypair", kem_keypair(&c, pk, sk) == CRYPTO_OK);
        CHECK("X25519 encaps (device's own wolf code)", kem_encapsulate(&c, pk, ct, s1) == CRYPTO_OK);
        CHECK("X25519 decaps", kem_decapsulate(&c, ct, sk, s2) == CRYPTO_OK);
        CHECK("X25519 secrets equal", memcmp(s1, s2, 32) == 0);
    }

    puts("== resources (x86-64, this build's optimisation level; the board will differ)");
    memset(&g_ctx, 0, sizeof g_ctx);
    session_init(&g_ctx, KEM_PQ, SIG_CLASSICAL, sid);
    size_t hp_k = 0, hp_d = 0;
    size_t st_0 = measure_stack(run_noop, NULL, NULL);      /* the trampoline frames alone */
    size_t st_k = measure_stack(run_keypair, NULL, &hp_k);
    CHECK("kem_keypair (measured) succeeds", g_rc == CRYPTO_OK);
    OQS_KEM_encaps(oqs, g_ct, ss_o, g_pk);
    size_t st_d = measure_stack(run_decaps, NULL, &hp_d);
    CHECK("kem_decapsulate (measured) succeeds", g_rc == CRYPTO_OK && !memcmp(g_ss, ss_o, 32));
    printf("  RESOURCES baseline (empty function on the painted stack): %zu B\n", st_0);
    printf("  RESOURCES kem_keypair     : peak stack %zu B (net %zu B), peak heap %zu B\n", st_k, st_k > st_0 ? st_k - st_0 : 0, hp_k);
    printf("  RESOURCES kem_decapsulate : peak stack %zu B (net %zu B), peak heap %zu B\n", st_d, st_d > st_0 ? st_d - st_0 : 0, hp_d);
    printf("  RESOURCES sizeof(MlKemKey) = %zu B (heap-allocated per call)\n", sizeof(MlKemKey));

    OQS_KEM_free(oqs);
    puts(fails ? "WOLF ML-KEM FAILED" : "WOLF ML-KEM PASSED");
    return fails ? 1 : 0;
}
