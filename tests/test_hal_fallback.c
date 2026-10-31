/**
 * test_hal_fallback.c — hal.c serialises the HW backend; a busy accelerator
 * must be served by the SW backend with correct output.
 *
 * The HW backend is replaced through hal_set_hw_backend_for_test() by a
 * stand-in that calls the SW backend, so nothing here opens /dev/mem.
 * The first stand-in call blocks inside the "hardware" (holding hal.c's lock)
 * while the main thread issues a second BACKEND_HW call, which must not enter
 * the stand-in (trylock fails) yet return correct output.
 *
 * Tests:
 *   1. encrypt: concurrent call falls back to SW, output byte-identical to libsodium
 *   2. the blocked call finishes correctly; once the lock is free the HW stand-in is used again
 *   3. decrypt: same for the decrypt direction, plus tampered tag -> CRYPTO_ERR_AUTH on the fallback
 *   4. BACKEND_SW never enters the HW stand-in
 *   5. a stand-in returning CRYPTO_ERR_UNSUPPORTED falls back to SW and releases the lock
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- stand-in "hardware": first call parks until released, then behaves like SW ---- */
static atomic_int hw_calls;
static pthread_mutex_t gate_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  gate_c = PTHREAD_COND_INITIALIZER;
static int entered, released, unsupported_mode;

static void park_first_call(int call_no) {
    if (call_no != 1) return;
    pthread_mutex_lock(&gate_m);
    entered = 1; pthread_cond_broadcast(&gate_c);
    while (!released) pthread_cond_wait(&gate_c, &gate_m);
    pthread_mutex_unlock(&gate_m);
}
static void wait_entered(void) { pthread_mutex_lock(&gate_m); while (!entered) pthread_cond_wait(&gate_c, &gate_m); pthread_mutex_unlock(&gate_m); }
static void release(void)      { pthread_mutex_lock(&gate_m); released = 1; pthread_cond_broadcast(&gate_c); pthread_mutex_unlock(&gate_m); }
static void reset_gate(void)   { pthread_mutex_lock(&gate_m); entered = released = 0; pthread_mutex_unlock(&gate_m); atomic_store(&hw_calls, 0); }

static int fake_hw_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out, size_t *ol) {
    park_first_call(atomic_fetch_add(&hw_calls, 1) + 1);
    if (unsupported_mode) return CRYPTO_ERR_UNSUPPORTED;
    return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, out, ol);
}
static int fake_hw_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *out, size_t *ol) {
    park_first_call(atomic_fetch_add(&hw_calls, 1) + 1);
    if (unsupported_mode) return CRYPTO_ERR_UNSUPPORTED;
    return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, out, ol);
}

static void make_ctx(session_ctx_t *c, uint8_t salt, backend_t b) {
    memset(c, 0, sizeof *c);
    c->backend = b;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i); c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + salt + i); c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}

/* reference: libsodium called directly with the documented IV scheme */
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, ad, al, NULL, iv, c->aes_key_enc);
}

typedef struct { session_ctx_t *ctx; const uint8_t *in; size_t n; uint8_t *out; size_t olen; int ret; const uint8_t *ad; size_t al; int decrypt; } job_t;
static void *worker(void *p) {
    job_t *j = p;
    j->ret = j->decrypt ? hal_aes_gcm_decrypt(j->ctx, j->in, j->n, j->ad, j->al, j->out, &j->olen)
                        : hal_aes_gcm_encrypt(j->ctx, j->in, j->n, j->ad, j->al, j->out, &j->olen);
    return NULL;
}

int main(void) {
    printf("=== test_hal_fallback ===\n");
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    hal_set_hw_backend_for_test(fake_hw_enc, fake_hw_dec);

    uint8_t pt[70], ad[9], refA[86], refB[86], outA[86], outB[86];
    for (int i = 0; i < 70; i++) pt[i] = (uint8_t)(i * 3 + 1);
    for (int i = 0; i < 9; i++) ad[i] = (uint8_t)(0xC0 + i);

    printf("\n[1,2] encrypt: HW busy -> SW fallback\n");
    session_ctx_t a, b; make_ctx(&a, 0x10, BACKEND_HW); make_ctx(&b, 0x20, BACKEND_HW);
    ref_encrypt(&a, pt, sizeof pt, ad, sizeof ad, refA);
    ref_encrypt(&b, pt, sizeof pt, ad, sizeof ad, refB);
    reset_gate(); unsupported_mode = 0;
    job_t ja = { &a, pt, sizeof pt, outA, 0, -99, ad, sizeof ad, 0 };
    pthread_t t; pthread_create(&t, NULL, worker, &ja);
    wait_entered();                                   /* A is inside the "hardware", lock held */
    size_t lb = 0;
    int rb = hal_aes_gcm_encrypt(&b, pt, sizeof pt, ad, sizeof ad, outB, &lb);
    CHECK("second call returns while the first still holds the accelerator", rb == CRYPTO_OK);
    CHECK("second call did NOT enter the HW stand-in (served by SW)", atomic_load(&hw_calls) == 1);
    CHECK("fallback output == libsodium reference (ct||tag)", lb == sizeof pt + 16 && memcmp(outB, refB, lb) == 0);
    CHECK("fallback advanced seq_num_enc by one", b.seq_num_enc == 1);
    release(); pthread_join(t, NULL);
    CHECK("blocked call completes OK", ja.ret == CRYPTO_OK);
    CHECK("blocked call output == libsodium reference", ja.olen == sizeof pt + 16 && memcmp(outA, refA, ja.olen) == 0);
    CHECK("blocked call advanced seq_num_enc by one", a.seq_num_enc == 1);
    size_t lc = 0; uint8_t outC[86];
    CHECK("lock released: next call uses the HW stand-in again",
          hal_aes_gcm_encrypt(&a, pt, sizeof pt, ad, sizeof ad, outC, &lc) == CRYPTO_OK && atomic_load(&hw_calls) == 2);

    printf("\n[3] decrypt: HW busy -> SW fallback\n");
    session_ctx_t p, q, r, s;
    make_ctx(&p, 0x30, BACKEND_SW); make_ctx(&q, 0x30, BACKEND_HW);   /* q decrypts what p encrypts */
    uint8_t ct1[86], ct2[86], dec1[70], dec2[70], bad[86]; size_t c1, c2, d1 = 0, d2 = 0;
    hal_aes_gcm_encrypt(&p, pt, sizeof pt, ad, sizeof ad, ct1, &c1);
    hal_aes_gcm_encrypt(&p, pt, sizeof pt, ad, sizeof ad, ct2, &c2);
    q.seq_num_dec = 0; make_ctx(&r, 0x30, BACKEND_HW); make_ctx(&s, 0x30, BACKEND_HW);
    r.seq_num_dec = 1;                                  /* second packet */
    s.seq_num_dec = 1;
    reset_gate();
    job_t jd = { &q, ct1, c1, dec1, 0, -99, ad, sizeof ad, 1 };
    pthread_create(&t, NULL, worker, &jd);
    wait_entered();
    int rd = hal_aes_gcm_decrypt(&r, ct2, c2, ad, sizeof ad, dec2, &d2);
    CHECK("decrypt while busy returns OK via SW", rd == CRYPTO_OK && d2 == sizeof pt && memcmp(dec2, pt, d2) == 0);
    CHECK("decrypt fallback did not enter the HW stand-in", atomic_load(&hw_calls) == 1);
    memcpy(bad, ct2, c2); bad[c2 - 1] ^= 1;
    CHECK("tampered tag on the SW fallback -> CRYPTO_ERR_AUTH, seq unchanged",
          hal_aes_gcm_decrypt(&s, bad, c2, ad, sizeof ad, dec2, &d2) == CRYPTO_ERR_AUTH && s.seq_num_dec == 1);
    release(); pthread_join(t, NULL);
    CHECK("blocked decrypt completes OK with correct plaintext", jd.ret == CRYPTO_OK && jd.olen == sizeof pt && memcmp(dec1, pt, jd.olen) == 0);

    printf("\n[4] BACKEND_SW never uses the HW stand-in\n");
    session_ctx_t w; make_ctx(&w, 0x40, BACKEND_SW); reset_gate(); released = 1; entered = 1;
    uint8_t outW[86]; size_t lw;
    CHECK("BACKEND_SW encrypt OK", hal_aes_gcm_encrypt(&w, pt, sizeof pt, NULL, 0, outW, &lw) == CRYPTO_OK);
    CHECK("HW stand-in untouched", atomic_load(&hw_calls) == 0);

    printf("\n[5] CRYPTO_ERR_UNSUPPORTED from HW -> SW, lock released\n");
    session_ctx_t u; make_ctx(&u, 0x50, BACKEND_HW); unsupported_mode = 1; reset_gate(); released = 1;
    uint8_t refU[86], outU[86]; size_t lu;
    ref_encrypt(&u, pt, sizeof pt, NULL, 0, refU);
    CHECK("unsupported -> SW output correct", hal_aes_gcm_encrypt(&u, pt, sizeof pt, NULL, 0, outU, &lu) == CRYPTO_OK && memcmp(outU, refU, lu) == 0);
    CHECK("HW stand-in was tried once", atomic_load(&hw_calls) == 1);
    CHECK("lock free afterwards (next call tries HW again)",
          hal_aes_gcm_encrypt(&u, pt, sizeof pt, NULL, 0, outU, &lu) == CRYPTO_OK && atomic_load(&hw_calls) == 2);

    hal_set_hw_backend_for_test(NULL, NULL);
    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
