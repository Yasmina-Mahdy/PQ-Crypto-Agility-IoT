/**
 * test_hal_dispatch.c — hal.c chooses between the two hardware paths (AXI-Lite and
 * DMA) by message size, falls back when DMA is unavailable, and uses SW when the
 * accelerator is busy. Both hardware paths are replaced through
 * hal_set_hw_backends_for_test() by stand-ins that call the SW backend and count
 * their calls, so nothing here opens /dev/mem or /dev/udmabuf0.
 *
 * Tests:
 *   1. below the threshold (pt+aad < 17) -> AXI-Lite stand-in; at/above -> DMA stand-in
 *   2. output byte-identical to libsodium in every case, encrypt and decrypt, tamper -> AUTH
 *   3. DMA init failure -> AXI-Lite for every size, probed only once
 *   4. DMA stand-in returns UNSUPPORTED (too big for its buffer) -> AXI-Lite
 *   5. both stand-ins UNSUPPORTED -> SW; lock released
 *   6. accelerator busy inside the DMA path -> other calls go to SW, neither stand-in entered
 *   7. AES_GCM_DMA_MIN_BYTES override (0, large, invalid)
 *   8. BACKEND_SW touches neither stand-in
 *   9. hal_get_stats counts the path that served each call (AXI-Lite, DMA, SW fallback, BACKEND_SW)
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static atomic_int axi_calls, dma_calls, probe_calls;
static int dma_init_result, dma_mode, axi_mode;     /* modes: 0 = work, 1 = UNSUPPORTED */
static int park_dma;                                 /* park the next DMA call inside the "hardware" */
static pthread_mutex_t gate_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  gate_c = PTHREAD_COND_INITIALIZER;
static int entered, released;

static void park(void) {
    pthread_mutex_lock(&gate_m);
    entered = 1; pthread_cond_broadcast(&gate_c);
    while (!released) pthread_cond_wait(&gate_c, &gate_m);
    pthread_mutex_unlock(&gate_m);
}
static void reset(void) {
    atomic_store(&axi_calls, 0); atomic_store(&dma_calls, 0); atomic_store(&probe_calls, 0);
    dma_init_result = 0; dma_mode = axi_mode = 0; park_dma = 0;
    pthread_mutex_lock(&gate_m); entered = released = 0; pthread_mutex_unlock(&gate_m);
}

static int axi_enc(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ atomic_fetch_add(&axi_calls, 1); return axi_mode ? CRYPTO_ERR_UNSUPPORTED : hal_aes_gcm_sw_encrypt(c, p, n, a, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ atomic_fetch_add(&axi_calls, 1); return axi_mode ? CRYPTO_ERR_UNSUPPORTED : hal_aes_gcm_sw_decrypt(c, p, n, a, al, o, ol); }
static int dma_enc(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ atomic_fetch_add(&dma_calls, 1); if (park_dma) park(); return dma_mode ? CRYPTO_ERR_UNSUPPORTED : hal_aes_gcm_sw_encrypt(c, p, n, a, al, o, ol); }
static int dma_dec(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ atomic_fetch_add(&dma_calls, 1); if (park_dma) park(); return dma_mode ? CRYPTO_ERR_UNSUPPORTED : hal_aes_gcm_sw_decrypt(c, p, n, a, al, o, ol); }
static int dma_init(void) { atomic_fetch_add(&probe_calls, 1); return dma_init_result; }

static void install(void) { hal_set_hw_backends_for_test(axi_enc, axi_dec, dma_enc, dma_dec, dma_init); }

static void make_ctx(session_ctx_t *c, uint8_t salt, backend_t b) {
    memset(c, 0, sizeof *c);
    c->backend = b;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i); c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + salt + i); c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, ad, al, NULL, iv, c->aes_key_enc);
}

/* Encrypt then decrypt (n, al) through hal; check the byte-identical result and which
 * stand-in served each direction. want: 'A' = AXI-Lite, 'D' = DMA, 'S' = neither (SW). */
static int served_by(int ea, int ed, char want) {
    return want == 'A' ? (ea == 1 && ed == 0) : want == 'D' ? (ed == 1 && ea == 0) : (ea == 0 && ed == 0);
}
static int roundtrip(size_t n, size_t al, char want_enc, char want_dec) {
    uint8_t pt[300], ad[64], ref[320], out[320], dec[300];
    for (size_t i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)(i * 7 + 1);
    for (size_t i = 0; i < sizeof ad; i++) ad[i] = (uint8_t)(0xC0 + i);
    session_ctx_t e, d; make_ctx(&e, 0x11, BACKEND_HW); make_ctx(&d, 0x11, BACKEND_HW);
    ref_encrypt(&e, pt, n, ad, al, ref);
    int a0 = atomic_load(&axi_calls), d0 = atomic_load(&dma_calls);
    size_t ol = 0, dl = 0;
    int r1 = hal_aes_gcm_encrypt(&e, pt, n, al ? ad : NULL, al, out, &ol);
    int ok = r1 == CRYPTO_OK && ol == n + 16 && memcmp(out, ref, ol) == 0 && e.seq_num_enc == 1 &&
             served_by(atomic_load(&axi_calls) - a0, atomic_load(&dma_calls) - d0, want_enc);
    a0 = atomic_load(&axi_calls); d0 = atomic_load(&dma_calls);
    int r2 = hal_aes_gcm_decrypt(&d, out, ol, al ? ad : NULL, al, dec, &dl);
    ok = ok && r2 == CRYPTO_OK && dl == n && memcmp(dec, pt, n) == 0 && d.seq_num_dec == 1 &&
         served_by(atomic_load(&axi_calls) - a0, atomic_load(&dma_calls) - d0, want_dec);
    return ok;
}

typedef struct { session_ctx_t *ctx; const uint8_t *in; size_t n; uint8_t *out; size_t olen; int ret; } job_t;
static void *worker(void *p) { job_t *j = p; j->ret = hal_aes_gcm_encrypt(j->ctx, j->in, j->n, NULL, 0, j->out, &j->olen); return NULL; }

int main(void) {
    printf("=== test_hal_dispatch ===\n");
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    unsetenv("AES_GCM_DMA_MIN_BYTES");

    printf("\n[1,2] threshold: pt+aad < 17 -> AXI-Lite, >= 17 -> DMA; output == libsodium\n");
    reset(); install();
    CHECK("16 B, no AAD -> AXI-Lite (enc+dec)", roundtrip(16, 0, 'A', 'A'));
    CHECK("0 B, no AAD -> AXI-Lite", roundtrip(0, 0, 'A', 'A'));
    CHECK("16 B total (0+16 AAD) -> AXI-Lite", roundtrip(0, 16, 'A', 'A'));
    CHECK("16 B total (8+8) -> AXI-Lite", roundtrip(8, 8, 'A', 'A'));
    CHECK("17 B total (1+16) -> DMA", roundtrip(1, 16, 'D', 'D'));
    CHECK("17 B, no AAD -> DMA", roundtrip(17, 0, 'D', 'D'));
    CHECK("32 B total (16+16) -> DMA", roundtrip(16, 16, 'D', 'D'));
    CHECK("32 B, no AAD -> DMA", roundtrip(32, 0, 'D', 'D'));
    CHECK("64 B, no AAD -> DMA", roundtrip(64, 0, 'D', 'D'));
    CHECK("256 B + 64 B AAD -> DMA", roundtrip(256, 64, 'D', 'D'));
    CHECK("DMA probed exactly once", atomic_load(&probe_calls) == 1);
    {
        session_ctx_t e, d; make_ctx(&e, 0x12, BACKEND_HW); make_ctx(&d, 0x12, BACKEND_HW);
        uint8_t pt[100], ct[116], bad[116], out[100]; size_t cl, ol = 0;
        for (int i = 0; i < 100; i++) pt[i] = (uint8_t)i;
        hal_aes_gcm_encrypt(&e, pt, 100, NULL, 0, ct, &cl);
        memcpy(bad, ct, cl); bad[cl - 1] ^= 1;
        CHECK("tampered tag through the DMA path -> CRYPTO_ERR_AUTH, seq unchanged",
              hal_aes_gcm_decrypt(&d, bad, cl, NULL, 0, out, &ol) == CRYPTO_ERR_AUTH && d.seq_num_dec == 0);
    }

    printf("\n[3] DMA init failure -> AXI-Lite for all sizes, probed once\n");
    reset(); dma_init_result = CRYPTO_ERR_BACKEND; install();
    CHECK("256 B with DMA unavailable -> AXI-Lite, correct output", roundtrip(256, 0, 'A', 'A'));
    CHECK("another large message still AXI-Lite", roundtrip(128, 8, 'A', 'A'));
    CHECK("DMA stand-in never called, probe called once", atomic_load(&dma_calls) == 0 && atomic_load(&probe_calls) == 1);
    hal_set_hw_backend_for_test(axi_enc, axi_dec); reset();
    CHECK("legacy hook (AXI stand-in only) keeps DMA off", roundtrip(200, 0, 'A', 'A') && atomic_load(&dma_calls) == 0);

    printf("\n[4] DMA returns UNSUPPORTED -> AXI-Lite\n");
    reset(); dma_mode = 1; install();
    {
        session_ctx_t e; make_ctx(&e, 0x13, BACKEND_HW); uint8_t pt[200] = {1}, ref[216], out[216]; size_t ol;
        ref_encrypt(&e, pt, 200, NULL, 0, ref);
        CHECK("DMA tried, then AXI-Lite served it, output correct",
              hal_aes_gcm_encrypt(&e, pt, 200, NULL, 0, out, &ol) == CRYPTO_OK && memcmp(out, ref, ol) == 0 &&
              atomic_load(&dma_calls) == 1 && atomic_load(&axi_calls) == 1);
    }

    printf("\n[5] both UNSUPPORTED -> SW, lock released\n");
    reset(); dma_mode = axi_mode = 1; install();
    {
        session_ctx_t e; make_ctx(&e, 0x14, BACKEND_HW); uint8_t pt[200] = {2}, ref[216], out[216]; size_t ol;
        ref_encrypt(&e, pt, 200, NULL, 0, ref);
        CHECK("served by SW, correct output",
              hal_aes_gcm_encrypt(&e, pt, 200, NULL, 0, out, &ol) == CRYPTO_OK && memcmp(out, ref, ol) == 0);
        dma_mode = axi_mode = 0; atomic_store(&dma_calls, 0); atomic_store(&axi_calls, 0);
        CHECK("lock free afterwards (next call uses DMA)", roundtrip(200, 0, 'D', 'D'));
    }

    printf("\n[6] busy accelerator -> SW\n");
    reset(); park_dma = 1; install();
    {
        session_ctx_t a, b; make_ctx(&a, 0x15, BACKEND_HW); make_ctx(&b, 0x16, BACKEND_HW);
        uint8_t pt[200], refA[216], refB[216], outA[216], outB[216]; size_t lb = 0;
        for (int i = 0; i < 200; i++) pt[i] = (uint8_t)(i + 5);
        ref_encrypt(&a, pt, 200, NULL, 0, refA); ref_encrypt(&b, pt, 200, NULL, 0, refB);
        job_t ja = { &a, pt, 200, outA, 0, -99 };
        pthread_t t; pthread_create(&t, NULL, worker, &ja);
        pthread_mutex_lock(&gate_m); while (!entered) pthread_cond_wait(&gate_c, &gate_m); pthread_mutex_unlock(&gate_m);
        int rb = hal_aes_gcm_encrypt(&b, pt, 200, NULL, 0, outB, &lb);          /* large: would be DMA */
        CHECK("large call while DMA busy returns OK via SW", rb == CRYPTO_OK && lb == 216 && memcmp(outB, refB, lb) == 0);
        uint8_t small[16] = {3}, refS[32], outS[32]; size_t ls; session_ctx_t c; make_ctx(&c, 0x17, BACKEND_HW);
        ref_encrypt(&c, small, 16, NULL, 0, refS);
        CHECK("small call while DMA busy also goes to SW (one lock covers both paths)",
              hal_aes_gcm_encrypt(&c, small, 16, NULL, 0, outS, &ls) == CRYPTO_OK && memcmp(outS, refS, ls) == 0);
        CHECK("neither stand-in entered by the fallbacks", atomic_load(&dma_calls) == 1 && atomic_load(&axi_calls) == 0);
        pthread_mutex_lock(&gate_m); released = 1; pthread_cond_broadcast(&gate_c); pthread_mutex_unlock(&gate_m);
        pthread_join(t, NULL);
        CHECK("blocked call completes with correct output", ja.ret == CRYPTO_OK && memcmp(outA, refA, ja.olen) == 0);
    }

    printf("\n[7] AES_GCM_DMA_MIN_BYTES override\n");
    reset(); setenv("AES_GCM_DMA_MIN_BYTES", "0", 1); install();
    CHECK("0 -> even 16 B goes to DMA", roundtrip(16, 0, 'D', 'D'));
    reset(); setenv("AES_GCM_DMA_MIN_BYTES", "1000", 1); install();
    CHECK("1000 -> 256 B stays on AXI-Lite", roundtrip(256, 0, 'A', 'A'));
    reset(); setenv("AES_GCM_DMA_MIN_BYTES", "bogus", 1); install();
    CHECK("invalid value ignored, default 17 used", roundtrip(16, 16, 'D', 'D') && roundtrip(16, 0, 'A', 'A'));
    unsetenv("AES_GCM_DMA_MIN_BYTES");

    printf("\n[8] BACKEND_SW never uses a stand-in\n");
    reset(); install();
    {
        session_ctx_t w; make_ctx(&w, 0x18, BACKEND_SW); uint8_t pt[200] = {4}, out[216]; size_t ol;
        CHECK("BACKEND_SW encrypt OK, no stand-in, no probe",
              hal_aes_gcm_encrypt(&w, pt, 200, NULL, 0, out, &ol) == CRYPTO_OK &&
              atomic_load(&axi_calls) == 0 && atomic_load(&dma_calls) == 0 && atomic_load(&probe_calls) == 0);
    }

    printf("\n[9] hal_get_stats\n");
    reset(); install(); hal_reset_stats();
    {
        hal_stats_t st;
        roundtrip(16, 0, 'A', 'A'); roundtrip(16, 0, 'A', 'A'); roundtrip(100, 0, 'D', 'D');
        hal_get_stats(&st);
        CHECK("AXI-Lite: 2 encrypts + 2 decrypts", st.axi_enc == 2 && st.axi_dec == 2);
        CHECK("DMA: 1 encrypt + 1 decrypt", st.dma_enc == 1 && st.dma_dec == 1);
        CHECK("no SW fallback so far", st.sw_fallback_enc == 0 && st.sw_fallback_dec == 0 && st.sw_enc == 0 && st.sw_dec == 0);
        reset(); dma_mode = axi_mode = 1; install(); hal_reset_stats();
        roundtrip(100, 0, 'S', 'S') ;                       /* stand-ins tried but UNSUPPORTED -> SW */
        hal_get_stats(&st);
        CHECK("both UNSUPPORTED: counted as SW fallback (enc and dec), not as AXI/DMA",
              st.sw_fallback_enc == 1 && st.sw_fallback_dec == 1 && st.axi_enc + st.axi_dec + st.dma_enc + st.dma_dec == 0 && st.hw_busy_fallbacks == 0);
        reset(); install(); hal_reset_stats();
        session_ctx_t w; make_ctx(&w, 0x19, BACKEND_SW); uint8_t pt[40] = {5}, out[56]; size_t ol;
        hal_aes_gcm_encrypt(&w, pt, 40, NULL, 0, out, &ol);
        hal_get_stats(&st);
        CHECK("BACKEND_SW call counted as sw_enc only", st.sw_enc == 1 && st.sw_fallback_enc == 0 && st.axi_enc == 0);
        /* tampered tag on the DMA path still counts as served by DMA */
        session_ctx_t e, d; make_ctx(&e, 0x1A, BACKEND_HW); make_ctx(&d, 0x1A, BACKEND_HW);
        uint8_t big[100] = {6}, ct[116], dec[100]; size_t cl, dl; hal_reset_stats();
        hal_aes_gcm_encrypt(&e, big, 100, NULL, 0, ct, &cl); ct[cl - 1] ^= 1;
        int r = hal_aes_gcm_decrypt(&d, ct, cl, NULL, 0, dec, &dl); hal_get_stats(&st);
        CHECK("AUTH failure on DMA decrypt is counted for DMA", r == CRYPTO_ERR_AUTH && st.dma_dec == 1 && st.sw_fallback_dec == 0);
    }

    hal_set_hw_backend_for_test(NULL, NULL);
    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
