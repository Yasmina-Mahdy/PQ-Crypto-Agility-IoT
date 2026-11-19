/**
 * test_hal_reprobe.c - after a hardware failure the HAL re-probes the AES-GCM accelerator with a backoff
 * (1 s, doubling after each failed probe, cap 30 s) and returns to hardware when a probe passes.
 * The "hardware" is a stand-in (hal_set_hw_backend_for_test) that either fails with CRYPTO_ERR_BACKEND or behaves
 * like the SW backend; the clock is a variable (hal_set_clock_for_test), so nothing sleeps.
 *   (a) failure, then recovery: AES goes back to the hardware, backoff reset
 *   (b) the hardware keeps failing: stays in software, probes at 1, 2, 4, 8, 16, 30, 30 s
 *   (c) no probe while a job is in flight (hardware lock held elsewhere); a probe happens once it is free
 *   (d) AES_GCM_REPROBE=0 keeps the old behaviour (software for good); software-only sessions never probe
 */
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static atomic_ullong fake_now;
static uint64_t now_ms(void) { return atomic_load(&fake_now); }
static atomic_int hw_ok, hw_calls;
static int fake_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out, size_t *ol) {
    atomic_fetch_add(&hw_calls, 1);
    if (!atomic_load(&hw_ok)) return CRYPTO_ERR_BACKEND;
    return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, out, ol);
}
static int fake_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *out, size_t *ol) {
    atomic_fetch_add(&hw_calls, 1);
    if (!atomic_load(&hw_ok)) return CRYPTO_ERR_BACKEND;
    return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, out, ol);
}
static void fresh(const char *reprobe_env) {
    if (reprobe_env) setenv("AES_GCM_REPROBE", reprobe_env, 1); else unsetenv("AES_GCM_REPROBE");
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);       /* no loader file: fpga_state_is() == -1 */
    hal_set_hw_backend_for_test(fake_enc, fake_dec);
    hal_set_clock_for_test(now_ms);
    hal_reset_stats();
    atomic_store(&hw_calls, 0);
    atomic_store(&hw_ok, 1);
}
static void make_ctx(session_ctx_t *c, backend_t b) {
    memset(c, 0, sizeof *c); c->backend = b;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)(3 * i + 1);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = (uint8_t)(0x40 + i);
}
static uint64_t axi_enc(void) { hal_stats_t s; hal_get_stats(&s); return s.axi_enc; }
static uint64_t sw_served(void) { hal_stats_t s; hal_get_stats(&s); return s.sw_fallback_enc + s.sw_enc; }
static int enc(session_ctx_t *c) {
    static uint8_t pt[48] = "re-probe test message, 48 bytes long......!", ct[80]; size_t l = 0;
    return hal_aes_gcm_encrypt(c, pt, sizeof pt, NULL, 0, ct, &l);
}

int main(void) {
    printf("=== test_hal_reprobe ===\n");
    if (sodium_init() < 0) return 1;
    session_ctx_t c;

    printf("\n[a] failure, then recovery\n");
    fresh(NULL); make_ctx(&c, BACKEND_HW); atomic_store(&fake_now, 100000);
    CHECK("healthy: served by the hardware", enc(&c) == CRYPTO_OK && axi_enc() == 1);
    atomic_store(&hw_ok, 0);
    CHECK("hardware fails: the call is still answered (by SW)", enc(&c) == CRYPTO_OK && axi_enc() == 1 && sw_served() == 1);
    uint64_t sw0 = sw_served(); int h0 = atomic_load(&hw_calls);
    atomic_store(&fake_now, 100999);
    CHECK("999 ms after the failure: software, no probe", enc(&c) == CRYPTO_OK && hal_reprobe_count() == 0 && atomic_load(&hw_calls) == h0 && sw_served() == sw0 + 1);
    atomic_store(&hw_ok, 1);
    CHECK("hardware recovered but the backoff has not elapsed: still software", enc(&c) == CRYPTO_OK && hal_reprobe_count() == 0 && axi_enc() == 1);
    atomic_store(&fake_now, 101000);
    uint8_t ref[80]; (void)ref;
    CHECK("1 s after the failure: one probe, it passes", enc(&c) == CRYPTO_OK && hal_reprobe_count() == 1);
    CHECK("  ...and that very call ran on the hardware again", axi_enc() == 2);
    CHECK("  ...later calls stay on the hardware", enc(&c) == CRYPTO_OK && enc(&c) == CRYPTO_OK && axi_enc() == 4 && hal_reprobe_count() == 1);
    atomic_store(&hw_ok, 0); atomic_store(&fake_now, 200000);
    enc(&c);                                            /* a second failure: the backoff starts again at 1 s */
    atomic_store(&fake_now, 200999); enc(&c); CHECK("second failure: backoff restarted (no probe at +999 ms)", hal_reprobe_count() == 1);
    atomic_store(&fake_now, 201000); enc(&c); CHECK("  ...probe at +1 s (it fails: hardware still down)", hal_reprobe_count() == 2 && axi_enc() == 4);

    printf("\n[b] the hardware keeps failing: intervals 1, 2, 4, 8, 16, 30, 30 s\n");
    fresh(NULL); make_ctx(&c, BACKEND_HW); atomic_store(&fake_now, 0);
    atomic_store(&hw_ok, 0);
    uint64_t t_fail = 5000; atomic_store(&fake_now, t_fail);
    enc(&c);                                            /* the failure itself */
    uint64_t probes_at[10]; unsigned np = 0, last = 0;
    uint64_t axi_before = axi_enc();
    for (uint64_t t = t_fail; t <= t_fail + 130000 && np < 10; t += 100) {
        atomic_store(&fake_now, t);
        enc(&c);
        if (hal_reprobe_count() != last) { last = hal_reprobe_count(); probes_at[np++] = t; }
    }
    static const uint64_t want[] = { 1000, 2000, 4000, 8000, 16000, 30000, 30000 };
    int gaps_ok = np >= 7;
    uint64_t prev = t_fail;
    for (unsigned i = 0; i < 7 && i < np; i++) { if (probes_at[i] - prev != want[i]) gaps_ok = 0; prev = probes_at[i]; }
    printf("        probe times after the failure (ms):");
    prev = t_fail; for (unsigned i = 0; i < np; i++) { printf(" %llu", (unsigned long long)(probes_at[i] - prev)); prev = probes_at[i]; }
    printf("\n");
    CHECK("gaps between probes are 1, 2, 4, 8, 16, 30, 30 s", gaps_ok);
    CHECK("  ...never more than 30 s (cap)", np >= 7 && probes_at[np - 1] - probes_at[np - 2] <= 30000);
    CHECK("  ...AES stayed in software the whole time (no call reached the hardware path)", axi_enc() == axi_before);

    printf("\n[c] no probe while a job is in flight\n");
    fresh(NULL); make_ctx(&c, BACKEND_HW); atomic_store(&fake_now, 1000000);
    atomic_store(&hw_ok, 0); enc(&c);                   /* failure at t = 1000000 */
    atomic_store(&hw_ok, 1);
    atomic_store(&fake_now, 1005000);                   /* the backoff is long over ... */
    CHECK("a job holds the hardware lock", hal_hw_lock_try() == 0);
    int h1 = atomic_load(&hw_calls); uint64_t sw1 = sw_served();
    CHECK("  ...a BACKEND_HW call meanwhile is served by software", enc(&c) == CRYPTO_OK && sw_served() == sw1 + 1);
    CHECK("  ...without any probe and without entering the hardware", hal_reprobe_count() == 0 && atomic_load(&hw_calls) == h1);
    hal_hw_unlock();
    CHECK("job finished: the next call probes (between jobs) and uses the hardware", enc(&c) == CRYPTO_OK && hal_reprobe_count() == 1 && axi_enc() >= 1);

    printf("\n[d] AES_GCM_REPROBE=0 and software-only sessions\n");
    fresh("0"); make_ctx(&c, BACKEND_HW); atomic_store(&fake_now, 0);
    atomic_store(&hw_ok, 0); enc(&c);
    atomic_store(&hw_ok, 1); atomic_store(&fake_now, 100000000ULL);
    uint64_t a0 = axi_enc();
    CHECK("AES_GCM_REPROBE=0: software for good, no probe, even long after", enc(&c) == CRYPTO_OK && hal_reprobe_count() == 0 && axi_enc() == a0);
    fresh(NULL); make_ctx(&c, BACKEND_SW); atomic_store(&fake_now, 0);
    atomic_store(&hw_ok, 0);
    CHECK("BACKEND_SW session: never touches the hardware or the probe", enc(&c) == CRYPTO_OK && atomic_load(&hw_calls) == 0 && hal_reprobe_count() == 0);

    hal_set_clock_for_test(NULL);
    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
