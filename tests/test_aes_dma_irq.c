/**
 * test_aes_dma_irq.c - hal_aes_gcm_dma_irq_encrypt/decrypt (aes_gcm_dma.c, -DAES_GCM_HW_SIM) against a fake AES core + AXI
 * DMA + UIO device, and the same path through hal.c (AES_GCM_DMA_IRQ=1): failure recording and the re-probe backoff.
 * Every result is compared with libsodium. Polling stays the default and never touches the UIO device.
 *   (a) normal  (b) fast  (c) lost wakeup  (d) missed interrupt  (e) stuck -> CRYPTO_ERR_BACKEND, software fallback,
 *   failure recorded, re-probe  (f) back to back (re-arm)  + decrypt, tampered tag, polling default
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "fake_aes_dma.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static fake_uio_t U;
static int lvl_aes(void *c) { (void)c; return atomic_load(&fk_done) != 0; }   /* DMASR bit 12 of the fake S2MM channel */
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i); c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + salt + i); c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, ad, al, NULL, iv, c->aes_key_enc);
}
static void scenario(unsigned delay_us, int stuck, int fire) {
    atomic_store(&fk_scn.delay_us, (int)delay_us); atomic_store(&fk_scn.stuck, stuck); atomic_store(&fk_scn.fire, fire); fk_scn.uio = &U;
}
/* a fresh fake UIO device for the engine, with its timing */
static void engine(unsigned poll_us, unsigned floor_ms, void (*hook)(void *, int)) {
    fk_reset_counters();
    hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);           /* detach the old one */
    fake_uio_open(&U); U.level_fn = lvl_aes;                               /* level-sensitive line: re-fires while bit 12 is set */
    hal_aes_gcm_dma_irq_reset_for_test(dup(U.dev), poll_us, floor_ms, 1000, hook, NULL);
}
static void engine_end(void) {
    fk_join();
    hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    fake_uio_close(&U);
}
/* re-attach the engine's UIO with the order hook (samples the interrupt line at the fd write) */
#define ORDER_ENGINE() do { hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); hal_aes_gcm_dma_irq_reset_for_test(dup(U.dev), 50, 400, 1000, fake_uio_order_hook, &U); } while (0)
static int run_enc(session_ctx_t *c, size_t n, size_t al, int *match, int (*fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *)) {
    static uint8_t pt[600], ad[64], ct[700], ref[700]; size_t cl = 0;
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + 1);
    for (size_t i = 0; i < al; i++) ad[i] = (uint8_t)(0xC0 + i);
    session_ctx_t r = *c;
    int rc = fn(c, pt, n, al ? ad : NULL, al, ct, &cl);
    ref_encrypt(&r, pt, n, al ? ad : NULL, al, ref);
    *match = rc == CRYPTO_OK && cl == n + 16 && memcmp(ct, ref, n + 16) == 0;
    return rc;
}

static void hook_done_before(void *a, int point) { (void)a; if (point == DMA_IRQ_PT_BEFORE_CHECK) fk_complete_now(); }
static void hook_done_after(void *a, int point)  { (void)a; if (point == DMA_IRQ_PT_AFTER_CHECK) fk_complete_now(); }

/* --- hal.c level --- */
static atomic_ullong fake_clock;
static uint64_t clock_ms(void) { return atomic_load(&fake_clock); }
static int axi_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol); }

int main(void) {
    printf("=== test_aes_dma_irq ===\n");
    if (sodium_init() < 0) return 1;
    session_ctx_t c; int match; dma_irq_stats_t st;
    unsetenv("AES_GCM_DMA_IRQ"); unsetenv("PQ_BOARD");

    printf("\n[a] normal path: the job outlasts the poll window\n");
    engine(50, 400, NULL); scenario(4000, 0, 1); make_ctx(&c, 1);
    CHECK("encrypt through the interrupt: correct ciphertext||tag (vs libsodium)", run_enc(&c, 100, 13, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...it slept and woke on the interrupt (slept 1, irq 1, fast 0, missed 0)", st.slept == 1 && st.irq == 1 && st.fast == 0 && st.missed == 0);
    usleep(20000);                                                         /* the fake kernel counts the re-arm writes asynchronously */
    CHECK("  ...IOC_IrqEn (DMACR bit 12) was set on the S2MM channel", (atomic_load(&fk_s2mm_dmacr) & (1u << 12)) != 0);
    CHECK("  ...bit 12 cleared 3x (pre-job arm, before the wake re-enable, the caller's final clear) and the UIO re-armed twice (arm + after the wake)", atomic_load(&fk_ioc_clears) == 3 && atomic_load(&U.rearms) == 2);
    CHECK("  ...seq_num_enc advanced", c.seq_num_enc == 1);
    engine_end();

    printf("\n[b] fast path\n");
    engine(50, 400, NULL); scenario(0, 0, 1); make_ctx(&c, 2);
    CHECK("job done inside the poll window: correct result", run_enc(&c, 48, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...never slept (fast 1, slept 0)", st.fast == 1 && st.slept == 0);
    engine_end();

    printf("\n[c] lost wakeup\n");
    engine(50, 400, hook_done_before); scenario(0, 1, 1); make_ctx(&c, 3);       /* stuck: only the hook completes the job */
    CHECK("done between enabling the interrupt and the status re-read: no hang, correct result", run_enc(&c, 64, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    engine_end();
    engine(50, 400, hook_done_after); scenario(0, 1, 1); make_ctx(&c, 3);
    CHECK("done between the re-read and the sleep: the pending interrupt wakes it, correct result", run_enc(&c, 64, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...it did enter the sleep path and woke at once (irq 1)", st.irq == 1);
    engine_end();

    printf("\n[d] missed interrupt\n");
    engine(50, 30, NULL); scenario(2000, 0, 0); make_ctx(&c, 4);
    CHECK("done but no interrupt: timeout, status says done, correct result", run_enc(&c, 200, 5, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...counted as a missed interrupt (missed 1, timeouts 0)", st.missed == 1 && st.timeouts == 0);
    engine_end();

    printf("\n[e] stuck hardware\n");
    engine(50, 30, NULL); scenario(0, 1, 0); make_ctx(&c, 5);
    { static uint8_t pt[64] = "x", ct[80]; size_t cl;
      CHECK("nothing completes: CRYPTO_ERR_BACKEND, seq_num_enc unchanged", hal_aes_gcm_dma_irq_encrypt(&c, pt, 64, NULL, 0, ct, &cl) == CRYPTO_ERR_BACKEND && c.seq_num_enc == 0); }
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...counted as a timeout", st.timeouts == 1);
    engine_end();
    {   /* through hal.c: software fallback, failure recorded, re-probe with backoff */
        setenv("AES_GCM_DMA_IRQ", "1", 1); setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);
        hal_set_hw_backends_for_test(axi_enc, axi_dec, NULL, NULL, NULL);       /* AXI-Lite stand-ins, the real (simulated) DMA */
        hal_set_clock_for_test(clock_ms); atomic_store(&fake_clock, 50000);
        hal_reset_stats();
        engine(50, 30, NULL); scenario(0, 1, 0); make_ctx(&c, 6);
        int m;
        CHECK("hal_aes_gcm_encrypt, interrupt mode, stuck DMA: the call still succeeds (software), output correct", run_enc(&c, 48, 0, &m, hal_aes_gcm_encrypt) == CRYPTO_OK && m);
        hal_stats_t hs; hal_get_stats(&hs);
        CHECK("  ...served by the SW fallback, not by the DMA", hs.sw_fallback_enc == 1 && hs.dma_enc == 0);
        CHECK("  ...the failure is recorded in hal.c's path: no probe yet (backoff running)", hal_reprobe_count() == 0);
        run_enc(&c, 48, 0, &m, hal_aes_gcm_encrypt);
        CHECK("  ...still software while the hardware stays stuck and the backoff runs", hal_reprobe_count() == 0);
        scenario(3000, 0, 1);                                                    /* the hardware recovers */
        atomic_store(&fake_clock, 51000);                                        /* 1 s after the failure */
        run_enc(&c, 48, 0, &m, hal_aes_gcm_encrypt);
        hal_get_stats(&hs);
        CHECK("  ...1 s later the re-probe (known-answer test through the interrupt path) passes, AES is back on the DMA", hal_reprobe_count() == 1 && hs.dma_enc >= 1 && m);
        engine_end();
        hal_set_clock_for_test(NULL); unsetenv("AES_GCM_DMA_IRQ");
        hal_set_hw_backend_for_test(NULL, NULL);
    }

    printf("\n[f] back to back, decrypt, tampering\n");
    engine(50, 400, NULL); scenario(2500, 0, 1); make_ctx(&c, 7);
    CHECK("job 1", run_enc(&c, 80, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    CHECK("job 2 right behind it (the UIO was re-armed)", run_enc(&c, 80, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    CHECK("  ...no interrupt was lost", atomic_load(&U.dropped) == 0 && atomic_load(&U.fired) == 2);
    {   static uint8_t pt[120], ct[140], out[140], ad[7] = { 1, 2, 3, 4, 5, 6, 7 }; size_t cl = 0, pl = 0;
        for (int i = 0; i < 120; i++) pt[i] = (uint8_t)(i + 9);
        session_ctx_t e = c; e.seq_num_enc = 40; ref_encrypt(&e, pt, 120, ad, 7, ct); cl = 136;
        c.seq_num_dec = 40;
        CHECK("decrypt through the interrupt: plaintext correct, seq_num_dec advanced", hal_aes_gcm_dma_irq_decrypt(&c, ct, cl, ad, 7, out, &pl) == CRYPTO_OK && pl == 120 && !memcmp(out, pt, 120) && c.seq_num_dec == 41);
        c.seq_num_dec = 40; ct[cl - 1] ^= 1;
        CHECK("tampered tag: CRYPTO_ERR_AUTH, seq_num_dec unchanged", hal_aes_gcm_dma_irq_decrypt(&c, ct, cl, ad, 7, out, &pl) == CRYPTO_ERR_AUTH && c.seq_num_dec == 40); }
    engine_end();

    printf("\n[g] level interrupt: DMASR bit 12 is cleared BEFORE the fd is re-enabled (wait and pre-job drain)\n");
    engine(50, 400, NULL); ORDER_ENGINE(); scenario(4000, 0, 1); make_ctx(&c, 9);
    CHECK("wait: encrypt through the interrupt, correct", run_enc(&c, 100, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    usleep(20000);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...no re-enable with the level still high (rearm_high 0), one interrupt, no spurious wake, no false missed", atomic_load(&U.rearm_high) == 0 && atomic_load(&U.reenable_high) == 0 && atomic_load(&U.reenable_calls) == 2 && atomic_load(&U.fired) == 1 && st.spurious == 0 && st.missed == 0);
    engine_end();
    engine(50, 400, NULL); ORDER_ENGINE(); scenario(3000, 0, 1); make_ctx(&c, 10);
    atomic_store(&U.enabled, 1); atomic_store(&fk_done, 1); fake_uio_fire(&U);   /* leftover of an earlier job: bit 12 set, event pending */
    usleep(5000);
    CHECK("pre-job drain: encrypt after a leftover is correct", run_enc(&c, 100, 0, &match, hal_aes_gcm_dma_irq_encrypt) == CRYPTO_OK && match);
    usleep(20000);
    hal_aes_gcm_dma_irq_get_stats(&st);
    CHECK("  ...arm cleared bit 12 before re-enabling (rearm_high 0), the wake-up was the job's own (irq 1, spurious 0)", atomic_load(&U.rearm_high) == 0 && atomic_load(&U.reenable_high) == 0 && atomic_load(&U.reenable_calls) == 2 && st.irq == 1 && st.spurious == 0);
    engine_end();

    printf("\npolling is still the default\n");
    engine(50, 400, NULL); scenario(1500, 0, 1); make_ctx(&c, 8);
    CHECK("hal_aes_gcm_dma_encrypt (polling): correct result", run_enc(&c, 96, 0, &match, hal_aes_gcm_dma_encrypt) == CRYPTO_OK && match);
    CHECK("  ...IOC_IrqEn NOT set, the UIO device never touched (no arm, no re-arm)", (atomic_load(&fk_s2mm_dmacr) & (1u << 12)) == 0 && atomic_load(&U.rearms) == 0);
    engine_end();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
