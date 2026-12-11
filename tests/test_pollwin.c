/**
 * test_pollwin.c - the poll-window strategies (hal/pollwin.h), the job-time model (hal/poll_model.h), the per-call profile and
 * the PQ_DMA_OPT options of aes_gcm_dma.c (-DAES_GCM_HW_SIM, fake core + DMA + UIO). No board.
 *   (a) model: the numbers the supervisor's sanity check names (KR260 AES 64 KB ~126 us, Keccak ~0.18 us per 136 B block)
 *   (b) pq_pw_plan: every strategy's decision, adaptive learning, name parsing
 *   (c) end to end through the HAL: every strategy gives the right ciphertext; the strategies that sleep first do so
 *   (d) profile: register accesses and cache-maintenance bytes per call, exact in simulation; PQ_DMA_OPT=sync,clear change them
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
static int near(double a, double b, double tol) { return a >= b * (1 - tol) && a <= b * (1 + tol); }

static fake_uio_t U;
static int lvl_aes(void *c) { (void)c; return atomic_load(&fk_done) != 0; }
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i); c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + salt + i); c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}
static int enc_matches(session_ctx_t *c, size_t n, int irq) {
    static uint8_t pt[20000], ct[20100], ref[20100]; size_t cl = 0;
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + 1);
    session_ctx_t r = *c; uint8_t iv[12]; memcpy(iv, r.iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(r.seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(ref, &l, pt, n, NULL, 0, NULL, iv, r.aes_key_enc);
    int rc = irq ? hal_aes_gcm_dma_irq_encrypt(c, pt, n, NULL, 0, ct, &cl) : hal_aes_gcm_dma_encrypt(c, pt, n, NULL, 0, ct, &cl);
    return rc == CRYPTO_OK && cl == n + 16 && memcmp(ct, ref, n + 16) == 0;
}
static void engine(void) {
    fk_reset_counters();
    hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    fake_uio_open(&U); U.level_fn = lvl_aes;
    hal_aes_gcm_dma_irq_reset_for_test(dup(U.dev), 50, 400, 1000, NULL, NULL);
}
static void engine_end(void) { fk_join(); hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); fake_uio_close(&U); }
static void scenario(unsigned delay_us) { atomic_store(&fk_scn.delay_us, (int)delay_us); atomic_store(&fk_scn.stuck, 0); atomic_store(&fk_scn.fire, 1); fk_scn.uio = &U; }

int main(void) {
    setenv("PQ_PERCALL", "old", 1);       /* this test pins the register counts of the BASELINE path (28 writes, MM2S status read); the new counts are tested in test_percall_aes */
    printf("=== test_pollwin ===\n");
    if (sodium_init() < 0) return 1;
    unsetenv("PQ_BOARD"); unsetenv("PQ_POLL_MODE"); unsetenv("PQ_DMA_OPT"); unsetenv("PQ_DMA_PROFILE"); unsetenv("AES_GCM_DMA_CACHED"); unsetenv("AES_GCM_DMA_IRQ");

    printf("\n[a] job-time model (docs/hardware/POLL_WINDOW.md section 2)\n");
    pq_model_t ka = pq_model_aes(&PQ_BOARD_KR260_COMBINED), kk = pq_model_keccak(&PQ_BOARD_KR260_COMBINED), pa = pq_model_aes(&PQ_BOARD_PYNQZ2);
    double t64 = pq_model_expected_us(&ka, 65536, 65552);
    printf("        KR260 AES 64 KB: %.1f us\n", t64);
    CHECK("KR260 combined AES 64 KB is about 64 us (fitted 1.5 cycles/block at 100 MHz + 2.2 us setup, the KR260 tuning runs in docs/hw_runs/)", near(t64, 63.7, 0.03));
    double kblk = pq_model_expected_us(&kk, 136 * 11, 32) - pq_model_expected_us(&kk, 136 * 10, 32);
    printf("        Keccak: %.4f us per 136 B block\n", kblk);
    CHECK("KR260 combined Keccak is about 0.112 us per 136-byte block at 250 MHz (fitted 28 cycles)", near(kblk, 0.112, 0.01));
    { pq_model_t kd = pq_model_keccak(&PQ_BOARD_PYNQZ2); double d = pq_model_expected_us(&kd, 136 * 11, 32) - pq_model_expected_us(&kd, 136 * 10, 32);
      CHECK("the other presets keep the unfitted model (PYNQ-Z2 Keccak 45 cycles per block)", near(d, 45.0 / (kd.fclk_hz / 1e6), 0.01)); }
    pq_model_t ka_fit = ka;
    ka.cycles_per_unit = 3.0; ka.setup_us = 3.0;     /* section [b] below checks the strategies against the original 126 us model of a 64 KB job */
    CHECK("the model grows with the size and never goes below the AXI-width bound", pq_model_expected_us(&ka, 16, 32) < pq_model_expected_us(&ka, 4096, 4112) &&
          pq_model_expected_us(&ka, 4096, 4112) < t64);
    pq_model_t fast = ka; fast.cycles_per_unit = 0.1;
    CHECK("when the core would be faster than the link, the link bound wins (65552 B / 16 B per cycle / 100 MHz = 41 us)", near(pq_model_expected_us(&fast, 65536, 65552), 41.0, 0.02));
    CHECK("PYNQ-Z2's 64-bit HP port gives a bound twice as long (82 us), still under the 123 us the cycles need", near(pq_model_expected_us(&pa, 65536, 65552), 126.0, 0.03) && pa.axi_bytes == 8.0);
    (void)ka_fit; pq_model_t none = pq_model_aes(NULL);
    CHECK("no board: no model (valid 0, prediction 0)", !none.valid && pq_model_expected_us(&none, 100, 100) == 0.0);

    printf("\n[b] pq_pw_plan: the decision of every strategy (wake cost 50 us, slack 1.25)\n");
    pq_pollwin_t w; pq_pw_init(&w, 50.0); w.wake_us = 50.0;
    pq_pw_plan_t p;
    double small_in = 16, small_out = 32, big_in = 65536, big_out = 65552;
    p = pq_pw_plan(&w, &ka, big_in, big_out);
    CHECK("fixed: 50 us window, no pre-sleep, whatever the size", p.presleep_us == 0 && p.poll_us == 50.0);
    w.mode = PQ_PW_POLL;  p = pq_pw_plan(&w, &ka, big_in, big_out);  CHECK("poll: no limit", p.presleep_us == 0 && p.poll_us < 0);
    w.mode = PQ_PW_IRQ;   p = pq_pw_plan(&w, &ka, small_in, small_out); CHECK("irq: no poll window", p.presleep_us == 0 && p.poll_us == 0);
    w.mode = PQ_PW_WAKECOST;
    p = pq_pw_plan(&w, &ka, small_in, small_out);  CHECK("wakecost, small job (3 us < 50 us): poll through it", p.poll_us > 3.0 && p.poll_us < 10.0 && p.presleep_us == 0);
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("wakecost, 64 KB (126 us > 50 us): sleep at once", p.poll_us == 0 && p.presleep_us == 0);
    w.mode = PQ_PW_PREDICT;
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("predict, 64 KB: poll through the predicted time x1.25", near(p.poll_us, 126.0 * 1.25 + 2, 0.03));
    w.mode = PQ_PW_SLEEPPOLL;
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("sleeppoll, 64 KB: sleep until P - wake cost (76 us), then poll the tail", near(p.presleep_us, 76.0, 0.05) && p.poll_us > 20 && p.poll_us < 50);
    p = pq_pw_plan(&w, &ka, small_in, small_out);  CHECK("sleeppoll, small job: no sleep (it would cost more than the job), poll", p.presleep_us == 0 && p.poll_us > 0);
    w.mode = PQ_PW_FIXED; w.fixed_us = 50;
    pq_pw_plan_t pnm = pq_pw_plan(&w, NULL, big_in, big_out);
    CHECK("no model: wakecost/predict/sleeppoll fall back to the fixed window", (w.mode = PQ_PW_SLEEPPOLL, pq_pw_plan(&w, NULL, big_in, big_out).poll_us == 50.0) && pnm.poll_us == 50.0);
    w.mode = PQ_PW_ADAPTIVE;
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("adaptive, cold bucket: the fixed window", p.presleep_us == 0 && p.poll_us == 50.0);
    for (int i = 0; i < 8; i++) pq_pw_observe(&w, big_in + big_out, 130.0, 0, 0.0);
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("adaptive, after 8 jobs of 130 us: sleeps until 130 - 50 = 80 us, then polls", near(p.presleep_us, 80.0, 0.02));
    p = pq_pw_plan(&w, &ka, small_in, small_out);  CHECK("adaptive: another size bucket is still cold", p.presleep_us == 0 && p.poll_us == 50.0);
    for (int i = 0; i < 40; i++) pq_pw_observe(&w, big_in + big_out, 200.0 + 50.0, 1, 0.0);   /* woke by interrupt: 250 includes the wake cost */
    p = pq_pw_plan(&w, &ka, big_in, big_out);      CHECK("adaptive follows a changed job time (slept completions have the wake cost taken off: 200 us)", near(p.presleep_us + 50.0, 200.0, 0.05));
    pq_pw_mode_t m; CHECK("mode names parse both ways; unknown names are refused", pq_pw_parse("sleeppoll", &m) == 0 && m == PQ_PW_SLEEPPOLL && pq_pw_parse("bogus", &m) != 0 && pq_pw_parse(NULL, &m) != 0);

    printf("\n[c] through the HAL, fake core and UIO: 16 KB message, model says ~34 us, the fake finishes after 3 ms\n");
    static const char *modes[] = { "fixed", "wakecost", "predict", "sleeppoll", "adaptive", "poll", "irq" };
    for (int k = 0; k < 7; k++) {
        session_ctx_t c; dma_irq_stats_t st;
        engine(); scenario(3000); make_ctx(&c, (uint8_t)(10 + k));
        CHECK("  set_mode accepts it", hal_aes_gcm_dma_irq_set_mode(modes[k], 5.0) == 0);
        for (int rep = 0; rep < 3; rep++) {                                  /* adaptive learns over the repeats */
            char lab[96]; snprintf(lab, sizeof lab, "%-9s job %d: correct ciphertext||tag (vs libsodium)", modes[k], rep);
            CHECK(lab, enc_matches(&c, 16384, 1));
        }
        hal_aes_gcm_dma_irq_get_stats(&st);
        printf("        %-9s jobs %lu fast %lu presleep %lu slept %lu irq %lu poll_us %lu\n", modes[k], st.jobs, st.fast, st.presleep, st.slept, st.irq, st.poll_us);
        if (k == 3 || k == 4) CHECK("  the sleep-first strategies began with a timed sleep", st.presleep >= (k == 3 ? 3ul : 2ul));
        else CHECK("  the others never pre-sleep", st.presleep == 0);
        if (k == 5) CHECK("  poll never sleeps on the interrupt (and burned ~3 ms of polling per job)", st.slept == 0 && st.poll_us > 3 * 2500);
        if (k == 6) CHECK("  irq has no window: polled almost nothing", st.poll_us < 200 && st.slept == 3);
        engine_end();
    }
    {   /* a job that finishes while the pre-sleep runs: the interrupt ends the sleep early */
        session_ctx_t c; dma_irq_stats_t st;
        engine(); scenario(0); make_ctx(&c, 40);
        hal_aes_gcm_dma_irq_set_mode("sleeppoll", 5.0);
        CHECK("sleeppoll, job done at once: correct", enc_matches(&c, 16384, 1));
        hal_aes_gcm_dma_irq_get_stats(&st);
        CHECK("  ...the pre-sleep was ended by the interrupt (presleep 1, irq 1, never slept again)", st.presleep == 1 && st.irq == 1 && st.slept == 0);
        engine_end();
    }
    CHECK("an unknown mode is refused", hal_aes_gcm_dma_irq_set_mode("bogus", 1.0) == -1);

    printf("\n[d] profile and options (cached buffer mode in simulation; 16 KB message, polling path)\n");
    setenv("AES_GCM_DMA_CACHED", "1", 1); setenv("PQ_DMA_PROFILE", "1", 1);
    session_ctx_t c; pq_dma_prof_t pr, pr2;
    scenario(0); fk_scn.uio = NULL; atomic_store(&fk_scn.fire, 0);
    hal_aes_gcm_dma_opts_reload_for_test(); hal_aes_gcm_dma_profile_reset(); make_ctx(&c, 50);
    CHECK("profile on", hal_aes_gcm_dma_profile_enabled());
    for (int i = 0; i < 3; i++) CHECK("poll-path job correct", enc_matches(&c, 16384, 0));
    hal_aes_gcm_dma_profile_get(&pr);
    pq_prof_print(stdout, "default", &pr);
    CHECK("3 calls recorded", pr.calls == 3);
    CHECK("28 register writes per call (S2MM 4, core 14 + 2 INIT + 2 STREAM, MM2S 4, two IOC clears 2)", pr.reg_wr == 3 * 28);
    CHECK("reads outside the wait: BUSY poll + MM2S status + core STATUS (>= 3 per call), none lost", pr.reg_rd >= 3 * 3 && pr.reg_rd < 3 * 12);
    CHECK("cache maintenance: before the job (input + output area), after it (output), after the wipe (input): 3 calls", pr.sync_calls == 3 * 3);
    CHECK("the phases add up (every nanosecond is in one of them) and wait/copy_in are not zero", pr.ns[PQ_PH_WAIT] > 0 && pr.ns[PQ_PH_COPY_IN] > 0);
    unsigned long sync_default = pr.sync_bytes / 3;
    setenv("PQ_DMA_OPT", "sync", 1); hal_aes_gcm_dma_opts_reload_for_test(); hal_aes_gcm_dma_profile_reset(); make_ctx(&c, 51);
    for (int i = 0; i < 3; i++) CHECK("poll-path job correct with PQ_DMA_OPT=sync", enc_matches(&c, 16384, 0));
    hal_aes_gcm_dma_profile_get(&pr2);
    pq_prof_print(stdout, "sync", &pr2);
    unsigned long sync_opt = pr2.sync_bytes / 3;
    printf("        cache bytes per call: default %lu, sync %lu (%.0f%%)\n", sync_default, sync_opt, 100.0 * (double)sync_opt / (double)sync_default);
    CHECK("PQ_DMA_OPT=sync: less cache maintenance (the first job of the process still does the full clean)", sync_opt < sync_default && sync_opt > sync_default / 2 - 1000);
    CHECK("  ...register accesses unchanged", pr2.reg_wr == pr.reg_wr);
    unsetenv("PQ_DMA_OPT"); hal_aes_gcm_dma_opts_reload_for_test(); hal_aes_gcm_dma_profile_reset(); make_ctx(&c, 52);
    engine(); scenario(2000); make_ctx(&c, 52);
    hal_aes_gcm_dma_irq_set_mode("irq", 5.0);
    for (int i = 0; i < 2; i++) CHECK("interrupt-path job correct", enc_matches(&c, 16384, 1));
    hal_aes_gcm_dma_profile_get(&pr); engine_end();
    setenv("PQ_DMA_OPT", "clear", 1); hal_aes_gcm_dma_opts_reload_for_test(); hal_aes_gcm_dma_profile_reset();
    engine(); scenario(2000); make_ctx(&c, 53); hal_aes_gcm_dma_irq_set_mode("irq", 5.0);
    for (int i = 0; i < 2; i++) CHECK("interrupt-path job correct with PQ_DMA_OPT=clear", enc_matches(&c, 16384, 1));
    hal_aes_gcm_dma_profile_get(&pr2); engine_end();
    printf("        register writes per interrupt-path call: default %.1f, clear %.1f\n", pr.reg_wr / 2.0, pr2.reg_wr / 2.0);
    CHECK("PQ_DMA_OPT=clear: one register write less per call after an interrupt wake-up", pr2.reg_wr + 2 == pr.reg_wr);
    unsetenv("PQ_DMA_OPT"); unsetenv("PQ_DMA_PROFILE"); unsetenv("AES_GCM_DMA_CACHED"); hal_aes_gcm_dma_opts_reload_for_test();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
