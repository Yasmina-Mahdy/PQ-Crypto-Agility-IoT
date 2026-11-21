/**
 * test_aes_sreset.c - AES core ID / VERSION classify, SOFT RESET (CTRL bit 5) and the DMA recovery order
 * (hal/aes_gcm_dma.c in simulation, #included so its statics are visible) against the AES fake of fake_aes_dma.h:
 * ID/VERSION read-only, CTRL write-only with 0->1 edge commands, soft reset clears CTRL + results but keeps key/nonce/
 * lengths, BUSY high for a few polls. Same shape as test_keccak_sreset.c.
 *   (a) gating: issued only for ID MATCH + VERSION bit 0, and the write is bit 5 ALONE; skipped for every other class,
 *       VERSION bit 0 clear, and an old bitstream whose 0x7C aliases a register with bit 0 set
 *   (b) timeout  (c) kept / cleared state  (d) recovery order: both DMA resets, status clears, soft reset, then the re-probe
 *   (e) the next job works after a soft reset (the 0->1 edge fires, decrypt and stream are rewritten)
 *   (f) soft reset timeout: the job fails, software fallback, re-probe backoff  (g) no soft reset for a non-gated core
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#define AES_GCM_HW_SIM 1
#include "hal.h"
#include "fake_aes_dma.h"
#include "../hal/aes_gcm_dma.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

#define ID_OK  0x4147434Du
#define VER_OK 0x00010001u

static fake_uio_t U;
static int lvl_aes(void *c) { (void)c; return atomic_load(&fk_done) != 0; }
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, NULL, 0, NULL, iv, c->aes_key_enc);
}
static void scenario(unsigned delay_us, int stuck, int fire) {
    atomic_store(&fk_scn.delay_us, (int)delay_us); atomic_store(&fk_scn.stuck, stuck); atomic_store(&fk_scn.fire, fire); fk_scn.uio = &U;
}
static void engine(unsigned floor_ms) {
    fk_reset_counters();
    hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    fake_uio_open(&U); U.level_fn = lvl_aes;
    hal_aes_gcm_dma_irq_reset_for_test(dup(U.dev), 50, floor_ms, 1000, NULL, NULL);
}
static void engine_end(void) { fk_join(); hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); fake_uio_close(&U); }
static void chip(uint32_t id, uint32_t ver) {            /* which core the fake is, and a clean slate */
    fk_id = id; fk_ver = ver;
    atomic_store(&fk_sr_stuck, 0); atomic_store(&fk_busy_polls, 0); atomic_store(&fk_sr_count, 0); atomic_store(&fk_sr_last, 0);
    atomic_store(&fk_ctrl_prev, 0); fk_ev_clear();
}
static int enc_job(session_ctx_t *c, size_t n, int *match) {
    static uint8_t pt[300], ct[400], ref[400]; size_t cl = 0;
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 5 + 3);
    session_ctx_t r = *c;
    int rc = hal_aes_gcm_dma_irq_encrypt(c, pt, n, NULL, 0, ct, &cl);
    ref_encrypt(&r, pt, n, ref);
    *match = rc == CRYPTO_OK && cl == n + 16 && memcmp(ct, ref, n + 16) == 0;
    return rc;
}
static const char *after(const char *hay, const char *needle) { const char *p = strstr(hay, needle); return p ? p + strlen(needle) : NULL; }

static atomic_ullong fake_clock;
static uint64_t clock_ms(void) { return atomic_load(&fake_clock); }
static int axi_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol); }

int main(void) {
    printf("=== test_aes_sreset ===\n");
    if (sodium_init() < 0) return 1;
    unsetenv("AES_GCM_DMA_IRQ"); unsetenv("PQ_BOARD"); unsetenv("PQ_ID_CHECK"); unsetenv("AES_GCM_REPROBE");
    session_ctx_t c; int match; dma_dev_t d;

    printf("\n[a] gating: soft reset only for ID MATCH + VERSION bit 0, written as bit 5 alone\n");
    CHECK("constants as B's RTL: ID 0x78, VERSION 0x7C, CTRL 0x40 bit 5 / decrypt bit 3 / stream bit 4, STATUS bit 4 = BUSY",
          AES_REG_ID == 0x78 && AES_REG_VERSION == 0x7C && AES_REG_CTRL == 0x40 && AES_CTRL_SOFT_RESET == (1u << 5) &&
          AES_CTRL_DECRYPT == (1u << 3) && AES_CTRL_STREAM == (1u << 4) && AES_STATUS_BUSY == (1u << 4) && AES_VERSION_SOFT_RESET == 1u && AES_ID_AGCM == ID_OK);
    chip(ID_OK, VER_OK);
    CHECK("dev_open stores the class and VERSION", dev_open(&d) == CRYPTO_OK && d.id_class == PQ_ID_MATCH && d.version == VER_OK);
    CHECK("MATCH + VERSION bit 0: soft reset done (CRYPTO_OK)", core_soft_reset(&d) == CRYPTO_OK);
    CHECK("  ...one write, and it is exactly 0x20 (bit 5 alone), BUSY was polled until it read 0", atomic_load(&fk_sr_count) == 1 && atomic_load(&fk_sr_last) == 0x20u && atomic_load(&fk_busy_polls) == 0);
    struct { uint32_t id, ver; const char *why; } skip[] = {
        { 0,            VER_OK,     "old bitstream: ID reads 0 (ABSENT)" },
        { 0xFFFFFFFFu,  VER_OK,     "ID 0xFFFFFFFF (ABSENT)" },
        { 0x4D434741u,  VER_OK,     "BYTESWAPPED ID (MCGA)" },
        { 0xDEADBEEFu,  VER_OK,     "UNKNOWN ID" },
        { 0x00000010u,  0x00000001u,"old bitstream: 0x78/0x7C alias a register, VERSION bit 0 set by accident" },
        { ID_OK,        0x00010000u,"MATCH but VERSION bit 0 clear" },
        { ID_OK,        0u,         "MATCH but VERSION 0" },
    };
    for (unsigned i = 0; i < sizeof skip / sizeof *skip; i++) {
        char lab[160]; chip(skip[i].id, skip[i].ver);
        dev_open(&d);
        int r = core_soft_reset(&d);
        snprintf(lab, sizeof lab, "%s: skipped (returns 1), nothing written to CTRL", skip[i].why);
        CHECK(lab, r == 1 && atomic_load(&fk_sr_count) == 0 && strchr(fk_ev, 'R') == NULL);
    }
    chip(0, 0);
    CHECK("ID ABSENT with PQ_ID_CHECK=warn still opens (warn-only)", (setenv("PQ_ID_CHECK", "warn", 1), dev_open(&d) == CRYPTO_OK && d.id_class == PQ_ID_ABSENT));
    unsetenv("PQ_ID_CHECK");

    printf("\n[b] timeout\n");
    chip(ID_OK, VER_OK); dev_open(&d); atomic_store(&fk_sr_stuck, 1);
    int64_t t0 = now_ms(); int r = core_soft_reset(&d); int64_t took = now_ms() - t0;
    CHECK("BUSY never clears: CRYPTO_ERR_BACKEND after the 10 ms timeout, not before, not forever", r == CRYPTO_ERR_BACKEND && took >= SRESET_TIMEOUT_MS && took < 500);
    atomic_store(&fk_sr_stuck, 0);

    printf("\n[c] what the soft reset keeps and clears\n");
    chip(ID_OK, VER_OK); dev_open(&d);
    uint8_t keybefore[32]; gcm_words(&d, AES_REG_KEY0, (const uint8_t *)"0123456789abcdef0123456789abcdef", 8);
    gcm_wr(&d, AES_REG_AAD_LEN, 7); gcm_wr(&d, AES_REG_MSG_LEN, 99); gcm_cmd(&d, AES_CTRL_INIT | AES_CTRL_DECRYPT);
    memcpy(keybefore, fk_key, 32);
    uint32_t aad_b = fk_aad_len, msg_b = fk_msg_len; uint8_t nonce_b[12]; memcpy(nonce_b, fk_nonce, 12);
    atomic_store(&fk_result_valid, 1);
    CHECK("(setup) decrypt flag set by INIT|DECRYPT", fk_decrypt == 1);
    core_soft_reset(&d);
    CHECK("KEY, NONCE, AAD_LEN, MSG_LEN kept", !memcmp(fk_key, keybefore, 32) && !memcmp(fk_nonce, nonce_b, 12) && fk_aad_len == aad_b && fk_msg_len == msg_b && aad_b == 7 && msg_b == 99);
    CHECK("CTRL cleared (decrypt gone) and result state cleared", fk_decrypt == 0 && atomic_load(&fk_ctrl_prev) == 0 && atomic_load(&fk_result_valid) == 0);
    CHECK("CTRL is write-only: reading it returns nothing useful", gcm_rd(&d, AES_REG_CTRL) == 0);
    uint32_t idb = fk_id; gcm_wr(&d, AES_REG_ID, 0x11111111u); gcm_wr(&d, AES_REG_VERSION, 0x22222222u);
    CHECK("ID and VERSION are read-only", gcm_rd(&d, AES_REG_ID) == idb && gcm_rd(&d, AES_REG_VERSION) == VER_OK);

    printf("\n[d] recovery order after a failed job: both DMA resets, status clears, soft reset, then the re-probe (hal.c)\n");
    {
        setenv("AES_GCM_DMA_IRQ", "1", 1); setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);
        hal_set_hw_backends_for_test(axi_enc, axi_dec, NULL, NULL, NULL);
        hal_set_clock_for_test(clock_ms); atomic_store(&fake_clock, 50000);
        hal_reset_stats();
        chip(ID_OK, VER_OK); engine(30); scenario(0, 1, 0); make_ctx(&c, 6);
        { static uint8_t pt[48]; static uint8_t ct[80]; size_t cl = 0, hl; (void)hl;
          int rc = hal_aes_gcm_encrypt(&c, pt, 48, NULL, 0, ct, &cl);
          hal_stats_t hs; hal_get_stats(&hs);
          CHECK("stuck DMA: the call still succeeds (software), the hardware failure is recorded", rc == CRYPTO_OK && hs.sw_fallback_enc == 1 && hs.dma_enc == 0); }
        const char *rec = strstr(fk_ev, "mnccR");
        CHECK("recovery events are exactly m n c c R: MM2S reset, S2MM reset, status clear x2, soft reset", rec != NULL && atomic_load(&fk_sr_count) == 1 && atomic_load(&fk_sr_last) == 0x20u);
        CHECK("  ...the soft reset is the LAST step (nothing after it until the re-probe)", rec && *(rec + 5) == '\0');
        scenario(3000, 0, 1);                                                      /* the hardware answers again */
        atomic_store(&fake_clock, 51000);                                          /* 1 s later: the re-probe is due */
        static uint8_t pt2[48]; static uint8_t ct2[80]; size_t cl2 = 0;
        int rc2 = hal_aes_gcm_encrypt(&c, pt2, 48, NULL, 0, ct2, &cl2);
        const char *rp = rec ? after(rec, "R") : NULL;
        CHECK("then the re-probe: an INIT follows the soft reset, the known-answer test passes, AES is back on the DMA", rc2 == CRYPTO_OK && rp && strchr(rp, 'I') && hal_reprobe_count() == 1);
        engine_end();
        hal_set_clock_for_test(NULL); unsetenv("AES_GCM_DMA_IRQ"); hal_set_hw_backend_for_test(NULL, NULL);
    }

    printf("\n[e] the next job works after a soft reset: the 0->1 edge fires, decrypt and stream are rewritten\n");
    chip(ID_OK, VER_OK); engine(30); scenario(0, 1, 0); make_ctx(&c, 7);
    { static uint8_t pt[40] = "x", ct[80]; size_t cl;
      CHECK("a stuck job fails with CRYPTO_ERR_BACKEND and a soft reset follows", hal_aes_gcm_dma_irq_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_BACKEND && atomic_load(&fk_sr_count) == 1); }
    scenario(2500, 0, 1);
    int launches = atomic_load(&fk_stream_launches);
    CHECK("encrypt right after it: correct result", enc_job(&c, 100, &match) == CRYPTO_OK && match);
    CHECK("  ...STREAM fired again (edge detected after CTRL was cleared), decrypt was NOT set for it", atomic_load(&fk_stream_launches) == launches + 1 && atomic_load(&fk_decrypt_seen_at_stream) == 0);
    {   static uint8_t pt[120], ct[140], out[140]; size_t cl = 136, pl = 0;
        for (int i = 0; i < 120; i++) pt[i] = (uint8_t)(i + 9);
        session_ctx_t e = c; e.seq_num_enc = 40; ref_encrypt(&e, pt, 120, ct);
        c.seq_num_dec = 40;
        scenario(0, 1, 0);
        { static uint8_t px[40] = "y", cx[80]; size_t cxl; hal_aes_gcm_dma_irq_encrypt(&c, px, 40, NULL, 0, cx, &cxl); }   /* fail + soft reset again */
        scenario(2500, 0, 1);
        CHECK("decrypt right after a soft reset: plaintext correct", hal_aes_gcm_dma_irq_decrypt(&c, ct, cl, NULL, 0, out, &pl) == CRYPTO_OK && pl == 120 && !memcmp(out, pt, 120));
        CHECK("  ...the driver wrote INIT|DECRYPT afresh (the fake saw decrypt = 1 at STREAM)", atomic_load(&fk_decrypt_seen_at_stream) == 1); }
    engine_end();

    printf("\n[f] soft reset that times out: the job fails, software fallback, re-probe backoff\n");
    {
        setenv("AES_GCM_DMA_IRQ", "1", 1);
        hal_set_hw_backends_for_test(axi_enc, axi_dec, NULL, NULL, NULL);
        hal_set_clock_for_test(clock_ms); atomic_store(&fake_clock, 60000);
        hal_reset_stats();
        chip(ID_OK, VER_OK); engine(30); scenario(0, 1, 0); atomic_store(&fk_sr_stuck, 1); make_ctx(&c, 8);
        static uint8_t pt[48]; static uint8_t ct[80]; size_t cl = 0;
        int rc = hal_aes_gcm_encrypt(&c, pt, 48, NULL, 0, ct, &cl);
        hal_stats_t hs; hal_get_stats(&hs);
        CHECK("the call still succeeds in software; the DMA job counts as failed", rc == CRYPTO_OK && hs.sw_fallback_enc == 1 && hs.dma_enc == 0);
        CHECK("  ...the soft reset was written (once) and timed out; no re-probe yet (backoff running)", atomic_load(&fk_sr_count) == 1 && hal_reprobe_count() == 0);
        atomic_store(&fk_sr_stuck, 0); scenario(3000, 0, 1); atomic_store(&fake_clock, 61000);
        int m; static uint8_t ptb[48]; size_t cb = 0; static uint8_t ctb[80];
        rc = hal_aes_gcm_encrypt(&c, ptb, 48, NULL, 0, ctb, &cb); (void)m;
        CHECK("  ...1 s later the re-probe passes and AES is back on the DMA", rc == CRYPTO_OK && hal_reprobe_count() == 1);
        engine_end();
        hal_set_clock_for_test(NULL); unsetenv("AES_GCM_DMA_IRQ"); hal_set_hw_backend_for_test(NULL, NULL);
    }
    {   /* the direct driver call as well: the failed job reports CRYPTO_ERR_BACKEND */
        chip(ID_OK, VER_OK); engine(30); scenario(0, 1, 0); atomic_store(&fk_sr_stuck, 1); make_ctx(&c, 9);
        static uint8_t pt[40] = "z", ct[80]; size_t cl;
        CHECK("direct hal_aes_gcm_dma_irq_encrypt: CRYPTO_ERR_BACKEND, seq_num_enc unchanged", hal_aes_gcm_dma_irq_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_BACKEND && c.seq_num_enc == 0);
        atomic_store(&fk_sr_stuck, 0); engine_end();
    }

    printf("\n[g] a core that is not gated in: recovery resets the DMA and never writes the soft reset\n");
    chip(0, VER_OK); engine(30); scenario(0, 1, 0); make_ctx(&c, 10);
    { static uint8_t pt[40] = "w", ct[80]; size_t cl;
      CHECK("stuck job fails", hal_aes_gcm_dma_irq_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_BACKEND);
      CHECK("  ...recovery is m n c c, no soft reset", strstr(fk_ev, "mncc") != NULL && strchr(fk_ev, 'R') == NULL && atomic_load(&fk_sr_count) == 0); }
    engine_end();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
