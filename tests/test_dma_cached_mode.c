/**
 * test_dma_cached_mode.c - hal/aes_gcm_dma.c buffer mode (uncached write-combine vs cached), in simulation (#included, so the
 * statics are visible), against the AES fake of fake_aes_dma.h. No hardware.
 *   (a) mode by board and env: AES_GCM_DMA_CACHED unset/empty -> cached only on kr260_combined; pynqz2, kr260 (single design)
 *       and an unknown board -> uncached; =0 -> uncached and =1 -> cached on every board; any other value -> board default;
 *       and the same decision reaches dev_open
 *   (b) cached mode, encrypt and decrypt, message lengths 1..4096 (every length not a multiple of 16 included) and larger ones,
 *       several AAD lengths: the padding bytes after the AAD and after the message are zero when the job starts (the buffer
 *       is pre-filled with garbage), the result matches OpenSSL, and after the call no plaintext (and nothing else the job
 *       used) is left in the buffer
 *   (c) cached mode makes no 32-bit helper access on the data path (memcpy/memset); uncached mode still uses only the helpers
 *   (d) =0 and =1 give the same ciphertext and tag
 *   (e) error path (the fake never completes: timeout): the buffer is wiped after a failed encrypt and a failed decrypt, in
 *       cached and in uncached mode
 *   (f) hal.c picks AXI-Lite or DMA at 17 B with the uncached buffer and at 128 B in cached mode; AES_GCM_DMA_MIN_BYTES wins
 * The cache-maintenance calls are no-ops in simulation (plain memory); the hardware side is checked on the board.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#define AES_GCM_HW_SIM 1
#define PQ_DMABUF_TRACE 1
#include "hal.h"
#include "fake_aes_dma.h"

static unsigned long g_helper_accesses;   /* every hal/dma_buf.h access lands here (PQ_DMABUF_TRACE) */
void pq_dmabuf_trace(const volatile void *addr, unsigned size, int is_write) { (void)addr; (void)size; (void)is_write; g_helper_accesses++; }
#include "../hal/aes_gcm_dma.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- (b) helpers ---- */
static size_t g_al, g_n;                  /* lengths of the job in flight */
static unsigned long g_pad_bad, g_hook_calls;
static void stream_hook(void) {           /* the job starts: the DMA would read the input area now */
    g_hook_calls++;
    size_t pa = PAD16(g_al);
    for (size_t i = g_al; i < pa; i++) if (fk_buf[i]) g_pad_bad++;                       /* AAD padding */
    for (size_t i = pa + g_n; i < pa + PAD16(g_n); i++) if (fk_buf[i]) g_pad_bad++;     /* message padding */
}
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0x40 + salt + i); }
}
static void iv_of(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) {
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i));
}
static int all_zero(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i]) return 0; return 1; }
static size_t used_bytes(size_t al, size_t n) {   /* input area, gap to the 64-byte aligned output, output blocks, tag */
    size_t in_len = PAD16(al) + PAD16(n);
    return ((in_len + 63) & ~(size_t)63) + PAD16(n) + TAG_BYTES;
}
static uint8_t pt[1 << 15], ct[(1 << 15) + 16], ref[(1 << 15) + 16], out[1 << 15], aad[64];

/* one encrypt + one decrypt of length n with AAD length al in the current mode; returns the number of failed checks */
static int round_trip(size_t al, size_t n, uint8_t salt, int do_dec, unsigned long *pad_bad, unsigned long *left_bad) {
    session_ctx_t c; make_ctx(&c, salt);
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + salt + 1) | 1;     /* never zero: a left-over byte is visible */
    for (size_t i = 0; i < al; i++) aad[i] = (uint8_t)(i + 3) | 0x80;
    int bad = 0; size_t cl = 0, pl = 0; uint8_t iv[12];
    memset(fk_buf, 0xEE, sizeof fk_buf);                                          /* garbage everywhere */
    g_al = al; g_n = n;
    unsigned long before = g_pad_bad;
    int rc = hal_aes_gcm_dma_encrypt(&c, pt, n, al ? aad : NULL, al, ct, &cl);
    iv_of(c.iv_seed_enc, 0, iv);
    fk_gcm_encrypt(c.aes_key_enc, iv, aad, al, pt, n, ref, ref + n);
    if (rc != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, n + 16)) bad++;
    if (!all_zero(fk_buf, PAD16(al) + PAD16(n))) { bad++; (*left_bad)++; }          /* plaintext and AAD wiped */
    if (do_dec) {
        memset(fk_buf, 0xEE, sizeof fk_buf);
        rc = hal_aes_gcm_dma_decrypt(&c, ct, n + 16, al ? aad : NULL, al, out, &pl);
        if (rc != CRYPTO_OK || pl != n || memcmp(out, pt, n)) bad++;
        if (!all_zero(fk_buf, used_bytes(al, n))) { bad++; (*left_bad)++; }          /* input, gap and output (plaintext) wiped */
    }
    *pad_bad += g_pad_bad - before;
    return bad;
}

int main(void) {
    printf("=== test_dma_cached_mode ===\n"); setenv("PQ_HW_QUEUE", "0", 1);   /* these tests are about the legacy path; the queue has its own tests */
    if (sodium_init() < 0) return 1;
    unsetenv("AES_GCM_DMA_IRQ"); unsetenv("PQ_ID_CHECK"); unsetenv("AES_GCM_DMA_CACHED"); unsetenv("PQ_BOARD");
    fk_stream_hook = stream_hook;

    printf("\n[a] mode by board and AES_GCM_DMA_CACHED\n");
    static const struct { const pq_board_t *b; const char *name; int def; } boards[] = {
        {&PQ_BOARD_KR260_COMBINED, "kr260_combined", 1}, {&PQ_BOARD_PYNQZ2, "pynqz2", 0}, {&PQ_BOARD_KR260, "kr260 (single design)", 0},
        {NULL, "unknown board", 0}};
    static const struct { const char *env; int forced_to; } envs[] = {{NULL, -1}, {"", -1}, {"0", 0}, {"1", 1}, {"2", -1}, {"yes", -1}, {"10", -1}};
    for (unsigned e = 0; e < sizeof envs / sizeof envs[0]; e++) {
        if (envs[e].env) setenv("AES_GCM_DMA_CACHED", envs[e].env, 1); else unsetenv("AES_GCM_DMA_CACHED");
        for (unsigned k = 0; k < sizeof boards / sizeof boards[0]; k++) {
            int forced = -7; char why[160] = "";
            int got = cached_mode_decide(boards[k].b, &forced, why, sizeof why);
            int want = envs[e].forced_to >= 0 ? envs[e].forced_to : boards[k].def;
            char label[200];
            snprintf(label, sizeof label, "AES_GCM_DMA_CACHED=%-7s %-22s -> %-8s (forced %d) \"%s\"", envs[e].env ? (envs[e].env[0] ? envs[e].env : "\"\"") : "(unset)",
                     boards[k].name, want ? "cached" : "uncached", envs[e].forced_to >= 0, why);
            CHECK(label, got == want && forced == (envs[e].forced_to >= 0));
        }
    }
    /* the decision reaches dev_open (simulation decides at every open) */
    {
        dma_dev_t d;
        unsetenv("AES_GCM_DMA_CACHED");
        pq_board_select("kr260_combined");
        CHECK("dev_open on kr260_combined, env unset: cached", dev_open(&d) == CRYPTO_OK && d.cached == 1);
        pq_board_select("pynqz2");
        CHECK("dev_open on pynqz2, env unset: uncached", dev_open(&d) == CRYPTO_OK && d.cached == 0);
        pq_board_select("kr260");
        CHECK("dev_open on kr260, env unset: uncached", dev_open(&d) == CRYPTO_OK && d.cached == 0);
        setenv("AES_GCM_DMA_CACHED", "1", 1);
        CHECK("dev_open on kr260 with =1: cached", dev_open(&d) == CRYPTO_OK && d.cached == 1);
        pq_board_select("kr260_combined"); setenv("AES_GCM_DMA_CACHED", "0", 1);
        CHECK("dev_open on kr260_combined with =0: uncached", dev_open(&d) == CRYPTO_OK && d.cached == 0);
        unsetenv("AES_GCM_DMA_CACHED");
    }

    printf("\n[a2] uncached copy mode by board and AES_GCM_DMA_COPY (fast = memcpy, word = 32-bit accesses, audit F2)\n");
    {
        static const struct { const pq_board_t *b; const char *name; int def; } cb[] = {
            {&PQ_BOARD_PYNQZ2, "pynqz2", 1}, {&PQ_BOARD_KR260_COMBINED, "kr260_combined", 0}, {&PQ_BOARD_KR260, "kr260 (single design)", 0}, {NULL, "unknown board", 0}};
        static const struct { const char *env; int forced_to; } ce[] = {{NULL, -1}, {"", -1}, {"fast", 1}, {"word", 0}, {"memcpy", -1}, {"1", -1}, {"FAST", -1}};
        for (unsigned e = 0; e < sizeof ce / sizeof ce[0]; e++) {
            if (ce[e].env) setenv("AES_GCM_DMA_COPY", ce[e].env, 1); else unsetenv("AES_GCM_DMA_COPY");
            for (unsigned k = 0; k < sizeof cb / sizeof cb[0]; k++) {
                char why[160] = "", label[200];
                int got = fast_copy_decide(cb[k].b, why, sizeof why), want = ce[e].forced_to >= 0 ? ce[e].forced_to : cb[k].def;
                snprintf(label, sizeof label, "AES_GCM_DMA_COPY=%-7s %-22s -> %-5s \"%s\"", ce[e].env ? (ce[e].env[0] ? ce[e].env : "\"\"") : "(unset)", cb[k].name, want ? "fast" : "word", why);
                CHECK(label, got == want);
            }
        }
        dma_dev_t d; unsetenv("AES_GCM_DMA_COPY"); unsetenv("AES_GCM_DMA_CACHED");
        pq_board_select("pynqz2");         CHECK("dev_open on pynqz2, env unset: uncached + fast copy", dev_open(&d) == CRYPTO_OK && d.cached == 0 && d.fast_copy == 1);
        pq_board_select("kr260");          CHECK("dev_open on kr260, env unset: uncached + word-wise copy (F2 unchanged)", dev_open(&d) == CRYPTO_OK && d.cached == 0 && d.fast_copy == 0);
        pq_board_select("kr260_combined"); CHECK("dev_open on kr260_combined, env unset: cached, fast_copy 0", dev_open(&d) == CRYPTO_OK && d.cached == 1 && d.fast_copy == 0);
        pq_board_select("pynqz2"); setenv("AES_GCM_DMA_COPY", "word", 1);
        CHECK("dev_open on pynqz2 with =word: word-wise copy", dev_open(&d) == CRYPTO_OK && d.fast_copy == 0);
        setenv("AES_GCM_DMA_CACHED", "1", 1);
        CHECK("dev_open on pynqz2 cached with =fast: cached wins, fast_copy 0", (setenv("AES_GCM_DMA_COPY", "fast", 1), dev_open(&d) == CRYPTO_OK && d.cached == 1 && d.fast_copy == 0));
        unsetenv("AES_GCM_DMA_COPY"); unsetenv("AES_GCM_DMA_CACHED");
    }

    printf("\n[b] cached mode (kr260_combined default): padding zero at job start, result vs OpenSSL, nothing left after\n");
    pq_board_select("kr260_combined"); unsetenv("AES_GCM_DMA_CACHED");
    {
        unsigned long pad_bad = 0, left_bad = 0; int fails = 0, jobs = 0;
        static const size_t als[] = {0, 1, 13, 16, 17};
        g_hook_calls = 0;
        for (size_t n = 1; n <= 4096; n++) { fails += round_trip(als[n % 5], n, (uint8_t)n, 1, &pad_bad, &left_bad); jobs += 2; }
        static const size_t big[] = {4097, 5000, 8191, 8192, 12345, 16383, 16384};          /* decrypt in the fake: up to 16 KiB */
        for (unsigned i = 0; i < sizeof big / sizeof big[0]; i++) { fails += round_trip(als[i % 5], big[i], (uint8_t)i, 1, &pad_bad, &left_bad); jobs += 2; }
        static const size_t bigger[] = {20000, 24575, 32000};                                 /* encrypt only (fits the 64 KiB fake buffer) */
        for (unsigned i = 0; i < sizeof bigger / sizeof bigger[0]; i++) { fails += round_trip(als[i % 5], bigger[i], (uint8_t)(i + 9), 0, &pad_bad, &left_bad); jobs++; }
        char l[160];
        snprintf(l, sizeof l, "%d jobs (lengths 1..4096 and 10 larger, AAD 0/1/13/16/17): every result correct", jobs);
        CHECK(l, fails == (int)left_bad);
        snprintf(l, sizeof l, "padding bytes zero when every job started (%lu jobs seen by the fake, %lu non-zero pad bytes)", g_hook_calls, pad_bad);
        CHECK(l, pad_bad == 0 && g_hook_calls == (unsigned long)jobs);
        snprintf(l, sizeof l, "no plaintext / job data left in the buffer after any call (%lu calls with left-over bytes)", left_bad);
        CHECK(l, left_bad == 0);
    }

    printf("\n[c] copy method on the data path\n");
    {
        unsigned long pad_bad = 0, left_bad = 0;
        pq_board_select("kr260_combined"); unsetenv("AES_GCM_DMA_CACHED");
        g_helper_accesses = 0;
        round_trip(13, 1000, 5, 1, &pad_bad, &left_bad);
        CHECK("cached: no 32-bit helper access (memcpy/memset only)", g_helper_accesses == 0);
        setenv("AES_GCM_DMA_CACHED", "0", 1);
        g_helper_accesses = 0;
        int bad = round_trip(13, 1000, 5, 1, &pad_bad, &left_bad);
        CHECK("uncached (=0): the 32-bit helpers are used, result correct, buffer wiped", g_helper_accesses > 0 && bad == 0 && left_bad == 0);
        unsetenv("AES_GCM_DMA_CACHED");
    }

    printf("\n[d] =0 and =1 give the same ciphertext and tag\n");
    {
        static uint8_t c0[5000], c1[5000];
        session_ctx_t a, b; size_t l0 = 0, l1 = 0;
        for (size_t i = 0; i < 4097; i++) pt[i] = (uint8_t)(i * 3 + 1);
        make_ctx(&a, 9); make_ctx(&b, 9);
        setenv("AES_GCM_DMA_CACHED", "0", 1); int r0 = hal_aes_gcm_dma_encrypt(&a, pt, 4097, aad, 17, c0, &l0);
        setenv("AES_GCM_DMA_CACHED", "1", 1); int r1 = hal_aes_gcm_dma_encrypt(&b, pt, 4097, aad, 17, c1, &l1);
        unsetenv("AES_GCM_DMA_CACHED");
        CHECK("4097 B + 17 B AAD: identical output in both modes", r0 == CRYPTO_OK && r1 == CRYPTO_OK && l0 == l1 && memcmp(c0, c1, l0) == 0);
    }

    printf("\n[e] error path (the fake never completes: timeout) wipes the buffer\n");
    {
        static const char *modes[2] = {"1", "0"};
        for (int m = 0; m < 2; m++) {
            setenv("AES_GCM_DMA_CACHED", modes[m], 1);
            session_ctx_t c; make_ctx(&c, 3); size_t cl = 0, pl = 0;
            size_t al = 13, n = 777;
            for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i | 1);
            atomic_store(&fk_scn.stuck, 1); fk_reset_counters();
            memset(fk_buf, 0xEE, sizeof fk_buf);
            int rc = hal_aes_gcm_dma_encrypt(&c, pt, n, aad, al, ct, &cl);
            char l[160];
            snprintf(l, sizeof l, "%s: encrypt times out (CRYPTO_ERR_BACKEND), seq_num unchanged, input area wiped", m == 0 ? "cached" : "uncached");
            CHECK(l, rc == CRYPTO_ERR_BACKEND && c.seq_num_enc == 0 && all_zero(fk_buf, PAD16(al) + PAD16(n)));
            fk_reset_counters();
            memset(fk_buf, 0xEE, sizeof fk_buf);
            rc = hal_aes_gcm_dma_decrypt(&c, ref, n + 16, aad, al, out, &pl);       /* the fake writes plaintext, then never completes */
            snprintf(l, sizeof l, "%s: decrypt times out, everything the job used (incl. the plaintext output) wiped", m == 0 ? "cached" : "uncached");
            CHECK(l, rc == CRYPTO_ERR_BACKEND && c.seq_num_dec == 0 && all_zero(fk_buf, used_bytes(al, n)));
            atomic_store(&fk_scn.stuck, 0); fk_reset_counters();
        }
        unsetenv("AES_GCM_DMA_CACHED");
    }

    printf("\n[f] hal.c AXI-Lite/DMA threshold: 17 B uncached, 128 B in cached mode, AES_GCM_DMA_MIN_BYTES wins\n");
    {
        /* hal.c with an AXI-Lite stand-in (software) and the REAL DMA backend in simulation; the path is read from hal_get_stats */
        static const struct { const char *board; const char *env_min; size_t n; int want_dma; const char *what; } cases[] = {
            {"kr260_combined", NULL, 100, 0, "kr260_combined (cached), 100 B -> AXI-Lite (below 128)"},
            {"kr260_combined", NULL, 127, 0, "kr260_combined (cached), 127 B -> AXI-Lite"},
            {"kr260_combined", NULL, 128, 1, "kr260_combined (cached), 128 B -> DMA"},
            {"kr260_combined", "17", 100, 1, "kr260_combined with AES_GCM_DMA_MIN_BYTES=17, 100 B -> DMA (env wins)"},
            {"kr260_combined", "4096", 1000, 0, "kr260_combined with AES_GCM_DMA_MIN_BYTES=4096, 1000 B -> AXI-Lite (env wins)"},
            {"kr260", NULL, 100, 1, "kr260 (uncached), 100 B -> DMA (threshold 17 as before)"},
            {"kr260", NULL, 16, 0, "kr260 (uncached), 16 B -> AXI-Lite"},
        };
        unsetenv("AES_GCM_DMA_CACHED");
        for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            pq_board_select(cases[i].board);
            if (cases[i].env_min) setenv("AES_GCM_DMA_MIN_BYTES", cases[i].env_min, 1); else unsetenv("AES_GCM_DMA_MIN_BYTES");
            hal_set_hw_backends_for_test(hal_aes_gcm_sw_encrypt, hal_aes_gcm_sw_decrypt, NULL, NULL, NULL);   /* re-reads env, re-probes */
            hal_hw_lock_reset_for_test(0);
            session_ctx_t c; make_ctx(&c, 7); size_t cl = 0;
            for (size_t k = 0; k < cases[i].n; k++) pt[k] = (uint8_t)(k + 1);
            hal_reset_stats();
            int ok = 1;
            for (int r = 0; r < 2; r++) ok &= hal_aes_gcm_encrypt(&c, pt, cases[i].n, NULL, 0, ct, &cl) == CRYPTO_OK;   /* 2nd call: after the probe */
            hal_stats_t s; hal_get_stats(&s);
            int on_dma = s.dma_enc == 2 && s.axi_enc == 0, on_axi = s.axi_enc == 2 && s.dma_enc == 0;
            CHECK(cases[i].what, ok && (cases[i].want_dma ? on_dma : on_axi));
        }
        unsetenv("AES_GCM_DMA_MIN_BYTES");
        hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);   /* restore (leaves the lock file off: no hardware here) */
    }

    (void)fk_ev_clear; (void)fake_uio_open; (void)fake_uio_close; (void)fake_uio_order_hook;   /* shared fake helpers this test does not use */
    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
