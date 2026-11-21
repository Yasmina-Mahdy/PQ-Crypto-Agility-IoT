/*
 * tests/hw_crypto_api_crosscheck.c — BOARD-ONLY check of aead_encrypt/aead_decrypt (real crypto_api) with
 * BACKEND_HW against BACKEND_SW. Not part of the ctest gate (needs root, /dev/mem, a loaded bitstream, and for
 * the DMA path u-dma-buf with sync_mode 2).
 *
 * Build (board, repo root; same style as bench/bench_hw_backends.c):
 *   SOD=extern/libsodium/src/libsodium; OQS=extern/liboqs
 *   gcc -O2 -Wall -o hw_crypto_api_crosscheck tests/hw_crypto_api_crosscheck.c Crypto/src/crypto_api.c \
 *       hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -ICrypto/include -I. -Ihal \
 *       -I$SOD/include -I$OQS/build/include $SOD/.libs/libsodium.a $OQS/build/lib/liboqs.a -lcrypto -lpthread
 *   (crypto_api.c also pulls in liboqs; adjust the liboqs paths to the board's build)
 * Run:  sudo [AES_GCM_DMA_MIN_BYTES=<n>] ./hw_crypto_api_crosscheck [--contention] [seed] [seconds]
 *   seed    key/IV/data seed (default 1)
 *   seconds 0 (default) = run the matrix once; N = repeat the matrix until N seconds have passed (used for the
 *           two-process test)
 *
 * For every plaintext length x AAD length it uses ONE key, iv_seed and seq_num and checks
 *   encHW: HW ciphertext||tag == SW ciphertext||tag (byte-identical), seq_num_enc advanced by exactly 1
 *   (a) HW enc -> HW dec   (b) HW enc -> SW dec   (c) SW enc -> HW dec   (d) SW enc -> SW dec (control)
 *   each decrypt: CRYPTO_OK, plaintext identical, seq_num_dec advanced by exactly 1
 *   negatives on HW decrypt (flipped ciphertext byte, flipped tag byte, wrong AAD): CRYPTO_ERR_AUTH, the output
 *   buffer holds no plaintext (untouched or a uniform fill), seq_num_dec unchanged
 * and, from hal_get_stats(), that every HW encrypt/decrypt was served by the path the threshold predicts
 * (AXI-Lite below the threshold, DMA at/above: AES_GCM_DMA_MIN_BYTES if set, else 128 B with the cached DMA buffer and
 * 17 B with the uncached one; see threshold_init) and NEVER by the SW fallback.
 * Host self-test of the logic only: compile with -DHW_XC_SELFTEST (SW stand-ins replace the hardware).
 * Contention mode (--contention, or HW_XC_CONTENTION=1): for the deliberate two-process test (run two instances at
 * once). A BACKEND_HW call that the cross-process lock sent to the SW backend (counted in xproc_busy_fallbacks) is then
 * accepted instead of failing as B6; every output must STILL be byte-identical to SW and every valid pair must
 * decrypt, and any other SW fallback (hardware failure, wrong path) still fails. Default behaviour is unchanged.
 * Exit code: 0 all passed; 1 first failure (the run stops there); 2 setup error.
 * Failure classes printed: B5 = AUTH on a valid HW<->SW pair, B6 = a HW call silently served by SW.
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>
#include "crypto_api.h"
#include "hal.h"
/* hal/aes_gcm_dma.h: which DMA buffer mode the backend runs in. Declared here rather than by including that header, which
 * pulls in dma_irq.h (needs O_CLOEXEC, hidden by the _POSIX_C_SOURCE level this file is built with). */
int hal_aes_gcm_dma_cached(void);

static const size_t LENS[] = {0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 255, 256, 1023, 1024, 4095, 4096, 65535, 65536};
static const size_t AADS[] = {0, 1, 15, 16, 17, 64, 300};
#define NL (sizeof LENS / sizeof LENS[0])
#define NA (sizeof AADS / sizeof AADS[0])
#define MAXL 65536
#define SEQ0 7u

static unsigned long long checks;
static int g_contention;
static unsigned long long g_contended_calls;
static size_t g_len, g_aad;
static const char *g_what = "";

static uint64_t rng_state;
static uint8_t rnd(void) { rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; return (uint8_t)(rng_state >> 24); }

static void die(const char *cls, const char *msg) {
    hal_stats_t s; hal_get_stats(&s);
    printf("\nFAIL%s%s: len=%zu aad=%zu step=%s: %s\n", *cls ? " " : "", cls, g_len, g_aad, g_what, msg);
    printf("stats so far: axi enc/dec %llu/%llu  dma enc/dec %llu/%llu  sw-fallback enc/dec %llu/%llu  busy %llu\n",
           (unsigned long long)s.axi_enc, (unsigned long long)s.axi_dec, (unsigned long long)s.dma_enc, (unsigned long long)s.dma_dec,
           (unsigned long long)s.sw_fallback_enc, (unsigned long long)s.sw_fallback_dec, (unsigned long long)s.hw_busy_fallbacks);
    exit(1);
}
#define REQ(cond, cls, msg) do { checks++; if (!(cond)) die(cls, msg); } while (0)

/* Expected AXI-Lite/DMA split, written out here on purpose (the test does not use the HAL's threshold code):
 *   AES_GCM_DMA_MIN_BYTES set (valid number) -> that value;
 *   otherwise 128 B when the DMA backend runs in cached buffer mode (hal_aes_gcm_dma_cached(): the kr260_combined default,
 *   or AES_GCM_DMA_CACHED=1), otherwise 17 B (uncached buffer, the old default).
 * In the host self-test the DMA is a stand-in (hal.c then keeps 17 B) and the real backend is never asked.
 * Decided once, at start, and printed. */
#define XC_MIN_BYTES_UNCACHED 17
#define XC_MIN_BYTES_CACHED   128
static size_t g_threshold;
static int    g_dma_cached;
static const char *g_threshold_why = "";
static void threshold_init(void) {
#ifdef HW_XC_SELFTEST
    g_dma_cached = 0;
#else
    g_dma_cached = hal_aes_gcm_dma_cached();
#endif
    const char *e = getenv("AES_GCM_DMA_MIN_BYTES");
    if (e && *e) {
        char *end; unsigned long long v = strtoull(e, &end, 0);
        if (!*end && e[0] != '-') { g_threshold = (size_t)v; g_threshold_why = "AES_GCM_DMA_MIN_BYTES"; return; }
    }
    g_threshold = g_dma_cached ? XC_MIN_BYTES_CACHED : XC_MIN_BYTES_UNCACHED;
    g_threshold_why = g_dma_cached ? "default for the cached DMA buffer" : "default for the uncached DMA buffer";
}
static size_t threshold(void) { return g_threshold; }

static void ctx_init(session_ctx_t *c, backend_t b, const uint8_t key[32], const uint8_t iv[12]) {
    memset(c, 0, sizeof *c);
    c->backend = b;
    memcpy(c->aes_key_enc, key, 32); memcpy(c->aes_key_dec, key, 32);
    memcpy(c->iv_seed_enc, iv, 12);  memcpy(c->iv_seed_dec, iv, 12);
    c->seq_num_enc = SEQ0; c->seq_num_dec = SEQ0;
}

/* which path served the calls since 'before' */
typedef struct { uint64_t axi, dma, sw, xp; } delta_t;
static delta_t delta(const hal_stats_t *b, int dec) {
    hal_stats_t a; hal_get_stats(&a); delta_t d;
    d.axi = dec ? a.axi_dec - b->axi_dec : a.axi_enc - b->axi_enc;
    d.dma = dec ? a.dma_dec - b->dma_dec : a.dma_enc - b->dma_enc;
    d.sw  = dec ? a.sw_fallback_dec - b->sw_fallback_dec : a.sw_fallback_enc - b->sw_fallback_enc;
    d.xp  = a.xproc_busy_fallbacks - b->xproc_busy_fallbacks;
    return d;
}
/* contention mode: a SW fallback is acceptable only when the cross-process lock caused it */
static int contended_ok(const delta_t *d) {
    if (g_contention && d->sw == 1 && d->xp == 1 && d->axi == 0 && d->dma == 0) { g_contended_calls++; return 1; }
    if (g_contention)
        printf("contention: %llu BACKEND_HW call(s) served by SW because another process held the lock (all outputs verified identical)\n", g_contended_calls);
    return 0;
}
static void expect_path(const hal_stats_t *before, int dec, size_t total) {
    delta_t d = delta(before, dec);
    if (contended_ok(&d)) return;
    if (d.sw) die("B6", "a BACKEND_HW call was silently served by the SW fallback");
    int want_dma = total >= threshold();
    if (want_dma ? !(d.dma == 1 && d.axi == 0) : !(d.axi == 1 && d.dma == 0)) die("", "served by the wrong hardware path");
}

/* No plaintext released: the output is still the 0xEE sentinel, or a uniform fill (the HAL backends zero it, libsodium
 * fills it with 0xd0), and for len >= 4 it is not the plaintext. */
static int is_clean(const uint8_t *out, const uint8_t *pt, size_t n) {
    for (size_t i = 1; i < n; i++) if (out[i] != out[0]) return 0;
    return n < 4 || memcmp(out, pt, n) != 0;
}

static void one(size_t len, size_t aadlen, const uint8_t key[32], const uint8_t iv[12], uint64_t seed) {
    static uint8_t pt[MAXL], ad[320], ctH[MAXL + 16], ctS[MAXL + 16], out[MAXL + 16], bad[MAXL + 16], adbad[320];
    g_len = len; g_aad = aadlen;
    rng_state = seed * 0x9E3779B97F4A7C15ull + len * 1000003u + aadlen + 1;
    for (size_t i = 0; i < len; i++) pt[i] = rnd();
    for (size_t i = 0; i < aadlen; i++) ad[i] = rnd();
    uint8_t *adp = aadlen ? ad : NULL;
    size_t total = len + aadlen, lh = 0, ls = 0, lo = 0;
    session_ctx_t eh, es, dh, ds; hal_stats_t st;

    ctx_init(&eh, BACKEND_HW, key, iv); ctx_init(&es, BACKEND_SW, key, iv);
    g_what = "HW encrypt";
    hal_get_stats(&st);
    REQ(aead_encrypt(&eh, pt, len, ctH, &lh, adp, aadlen) == CRYPTO_OK, "", "HW encrypt failed");
    expect_path(&st, 0, total);
    REQ(lh == len + 16 && eh.seq_num_enc == SEQ0 + 1, "", "HW encrypt: length or seq_num_enc wrong");
    g_what = "SW encrypt";
    REQ(aead_encrypt(&es, pt, len, ctS, &ls, adp, aadlen) == CRYPTO_OK && es.seq_num_enc == SEQ0 + 1, "", "SW encrypt failed");
    REQ(ls == lh && memcmp(ctH, ctS, lh) == 0, "", "HW ciphertext||tag differs from SW");

    /* (a) HW->HW  (b) HW->SW  (c) SW->HW  (d) SW->SW */
    for (int c = 0; c < 4; c++) {
        static const char *names[4] = {"(a) HW enc -> HW dec", "(b) HW enc -> SW dec", "(c) SW enc -> HW dec", "(d) SW enc -> SW dec"};
        g_what = names[c];
        const uint8_t *ct = (c < 2) ? ctH : ctS;
        int hwdec = (c == 0 || c == 2);
        ctx_init(&dh, hwdec ? BACKEND_HW : BACKEND_SW, key, iv);
        memset(out, 0xEE, sizeof out); lo = 0;
        hal_get_stats(&st);
        int r = aead_decrypt(&dh, (uint8_t *)ct, lh, out, &lo, adp, aadlen);
        if (r == CRYPTO_ERR_AUTH && c < 3) die("B5", "CRYPTO_ERR_AUTH on a valid ciphertext");
        REQ(r == CRYPTO_OK, "", "decrypt failed");
        if (hwdec) expect_path(&st, 1, total);
        REQ(lo == len && memcmp(out, pt, len) == 0, "", "plaintext mismatch");
        REQ(dh.seq_num_dec == SEQ0 + 1, "", "seq_num_dec did not advance by exactly 1");
    }

    /* negatives on HW decrypt */
    ctx_init(&dh, BACKEND_HW, key, iv); (void)ds;
    for (int n = 0; n < 3; n++) {
        static const char *names[3] = {"HW dec, flipped ciphertext byte", "HW dec, flipped tag byte", "HW dec, wrong AAD"};
        g_what = names[n];
        if (n == 0 && len == 0) continue;                       /* no ciphertext byte to flip */
        memcpy(bad, ctH, lh);
        const uint8_t *adq = adp; size_t aq = aadlen;
        if (n == 0) bad[len / 2] ^= 0x01;
        if (n == 1) bad[lh - 1 - (len & 7)] ^= 0x80;
        if (n == 2) { memcpy(adbad, ad, sizeof ad); aq = aadlen ? aadlen : 1; if (aadlen) adbad[0] ^= 0x01; else adbad[0] = 0x42; adq = adbad; }
        memset(out, 0xEE, sizeof out); lo = 12345;
        hal_get_stats(&st);
        int r = aead_decrypt(&dh, bad, lh, out, &lo, (uint8_t *)adq, aq);
        REQ(r == CRYPTO_ERR_AUTH, "", "tampered input was not rejected with CRYPTO_ERR_AUTH");
        delta_t d = delta(&st, 1);
        if (d.sw && !contended_ok(&d)) die("B6", "tampered HW decrypt was served by the SW fallback");
        REQ(is_clean(out, pt, len), "", "plaintext released after an authentication failure");
        REQ(dh.seq_num_dec == SEQ0, "", "seq_num_dec advanced after a failed decrypt");
    }
}

#ifdef HW_XC_SELFTEST
/* Host self-test of this program's logic (no board): stand-ins backed by the SW backend replace both hardware paths. */
static int st_dma_init(void) { return CRYPTO_OK; }
#endif

int main(int argc, char **argv) {
    g_contention = getenv("HW_XC_CONTENTION") && *getenv("HW_XC_CONTENTION") == '1';
    for (int i = 1; i < argc; ) {            /* --contention may appear anywhere; the rest stay positional */
        if (!strcmp(argv[i], "--contention")) { g_contention = 1; memmove(&argv[i], &argv[i + 1], (argc - i) * sizeof *argv); argc--; }
        else i++;
    }
    uint64_t seed = argc > 1 ? strtoull(argv[1], NULL, 0) : 1;
    long secs = argc > 2 ? atol(argv[2]) : 0;

#ifdef HW_XC_SELFTEST
    hal_set_hw_backends_for_test(hal_aes_gcm_sw_encrypt, hal_aes_gcm_sw_decrypt, hal_aes_gcm_sw_encrypt, hal_aes_gcm_sw_decrypt, st_dma_init);
    hal_hw_lock_reset_for_test(1);       /* self-test: keep the cross-process lock under test */
#endif
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 2; }
    uint8_t key[32], iv[12];
    rng_state = seed * 0xD1B54A32D192ED03ull + 99;
    for (int i = 0; i < 32; i++) key[i] = rnd();
    for (int i = 0; i < 12; i++) iv[i] = rnd();
    const char *e = getenv("AES_GCM_DMA_MIN_BYTES");
    threshold_init();
    printf("hw_crypto_api_crosscheck: seed=%llu AES_GCM_DMA_MIN_BYTES=%s; expects DMA buffer mode %s and the AXI-Lite/DMA threshold %zu B (%s)%s\n",
           (unsigned long long)seed, e ? e : "(unset)", g_dma_cached ? "cached" : "uncached", threshold(), g_threshold_why,
           g_contention ? " CONTENTION MODE (cross-process SW fallback accepted)" : "");
    hal_reset_stats();
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned rounds = 0;
    do {
        for (size_t l = 0; l < NL; l++)
            for (size_t a = 0; a < NA; a++)
                one(LENS[l], AADS[a], key, iv, seed + rounds);
        rounds++;
        clock_gettime(CLOCK_MONOTONIC, &t1);
    } while (secs > 0 && (t1.tv_sec - t0.tv_sec) < secs);
    hal_stats_t s; hal_get_stats(&s);
    printf("PASS: %u round(s), %zu lengths x %zu AAD sizes, %llu checks\n", rounds, NL, NA, checks);
    printf("per-path counts (calls served): AXI-Lite enc %llu dec %llu | DMA enc %llu dec %llu | SW fallback enc %llu dec %llu (busy %llu) | BACKEND_SW enc %llu dec %llu\n",
           (unsigned long long)s.axi_enc, (unsigned long long)s.axi_dec, (unsigned long long)s.dma_enc, (unsigned long long)s.dma_dec,
           (unsigned long long)s.sw_fallback_enc, (unsigned long long)s.sw_fallback_dec, (unsigned long long)s.hw_busy_fallbacks,
           (unsigned long long)s.sw_enc, (unsigned long long)s.sw_dec);
    if (g_contention)
        printf("contention: %llu BACKEND_HW call(s) served by SW because another process held the lock (all outputs verified identical)\n", g_contended_calls);
    return 0;
}
