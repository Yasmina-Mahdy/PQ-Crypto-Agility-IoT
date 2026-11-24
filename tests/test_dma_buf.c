/**
 * test_dma_buf.c - hal/dma_buf.h (audit F2): every access to the DMA buffer is one aligned 32-bit load/store.
 *   1. the helper alone on a fake buffer: copies at offsets 0..7 and lengths 0,1,2,3,4,5,7,8,15,16,17,31,33,100,255 in both directions
 *      (write, read, zero): data identical to memcpy/memset, neighbouring bytes untouched, every traced access word aligned
 *      and word sized and inside the buffer
 *   2. the AES DMA code (aes_gcm_dma.c in simulation, built with -DPQ_DMABUF_TRACE) at odd message and AAD lengths, encrypt and
 *      decrypt, against libsodium: results unchanged and every access to the simulated DMA buffer word aligned / word sized
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "dma_buf.h"
#include "fake_aes_dma.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- instrumentation: the region under test and what was seen ---- */
static const uint8_t *reg_lo, *reg_hi;
static unsigned long n_acc, n_bad, n_bad_align, n_bad_size, n_bad_range;
void pq_dmabuf_trace(const volatile void *addr, unsigned size, int is_write) {
    (void)is_write;
    const uint8_t *p = (const uint8_t *)addr;
    n_acc++;
    if (size != 4) { n_bad++; n_bad_size++; }
    if (((uintptr_t)p & 3) != 0) { n_bad++; n_bad_align++; }
    if (p < reg_lo || p + size > reg_hi) { n_bad++; n_bad_range++; }
}
static void trace_reset(const uint8_t *lo, size_t n) { reg_lo = lo; reg_hi = lo + n; n_acc = n_bad = n_bad_align = n_bad_size = n_bad_range = 0; }

static uint8_t arena[512] __attribute__((aligned(16)));
static uint8_t expect_[512], src[512], dst[512];

static void part1(void) {
    static const size_t lens[] = { 0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 33, 100, 255 };
    int ok_w = 1, ok_r = 1, ok_z = 1, ok_nb = 1, ok_trace = 1;
    unsigned long total = 0;
    for (size_t off = 0; off < 8; off++)
        for (size_t li = 0; li < sizeof lens / sizeof *lens; li++)
            for (size_t soff = 0; soff < 2; soff++) {              /* CPU-side pointer aligned and misaligned */
                size_t n = lens[li], base = 64 + off;
                for (size_t i = 0; i < sizeof arena; i++) { arena[i] = (uint8_t)(i * 5 + 3); expect_[i] = arena[i]; }
                for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)(0x80 ^ (i * 11));
                /* write */
                memcpy(expect_ + base, src + soff, n);
                trace_reset(arena, sizeof arena);
                pq_dmabuf_write(arena + base, src + soff, n);
                if (memcmp(arena, expect_, sizeof arena)) ok_w = 0;                                   /* also proves the neighbours are untouched */
                { if (n_bad) ok_trace = 0; total += n_acc; }
                /* read */
                memset(dst, 0xEE, sizeof dst);
                trace_reset(arena, sizeof arena);
                pq_dmabuf_read(dst + soff, arena + base, n);
                if (memcmp(dst + soff, arena + base, n) || (n && dst[soff + n] != 0xEE && soff + n < sizeof dst) || (soff && dst[0] != 0xEE)) ok_r = 0;
                { if (n_bad) ok_trace = 0; total += n_acc; }
                /* zero */
                memset(expect_ + base, 0, n);
                trace_reset(arena, sizeof arena);
                pq_dmabuf_zero(arena + base, n);
                if (memcmp(arena, expect_, sizeof arena)) ok_z = 0;
                { if (n_bad) ok_trace = 0; total += n_acc; }
                for (size_t i = 0; i < base; i++) if (arena[i] != (uint8_t)(i * 5 + 3)) ok_nb = 0;
            }
    CHECK("write: identical to memcpy at offsets 0..7, lengths 0..255 (neighbouring bytes untouched)", ok_w);
    CHECK("read: identical to memcpy, CPU buffer at an aligned and a misaligned address", ok_r);
    CHECK("zero: identical to memset", ok_z && ok_nb);
    CHECK("every access to the buffer was one aligned 32-bit load or store, inside the buffer", ok_trace && total > 1000);
    printf("        (%lu traced accesses)\n", total);
    {   /* the memcpy-style helpers (AES_GCM_DMA_COPY=fast): same bytes as memcpy/memset at every offset and length, neighbours untouched */
        int okf = 1;
        for (size_t off = 0; off < 8; off++)
            for (size_t li = 0; li < sizeof lens / sizeof *lens; li++)
                for (size_t soff = 0; soff < 2; soff++) {
                    size_t n = lens[li], base = 64 + off;
                    for (size_t i = 0; i < sizeof arena; i++) { arena[i] = (uint8_t)(i * 5 + 3); expect_[i] = arena[i]; }
                    for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)(0x80 ^ (i * 11));
                    memcpy(expect_ + base, src + soff, n);
                    pq_dmabuf_write_fast(arena + base, src + soff, n);
                    if (memcmp(arena, expect_, sizeof arena)) okf = 0;
                    memset(dst, 0xEE, sizeof dst);
                    pq_dmabuf_read_fast(dst + soff, arena + base, n);
                    if (memcmp(dst + soff, arena + base, n) || (n && dst[soff + n] != 0xEE && soff + n < sizeof dst) || (soff && dst[0] != 0xEE)) okf = 0;
                    memset(expect_ + base, 0, n);
                    pq_dmabuf_zero_fast(arena + base, n);
                    if (memcmp(arena, expect_, sizeof arena)) okf = 0;
                }
        CHECK("fast helpers: write/read/zero identical to memcpy/memset, neighbours untouched (offsets 0..7, lengths 0..255)", okf);
    }
    CHECK("zero-length copies touch nothing", (trace_reset(arena, sizeof arena), pq_dmabuf_write(arena + 5, src, 0), pq_dmabuf_read(dst, arena + 5, 0), pq_dmabuf_zero(arena + 5, 0), n_acc == 0));
}

/* ---- part 2: the AES DMA path ---- */
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i); c->aes_key_dec[i] = (uint8_t)(salt + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + salt + i); c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i); }
}
static void part2(int fast) {
    static const size_t lens[] = { 0, 1, 3, 4, 15, 16, 17, 31, 33, 100, 255, 1000, 4097 };
    static const size_t ads[] = { 0, 1, 5, 13, 16, 17 };
    static uint8_t pt[5000], ad[64], ct[5100], ref[5100], out[5100];
    int enc_ok = 1, dec_ok = 1, bad_ok = 1; unsigned cases = 0;
    atomic_store(&fk_scn.delay_us, 0); atomic_store(&fk_scn.stuck, 0); atomic_store(&fk_scn.fire, 0); fk_scn.uio = NULL;
    fk_reset_counters();
    trace_reset(fk_buf, sizeof fk_buf);
    for (size_t li = 0; li < sizeof lens / sizeof *lens; li++)
        for (size_t ai = 0; ai < sizeof ads / sizeof *ads; ai++) {
            size_t n = lens[li], al = ads[ai]; cases++;
            for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + li);
            for (size_t i = 0; i < al; i++) ad[i] = (uint8_t)(0xC0 + i);
            session_ctx_t c; make_ctx(&c, (uint8_t)(li * 7 + ai));
            session_ctx_t r = c; c.seq_num_enc = r.seq_num_enc = 3 * cases;
            uint8_t iv[12]; memcpy(iv, r.iv_seed_enc, 12);
            for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(r.seq_num_enc >> (8 * i));
            unsigned long long l; crypto_aead_aes256gcm_encrypt(ref, &l, pt, n, al ? ad : NULL, al, NULL, iv, r.aes_key_enc);
            size_t cl = 0;
            int rc = hal_aes_gcm_dma_encrypt(&c, pt, n, al ? ad : NULL, al, ct, &cl);
            if (rc != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, n + 16)) enc_ok = 0;
            session_ctx_t d = c; d.seq_num_dec = r.seq_num_enc; memcpy(d.iv_seed_dec, c.iv_seed_enc, 12); memcpy(d.aes_key_dec, c.aes_key_enc, 32);
            size_t pl = 0; memset(out, 0xEE, sizeof out);
            rc = hal_aes_gcm_dma_decrypt(&d, ref, n + 16, al ? ad : NULL, al, out, &pl);
            if (rc != CRYPTO_OK || pl != n || (n && memcmp(out, pt, n))) dec_ok = 0;
            d.seq_num_dec = r.seq_num_enc; uint8_t t = ref[n + 15]; ref[n + 15] ^= 1;
            rc = hal_aes_gcm_dma_decrypt(&d, ref, n + 16, al ? ad : NULL, al, out, &pl);
            ref[n + 15] = t;
            if (rc != CRYPTO_ERR_AUTH || d.seq_num_dec != r.seq_num_enc) bad_ok = 0;
        }
    CHECK(fast ? "fast copy: encrypt: ciphertext||tag identical to libsodium for every message/AAD length (0..4097 B, odd AAD)"
               : "encrypt: ciphertext||tag identical to libsodium for every message/AAD length (0..4097 B, odd AAD)", enc_ok);
    CHECK(fast ? "fast copy: decrypt: plaintext identical, tag checked" : "decrypt: plaintext identical, tag checked", dec_ok);
    CHECK(fast ? "fast copy: tampered tag: CRYPTO_ERR_AUTH, counter unchanged" : "tampered tag: CRYPTO_ERR_AUTH, counter unchanged", bad_ok);
    printf("        (%u cases, %lu traced accesses to the DMA buffer)\n", cases, n_acc);
    if (fast) {
        CHECK("fast copy really in use: the word-wise helpers were never called (no traced access)", n_acc == 0);
    } else {
        CHECK("every access to the simulated DMA buffer was an aligned 32-bit load/store inside it (no memcpy/memset/byte access)", n_acc > 1000 && n_bad == 0);
        if (n_bad) printf("        misaligned %lu, wrong size %lu, outside %lu\n", n_bad_align, n_bad_size, n_bad_range);
    }
}

int main(void) {
    printf("=== test_dma_buf ===\n");
    if (sodium_init() < 0) return 1;
    unsetenv("PQ_BOARD");
    printf("\n[1] the copy helper on a fake buffer\n"); part1();
    printf("\n[2] the AES DMA path (simulation), word-wise copies (the default of every preset but pynqz2)\n"); setenv("AES_GCM_DMA_COPY", "word", 1); part2(0);
    printf("\n[3] the AES DMA path (simulation), AES_GCM_DMA_COPY=fast (memcpy)\n"); setenv("AES_GCM_DMA_COPY", "fast", 1); part2(1);
    unsetenv("AES_GCM_DMA_COPY");
    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
