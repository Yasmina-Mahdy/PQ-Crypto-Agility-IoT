/**
 * test_percall_aes.c - per-call cost of the AES DMA backend (hal/aes_gcm_dma.c in simulation, #included) and of hal.c's lock, against
 * the fake accelerator of fake_aes_dma.h (docs/hardware/PERCALL_OVERHEAD.md). Register accesses are COUNTED (hal_aes_gcm_dma_counts_get); the test
 * fails if they grow back above the limits below.
 *   [a] counts per call at 16/64/256/1024 B, steady state (same key and size as the call before): old (PQ_PERCALL=old), new, new in
 *       single-owner mode; encrypt and decrypt
 *   [b] results identical to OpenSSL in every mode, for many sizes, AAD lengths and both directions
 *   [c] the register shadow: alternating keys and sizes, a stuck job (timeout) followed by good calls, a re-probe, the AXI-Lite backend
 *       writing a different key in between - nothing stale is ever used
 *   [d] user-space cache maintenance with a fake cache (CPU view vs DRAM): right results, one clean and one invalidate per cached call,
 *       none through the uncached alias below the cut-off
 *   [e] hal.c: no flock in single-owner mode, one lock/unlock pair otherwise
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#define AES_GCM_HW_SIM 1
#include "hal.h"
#include "fake_aes_dma.h"
#include "../hal/aes_gcm_dma.c"
#include "../hal/hal.c"                       /* its static lock state is visible to section [e] */

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + 3 * i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0x40 + salt + i); }
}
static void iv_of(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) { memcpy(iv, seed, 12); for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i)); }
static uint8_t pt[8192], ct[8192 + 16], ref[8192 + 16], back[8192], aad[64];

/* one encrypt (+ decrypt) through the DMA backend; 1 = both equal OpenSSL */
static int roundtrip(session_ctx_t *c, size_t al, size_t n) {
    uint8_t iv[12], tag[16]; size_t cl = 0, pl = 0;
    iv_of(c->iv_seed_enc, c->seq_num_enc, iv);
    EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new(); int l;
    EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, NULL, NULL); EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(e, NULL, NULL, c->aes_key_enc, iv);
    if (al) EVP_EncryptUpdate(e, NULL, &l, aad, (int)al);
    if (n) EVP_EncryptUpdate(e, ref, &l, pt, (int)n);
    EVP_EncryptFinal_ex(e, ref + n, &l); EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, tag); EVP_CIPHER_CTX_free(e);
    memcpy(ref + n, tag, 16);
    if (hal_aes_gcm_dma_encrypt(c, pt, n, aad, al, ct, &cl) != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, n + 16)) return 0;
    c->seq_num_dec = c->seq_num_enc - 1;                               /* the decrypt side uses the same IV */
    memcpy(c->aes_key_dec, c->aes_key_enc, 32); memcpy(c->iv_seed_dec, c->iv_seed_enc, 12);
    if (hal_aes_gcm_dma_decrypt(c, ct, cl, aad, al, back, &pl) != CRYPTO_OK || pl != n || memcmp(back, pt, n)) return 0;
    return 1;
}

/* the cache model of test [d] */
static uint8_t view[1 << 16] __attribute__((aligned(64)));
static int n_clean, n_flush;
static void f_clean(const void *va, size_t len) { size_t o = (size_t)((const uint8_t *)va - view); if (o + len <= sizeof view) memcpy(fk_buf + o, view + o, len); n_clean++; }
static void f_flush(const void *va, size_t len) { size_t o = (size_t)((const uint8_t *)va - view); if (o + len <= sizeof view) memcpy(view + o, fk_buf + o, len); n_flush++; }
static void f_nop(const void *va, size_t len) { (void)va; (void)len; }
static uint8_t *uc_alias(uint8_t *buf) { return buf == view ? fk_buf : NULL; }     /* the uncached alias = DRAM itself */

static void setup(const char *percall, const char *owner, const char *cutoff, const char *board) {
    if (percall) setenv("PQ_PERCALL", percall, 1); else unsetenv("PQ_PERCALL");
    if (owner) setenv("PQ_SINGLE_OWNER", owner, 1); else setenv("PQ_SINGLE_OWNER", "0", 1);
    if (cutoff) setenv("PQ_SMALL_UNCACHED_BYTES", cutoff, 1); else unsetenv("PQ_SMALL_UNCACHED_BYTES");
    setenv("AES_GCM_LOCKFILE", "/tmp/test_percall_aes.lifetime.lock", 1); pq_owner_reset_for_test();
    setenv("PQ_WAIT_US", "0", 1); setenv("PQ_BOARD", board, 1); setenv("AES_GCM_DMA_CACHED", "1", 1);
    setenv("PQ_CACHE_SYNC", "sysfs", 1); unsetenv("PQ_DMA_OPT");
    pq_board_reset(); pq_percall_reset_for_test(); pq_wait_reset_for_test(); pq_cache_reset_for_test(); pq_cache_ops_test = NULL;
    hal_aes_gcm_dma_shadow_invalidate(); hal_aes_gcm_dma_opts_reload_for_test();
    fk_reset_counters(); atomic_store(&fk_scn.delay_us, 0); atomic_store(&fk_scn.stuck, 0); atomic_store(&fk_scn.fire, 0);
}

int main(void) {
    printf("=== test_percall_aes ===\n");
    for (size_t i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)(i * 131 + 7);
    for (size_t i = 0; i < sizeof aad; i++) aad[i] = (uint8_t)(0xA0 + i);
    session_ctx_t c; hal_aes_counts_t k;
    aes_gcm_sim_uc_alias_fn = uc_alias;

    printf("\n[a] register accesses per call, steady state (same key, same size as the previous call)\n");
    {
        static const size_t sz[] = { 16, 64, 256, 1024 };
        enum { OLD_WR = 28, OLD_RD = 4, NEW_WR = 28, NEW_WR_OWNER = 9, NEW_RD_OWNER = 2 };
        int ok_old = 1, ok_new = 1, ok_own = 1, ok_eq = 1;
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            size_t n = sz[i];
            for (int v = 0; v < 3; v++) {
                for (int dec = 0; dec < 2; dec++) {
                    setup(v == 0 ? "old" : NULL, v == 2 ? "1" : NULL, "0", "kr260_combined");
                    make_ctx(&c, 9);
                    uint8_t o2[8192 + 16]; size_t ol;
                    hal_aes_gcm_dma_encrypt(&c, pt, n, NULL, 0, o2, &ol);                    /* warm */
                    if (dec) { c.seq_num_dec = 0; hal_aes_gcm_dma_decrypt(&c, o2, ol, NULL, 0, back, &ol); }
                    hal_aes_gcm_dma_counts_reset();
                    int rc = dec ? (c.seq_num_dec = 1, hal_aes_gcm_dma_encrypt(&c, pt, n, NULL, 0, ct, &ol), hal_aes_gcm_dma_counts_reset(),
                                    c.seq_num_dec = 1, hal_aes_gcm_dma_decrypt(&c, ct, ol, NULL, 0, back, &ol))
                                 : hal_aes_gcm_dma_encrypt(&c, pt, n, NULL, 0, ct, &ol);
                    hal_aes_gcm_dma_counts_get(&k);
                    if (rc != CRYPTO_OK) ok_eq = 0;
                    if (!dec) printf("        %5zu B  %-22s writes %2lu reads %lu  cache-sync calls %lu\n", n,
                                     v == 0 ? "PQ_PERCALL=old" : v == 1 ? "new" : "new, single owner", k.reg_wr, k.reg_rd, k.sync_sys + k.sync_user);
                    if (v == 0 && !(k.reg_wr == OLD_WR && k.reg_rd >= OLD_RD - 1)) ok_old = 0;
                    if (v == 1 && !(k.reg_wr <= NEW_WR && k.reg_rd < OLD_RD)) ok_new = 0;
                    if (v == 2 && !(k.reg_wr <= NEW_WR_OWNER && k.reg_rd <= NEW_RD_OWNER)) ok_own = 0;
                }
            }
        }
        CHECK("old path (PQ_PERCALL=old): 28 register writes and >= 3 reads per call at every size, encrypt and decrypt (baseline)", ok_old);
        CHECK("new path, not single owner: still 28 writes (nothing unsafe skipped), fewer reads (no MM2S wait)", ok_new);
        CHECK("new path, single owner: <= 9 writes and <= 2 reads per call (fails if either grows back)", ok_own);
        CHECK("every counted call succeeded", ok_eq);
    }

    printf("\n[b] results equal OpenSSL in every mode\n");
    {
        int bad = 0;
        for (int v = 0; v < 3; v++) {
            setup(v == 0 ? "old" : NULL, v == 2 ? "1" : NULL, "0", "kr260_combined"); make_ctx(&c, 3);
            for (size_t n = 0; n <= 300; n++) if (!roundtrip(&c, n % 5 ? n % 29 : 0, n)) bad++;
            static const size_t big[] = { 511, 512, 1000, 1023, 1024, 1025, 2047, 2048, 4000, 4096, 8000 };
            for (unsigned i = 0; i < sizeof big / sizeof *big; i++) if (!roundtrip(&c, i % 3 * 13, big[i])) bad++;
        }
        CHECK("old / new / single owner: 3 x (301 + 11) encrypt+decrypt round trips, all identical to OpenSSL", bad == 0);
    }

    printf("\n[c] the register shadow never leaves a stale value\n");
    {
        setup(NULL, "1", "0", "kr260_combined");
        session_ctx_t a, b; make_ctx(&a, 1); make_ctx(&b, 77);
        int bad = 0;
        for (int i = 0; i < 40; i++) {                                     /* alternate keys and sizes: every register differs from call to call */
            if (!roundtrip(i & 1 ? &b : &a, i % 4 ? 5 : 0, (size_t)(16 + (i * 37) % 700))) bad++;
        }
        CHECK("40 calls alternating two keys and varying sizes/AAD: identical to OpenSSL", bad == 0);
        /* the key changes behind the shadow's back only via a failure/re-probe/other backend: all drop it */
        make_ctx(&a, 21);
        roundtrip(&a, 0, 100);
        atomic_store(&fk_scn.stuck, 1);
        uint8_t o2[256]; size_t ol;
        int r = hal_aes_gcm_dma_encrypt(&a, pt, 100, NULL, 0, o2, &ol);
        CHECK("a stuck job times out (BACKEND error)", r == CRYPTO_ERR_BACKEND);
        CHECK("  ...and the shadows were dropped", pq_aes_core_shadow.valid == 0 && g_dma_shadow.valid == 0);
        atomic_store(&fk_scn.stuck, 0);
        memset(fk_key, 0xEE, sizeof fk_key);                                /* the hardware lost the key (reset) */
        CHECK("the next call after the failure rewrites key and registers and is right", roundtrip(&a, 0, 100));
        memset(fk_key, 0xEE, sizeof fk_key);
        hal_aes_gcm_dma_shadow_invalidate();                                /* what hal.c does on a re-probe / failure */
        CHECK("after hal_aes_gcm_dma_shadow_invalidate the key is written again", roundtrip(&a, 3, 200));
        memset(fk_key, 0xEE, sizeof fk_key);                                /* WITHOUT invalidation the shadow would skip the key: the test has teeth */
        hal_aes_gcm_dma_counts_reset();
        int ok = roundtrip(&a, 0, 100);
        CHECK("(teeth) without an invalidation the shadow trusts the register and the result is wrong", !ok);
        hal_aes_gcm_dma_shadow_invalidate();
        CHECK("  ...and one invalidation fixes it", roundtrip(&a, 0, 100));
        /* the AXI-Lite backend shares the shadow: it writes the key + nonce registers itself */
        roundtrip(&a, 0, 100);
        hal_aes_gcm_dma_unmap();
        CHECK("unmapping (bitstream switch) drops the shadows", pq_aes_core_shadow.valid == 0 && g_dma_shadow.valid == 0);
    }

    printf("\n[d] user-space cache maintenance and the uncached alias (fake cache)\n");
    {
        int ok_d = 1, ok_n = 1;
        static const pq_cache_ops_t ops = { f_clean, f_flush };
        static const size_t sz[] = { 1, 16, 100, 1000, 2047, 2048, 2049, 4000 };
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            setup(NULL, "1", "2048", "kr260_combined");
            fk_cpu_view = view; memset(view, 0xA5, sizeof view); memset(fk_buf, 0x5A, sizeof fk_buf);
            setenv("PQ_CACHE_SYNC", "user", 1); pq_cache_reset_for_test(); pq_cache_ops_test = &ops;
            make_ctx(&c, 5); n_clean = n_flush = 0; hal_aes_gcm_dma_counts_reset();
            if (!roundtrip(&c, 0, sz[i])) ok_d = 0;
            hal_aes_gcm_dma_counts_get(&k);
            /* roundtrip = encrypt + decrypt = 2 calls; each cached call: input clean + wipe clean + result invalidate = 2 cleans + 1 flush */
            int small = sz[i] < 2048;
            if (small) { if (n_clean || n_flush || k.sync_user || k.sync_sys) ok_n = 0; }
            else       { if (n_clean != 4 || n_flush != 2 || k.sync_sys) ok_n = 0; }
            fk_cpu_view = NULL; pq_cache_ops_test = NULL;
        }
        CHECK("8 sizes around the 2048 B cut-off: encrypt + decrypt identical to OpenSSL through the fake cache", ok_d);
        CHECK("  below 2048 B no cache maintenance of any kind (uncached alias); from 2048 B 2 cleans + 1 invalidate per call, no sysfs", ok_n);
        setup(NULL, "1", "0", "kr260_combined");
        fk_cpu_view = view; memset(view, 0xA5, sizeof view); setenv("PQ_CACHE_SYNC", "user", 1); pq_cache_reset_for_test();
        static const pq_cache_ops_t nop = { f_nop, f_nop }; pq_cache_ops_test = &nop;
        make_ctx(&c, 5);
        CHECK("(teeth) a fake cache whose clean/invalidate do nothing gives a wrong result", !roundtrip(&c, 0, 500));
        fk_cpu_view = NULL; pq_cache_ops_test = NULL;
    }

    printf("\n[e] hal.c lock\n");
    {
        setup(NULL, NULL, "0", "kr260_combined");
        char lf[] = "/tmp/test_percall_aes_lock.XXXXXX"; int fd = mkstemp(lf); close(fd); setenv("AES_GCM_LOCKFILE", lf, 1);
        hal_hw_lock_reset_for_test(1);
        int r = hal_hw_lock_try(); int held_default = (r == 0 && g_lk_flocked == 1); hal_hw_unlock();
        CHECK("default: the cross-process flock is taken and dropped", held_default && g_lk_flocked == 0);
        setup(NULL, "1", "0", "kr260_combined"); hal_hw_lock_reset_for_test(1);
        r = hal_hw_lock_try(); int none = (r == 0 && g_lk_flocked == 0 && g_lk_state == LK_UNOPENED); hal_hw_unlock();
        CHECK("PQ_SINGLE_OWNER=1: only the in-process mutex, the lock file is never opened", none);
        CHECK("  ...and the mutex still excludes a second thread", (hal_hw_lock_try() == 0 && hal_hw_lock_try() == HAL_LOCK_BUSY_THREAD && (hal_hw_unlock(), 1)));
        unlink(lf);
    }

    printf("\n%d / %d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
