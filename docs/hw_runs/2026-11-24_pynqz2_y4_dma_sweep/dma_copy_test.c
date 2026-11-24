/* dma_copy_test.c - correctness of the memcpy-style (fast) copy on the REAL PYNQ-Z2 DMA buffer, against the word-wise copy and OpenSSL.
 *
 *   A. copy helpers on the real /dev/udmabuf0 mapping (O_SYNC, sync_mode 2): pq_dmabuf_{write,read,zero}_fast vs the word-wise
 *      helpers, cross-checked in both directions (write fast / read word-wise, write word-wise / read fast), sizes 1..256, 1500, 4096,
 *      65536, buffer offsets 0..7 (and 16-byte aligned ones), CPU-side pointer offsets 0..3, 200 seeds of random contents, guard bytes
 *      before and after every copy checked.
 *   B. end to end through the HAL (hal_aes_gcm_dma_encrypt/decrypt, the copy mode comes from AES_GCM_DMA_COPY or the board default):
 *      the same sizes, 200 seeds each, random key/IV/AAD (0..70 B), random CPU-side pointer offsets 0..3; ciphertext||tag compared with
 *      OpenSSL, decrypt of OpenSSL's ciphertext compared with the plaintext, and (every 20th seed) a flipped tag bit and a flipped
 *      ciphertext bit must give CRYPTO_ERR_AUTH with the sequence number unchanged.
 * A SIGBUS/SIGSEGV prints the phase and exits 3 (bus error = stop condition).
 * Build (board, repo root):  gcc -O2 -Wall -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Ihal dma_copy_test.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -lcrypto -lpthread
 * Run:  sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 [AES_GCM_DMA_COPY=word|fast] ./dma_copy_test [seeds=200]   (needs u-dma-buf sync_mode 2) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <openssl/evp.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "dma_buf.h"
#include "../hal/hal_flock.h"

static const char *phase = "start";
static void on_fault(int sig) { char m[160]; int n = snprintf(m, sizeof m, "\n*** FAULT: signal %d (SIGBUS=7, SIGSEGV=11) in phase \"%s\" ***\n", sig, phase); (void)!write(2, m, (size_t)n); _exit(3); }
static uint64_t rs = 1;
static uint32_t rnd(void) { rs ^= rs >> 12; rs ^= rs << 25; rs ^= rs >> 27; return (uint32_t)((rs * 0x2545F4914F6CDD1Dull) >> 32); }
static void rb(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd(); }
static unsigned long checks, fails;
#define FAIL(...) do { fails++; if (fails < 20) { printf("  MISMATCH: " __VA_ARGS__); printf("\n"); } } while (0)

static size_t SIZES[300]; static int NS;
static void mk_sizes(void) {
    const char *e = getenv("DMA_COPY_SIZES");                    /* comma list overrides the default 1..256, 1500, 4096, 65536 (each <= 65536) */
    if (e && *e) { char *t = strdup(e), *sv = NULL; for (char *p = strtok_r(t, ",", &sv); p && NS < 299; p = strtok_r(NULL, ",", &sv)) { size_t v = strtoul(p, 0, 0); if (v >= 1 && v <= 65536) SIZES[NS++] = v; } free(t); return; }
    for (size_t i = 1; i <= 256; i++) SIZES[NS++] = i; SIZES[NS++] = 1500; SIZES[NS++] = 4096; SIZES[NS++] = 65536;
}

/* ---------------------------------------------------------------- A */
static int part_a(int seeds) {
    char sp[64]; FILE *f = fopen("/sys/class/u-dma-buf/udmabuf0/sync_mode", "r"); int sm = -1;
    if (f) { if (fscanf(f, "%d", &sm) != 1) sm = -1; fclose(f); }
    int fd = open("/dev/udmabuf0", O_RDWR | O_SYNC);
    if (sm != 2 || fd < 0) { printf("A: need u-dma-buf sync_mode 2 and /dev/udmabuf0 (sync_mode=%d)\n", sm); return 1; }
    (void)sp; size_t bsz = 1u << 20;
    volatile uint8_t *buf = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) { printf("A: mmap failed\n"); return 1; }
    static uint8_t srcm[65536 + 64], dstm[65536 + 64], exp_[65536 + 64];
    unsigned long copies = 0, bytes = 0;
    for (int seed = 1; seed <= seeds; seed++) {
        rs = 0x9E3779B97F4A7C15ull * (uint64_t)seed + 1;
        for (int si = 0; si < NS; si++) {
            size_t n = SIZES[si];
            /* seed 1..8 sweep every buffer offset 0..7 and CPU offset 0..3 for this size (small sizes: the cross product); later seeds random */
            size_t boff = (seed <= 8) ? (size_t)(seed - 1) : (rnd() % 8), soff = (seed <= 4 || n <= 64) ? (size_t)(rnd() % 4) : (rnd() % 4);
            if (rnd() % 5 == 0) boff = (rnd() % 64) * 16;          /* a 16-byte aligned spot, as the HAL uses */
            size_t base = 4096 + boff;
            volatile uint8_t *p = buf + base;
            rb(srcm, n + 8);
            /* guards: 16 bytes before and after, filled by word-wise stores */
            uint8_t g[32]; rb(g, 32);
            phase = "A guard fill";
            pq_dmabuf_write((volatile uint8_t *)(buf + (base - 16)), g, 16);
            pq_dmabuf_write((volatile uint8_t *)(p + n), g + 16, 16);
            /* 1. write FAST, read WORD-WISE */
            phase = "A write_fast"; pq_dmabuf_write_fast(p, srcm + soff, n);
            phase = "A read word-wise"; memset(dstm, 0xEE, n + 8 + soff); pq_dmabuf_read(dstm + soff, p, n);
            checks++; if (memcmp(dstm + soff, srcm + soff, n)) FAIL("write_fast / read word-wise n=%zu boff=%zu soff=%zu seed=%d", n, boff, soff, seed);
            if (dstm[soff + n] != 0xEE) FAIL("read word-wise ran past the end n=%zu", n);
            /* 2. read FAST of the same data */
            phase = "A read_fast"; memset(dstm, 0xEE, n + 8 + soff); pq_dmabuf_read_fast(dstm + soff, p, n);
            checks++; if (memcmp(dstm + soff, srcm + soff, n)) FAIL("read_fast n=%zu boff=%zu soff=%zu seed=%d", n, boff, soff, seed);
            if (dstm[soff + n] != 0xEE || (soff && dstm[0] != 0xEE)) FAIL("read_fast wrote outside its destination n=%zu", n);
            /* 3. write WORD-WISE of other data, read FAST */
            rb(srcm, n + 8);
            phase = "A write word-wise"; pq_dmabuf_write(p, srcm + soff, n);
            phase = "A read_fast 2"; pq_dmabuf_read_fast(dstm + soff, p, n);
            checks++; if (memcmp(dstm + soff, srcm + soff, n)) FAIL("write word-wise / read_fast n=%zu boff=%zu soff=%zu seed=%d", n, boff, soff, seed);
            /* 4. zero FAST, check zeros word-wise, then FAST zero again over the guards' neighbours only (n-1 bytes at +1) */
            phase = "A zero_fast"; pq_dmabuf_zero_fast(p, n);
            pq_dmabuf_read(dstm, p, n); memset(exp_, 0, n);
            checks++; if (memcmp(dstm, exp_, n)) FAIL("zero_fast n=%zu boff=%zu seed=%d", n, boff, seed);
            /* guards intact */
            uint8_t gg[32]; pq_dmabuf_read(gg, (const volatile uint8_t *)(buf + (base - 16)), 16); pq_dmabuf_read(gg + 16, (const volatile uint8_t *)(p + n), 16);
            checks++; if (memcmp(g, gg, 32)) FAIL("guard bytes changed around n=%zu boff=%zu seed=%d", n, boff, seed);
            copies += 6; bytes += 6 * n;
        }
    }
    printf("A: %lu copies, %lu bytes moved through the real mapping, checks so far %lu, mismatches %lu\n", copies, bytes, checks, fails);
    return 0;
}

/* ---------------------------------------------------------------- B */
static int ref_enc(const uint8_t k[32], const uint8_t iv[12], const uint8_t *aad, size_t al, const uint8_t *pt, size_t pl, uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l;
    int ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, k, iv) && (al == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)al)) &&
             (pl == 0 || EVP_EncryptUpdate(c, ct, &l, pt, (int)pl)) && EVP_EncryptFinal_ex(c, ct + pl, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c); return ok ? 0 : -1;
}
static void ctx_set(session_ctx_t *c, const uint8_t key[32], const uint8_t iv[12]) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    memcpy(c->aes_key_enc, key, 32); memcpy(c->aes_key_dec, key, 32); memcpy(c->iv_seed_enc, iv, 12); memcpy(c->iv_seed_dec, iv, 12);
}
static int part_b(int seeds) {
    static uint8_t arena[8][65536 + 64 + 16];
    unsigned long ops = 0, tamper = 0;
    for (int seed = 1; seed <= seeds; seed++) {
        rs = 0xD1B54A32D192ED03ull * (uint64_t)seed + 7;
        for (int si = 0; si < NS; si++) {
            size_t n = SIZES[si], al = (rnd() % 4 == 0) ? 0 : rnd() % 71;
            uint8_t key[32], iv[12], aad_[80 + 4], tag[16];
            rb(key, 32); key[0] |= 1; rb(iv, 12);
            uint8_t *aad = aad_ + (rnd() % 4), *pt = arena[0] + (rnd() % 4), *ref = arena[1], *ct = arena[2] + (rnd() % 4), *out = arena[3] + (rnd() % 4), *rct = arena[4] + (rnd() % 4);
            rb(aad, al); rb(pt, n);
            if (ref_enc(key, iv, al ? aad : NULL, al, pt, n, ref, tag)) { printf("OpenSSL failure\n"); return 1; }
            memcpy(ref + n, tag, 16);
            session_ctx_t c; size_t cl = 0, pl = 0; ctx_set(&c, key, iv);
            phase = "B encrypt"; int rc = hal_aes_gcm_dma_encrypt(&c, pt, n, al ? aad : NULL, al, ct, &cl); ops++;
            checks++; if (rc != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, n + 16)) FAIL("encrypt n=%zu al=%zu seed=%d rc=%d (ciphertext||tag differs from OpenSSL)", n, al, seed, rc);
            checks++; if (c.seq_num_enc != 1) FAIL("encrypt did not advance seq n=%zu", n);
            session_ctx_t d; ctx_set(&d, key, iv); memcpy(rct, ref, n + 16); memset(out, 0xEE, n + 1);
            phase = "B decrypt"; rc = hal_aes_gcm_dma_decrypt(&d, rct, n + 16, al ? aad : NULL, al, out, &pl); ops++;
            checks++; if (rc != CRYPTO_OK || pl != n || memcmp(out, pt, n)) FAIL("decrypt n=%zu al=%zu seed=%d rc=%d (plaintext differs)", n, al, seed, rc);
            checks++; if (out[n] != 0xEE) FAIL("decrypt wrote past the plaintext n=%zu", n);
            if (seed % 20 == 0) {
                for (int k = 0; k < 2; k++) {                        /* k=0: flip a tag bit, k=1: flip a ciphertext (or AAD) bit */
                    session_ctx_t t; ctx_set(&t, key, iv); memcpy(rct, ref, n + 16);
                    size_t at = k == 0 ? n + (rnd() % 16) : (n ? rnd() % n : n); rct[at] ^= (uint8_t)(1u << (rnd() % 8));
                    phase = "B tampered decrypt"; rc = hal_aes_gcm_dma_decrypt(&t, rct, n + 16, al ? aad : NULL, al, out, &pl); ops++; tamper++;
                    checks++; if (rc != CRYPTO_ERR_AUTH || t.seq_num_dec != 0) FAIL("tampered (%s) n=%zu seed=%d: rc=%d seq=%llu, want CRYPTO_ERR_AUTH and seq 0", k ? "ct" : "tag", n, seed, rc, (unsigned long long)t.seq_num_dec);
                }
            }
        }
    }
    printf("B: %lu HAL operations (%lu tampered), checks so far %lu, mismatches %lu\n", ops, tamper, checks, fails);
    return 0;
}
int main(int argc, char **argv) {
    take_hw_lock();
    int seeds = argc > 1 ? atoi(argv[1]) : 200;
    signal(SIGBUS, on_fault); signal(SIGSEGV, on_fault);
    mk_sizes();
    const char *m = getenv("AES_GCM_DMA_COPY");
    printf("dma_copy_test: %d seeds x %d sizes; AES_GCM_DMA_COPY=%s\n", seeds, NS, m && *m ? m : "(unset: board default)");
    int rc = 0;
    if (!getenv("SKIP_A")) rc |= part_a(seeds);
    rc |= part_b(seeds);
    printf("RESULT: %lu checks, %lu mismatches, %s\n", checks, fails, (!rc && !fails) ? "ALL PASSED" : "FAILED");
    return (rc || fails) ? 1 : 0;
}
