/*
 * hal/hal_hw_test.c - board test for the AES-GCM accelerator HAL backends.
 *
 * STATUS: written, NOT RUN (needs the KR260 with the new bitstream).
 *
 * Reference: OpenSSL EVP AES-256-GCM (independent of the HAL and of
 * libsodium; works on ARM). libsodium is only probed for availability,
 * because aes_gcm_sw.c depends on crypto_aead_aes256gcm_is_available().
 *
 * Tests, per backend (AXI-Lite = hal_aes_gcm_hw_*, DMA = hal_aes_gcm_dma_*):
 *   1. NIST SP 800-38D TC13 (empty PT) and TC14 (16 zero bytes), AES-256
 *   2. N random vectors, seeded: random non-zero key/IV, AAD and message
 *      lengths from edge values {0,1,15,16,17,31,32,33,64,...} and random.
 *        - HW encrypt vs OpenSSL: CT and TAG compared separately, the first
 *          mismatching 32-bit word is printed (CT word i = bytes 4i..4i+3)
 *        - HW decrypt of OpenSSL's CT||TAG must give the PT
 *        - tampered tag must give CRYPTO_ERR_AUTH, output untouched/wiped,
 *          seq_num unchanged
 *        - seq_num != 0: HW encrypt -> HW decrypt round trip
 *      No reset between operations; keys change every operation.
 *   3. Throughput: 16 B, 1 KiB, 64 KiB, OpenSSL vs each backend.
 *
 * Build (on the board, from hal/):
 *   gcc -O2 -Wall -o hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -lpthread [-DHAVE_SODIUM -lsodium]
 * Run (root: /dev/mem):
 *   sudo ./hal_hw_test [N=200] [seed=1] [--no-dma] [--no-lite]
 * Prerequisites for DMA: u-dma-buf loaded (/dev/udmabuf0, >= 256 KiB; AES_GCM_UDMABUF=<name> to change).
 * Board: PQ_BOARD=kr260 (default) | pynqz2 selects the AES core and DMA addresses (board_config.h).
 * Exit code 0 only if every check passed.
 */
#define _GNU_SOURCE        /* as in the other HAL files; dma_irq.h needs O_CLOEXEC, which _POSIX_C_SOURCE 199309L hides */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <openssl/evp.h>
#ifdef HAVE_SODIUM
#include <sodium.h>
#endif
#include "hal.h"
#include "aes_gcm_dma.h"
#include "../hal/hal_flock.h"

typedef int (*enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
typedef int (*dec_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
typedef struct { const char *name; enc_fn enc; dec_fn dec; int pass, fail; } backend_t_;

/* ---------------------------------------------------------------- reference */
static int ref_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t al,
                       const uint8_t *pt, size_t pl, uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l, ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) &&
                (al == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)al)) &&
                (pl == 0 || EVP_EncryptUpdate(c, ct, &l, pt, (int)pl)) &&
                EVP_EncryptFinal_ex(c, ct + pl, &l) &&
                EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

/* ---------------------------------------------------------------- helpers */
static uint64_t rng_state = 1;
static uint32_t rnd(void) {            /* xorshift64*, deterministic per seed */
    rng_state ^= rng_state >> 12; rng_state ^= rng_state << 25; rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545F4914F6CDD1Dull) >> 32);
}
static void rnd_bytes(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd(); }
static size_t rnd_len(size_t maxr) {
    static const size_t edge[] = {0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 255, 256, 1024};
    return (rnd() & 1) ? edge[rnd() % (sizeof edge / sizeof edge[0])] : rnd() % (maxr + 1);
}
static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static void ctx_set(session_ctx_t *c, const uint8_t key[32], const uint8_t iv[12], uint64_t seq) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_HW;
    memcpy(c->aes_key_enc, key, 32); memcpy(c->aes_key_dec, key, 32);
    memcpy(c->iv_seed_enc, iv, 12);  memcpy(c->iv_seed_dec, iv, 12);
    c->seq_num_enc = c->seq_num_dec = seq;
}

/* first differing 32-bit word, -1 if equal */
static long first_word_diff(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return (long)(i / 4);
    return -1;
}

static void result(backend_t_ *be, int ok, const char *what, size_t al, size_t pl, const char *detail) {
    if (ok) { be->pass++; return; }
    be->fail++;
    printf("  FAIL [%s] %s (AAD %zu B, msg %zu B) %s\n", be->name, what, al, pl, detail ? detail : "");
}

/* ---------------------------------------------------------------- one vector */
static void check_vector(backend_t_ *be, const uint8_t key[32], const uint8_t iv[12],
                         const uint8_t *aad, size_t al, const uint8_t *pt, size_t pl) {
    uint8_t *ref = malloc(pl + 16), *hw = malloc(pl + 16), *out = malloc(pl + 16), *tmp = malloc(pl + 16);
    uint8_t tag[16]; size_t olen; char d[160]; session_ctx_t c;
    if (ref_encrypt(key, iv, aad, al, pt, pl, ref, tag)) { printf("OpenSSL failure\n"); exit(2); }
    memcpy(ref + pl, tag, 16);

    /* HW encrypt vs reference, CT and TAG separately */
    ctx_set(&c, key, iv, 0);
    int r = be->enc(&c, pl ? pt : NULL, pl, al ? aad : NULL, al, hw, &olen);
    long wct = r ? -2 : first_word_diff(hw, ref, pl), wtag = r ? -2 : first_word_diff(hw + pl, ref + pl, 16);
    snprintf(d, sizeof d, "ret=%d CT first bad word %ld, TAG first bad word %ld", r, wct, wtag);
    result(be, r == CRYPTO_OK && olen == pl + 16 && wct == -1 && wtag == -1 && c.seq_num_enc == 1, "encrypt", al, pl, d);

    /* HW decrypt of the reference ciphertext */
    r = be->dec(&c, ref, pl + 16, al ? aad : NULL, al, out, &olen);
    snprintf(d, sizeof d, "ret=%d PT first bad word %ld", r, r ? -2 : first_word_diff(out, pt, pl));
    result(be, r == CRYPTO_OK && olen == pl && !memcmp(out, pt, pl) && c.seq_num_dec == 1, "decrypt", al, pl, d);

    /* tampered tag */
    memcpy(tmp, ref, pl + 16);
    tmp[pl + (rnd() % 16)] ^= (uint8_t)(1u << (rnd() % 8));
    memset(out, 0xA5, pl + 16);
    c.seq_num_dec = 0;
    r = be->dec(&c, tmp, pl + 16, al ? aad : NULL, al, out, &olen);
    int leaked = 0;
    for (size_t i = 0; i < pl; i++) leaked |= (out[i] != 0xA5 && out[i] != 0);   /* untouched or wiped */
    snprintf(d, sizeof d, "ret=%d leaked=%d", r, leaked);
    result(be, r == CRYPTO_ERR_AUTH && !leaked && c.seq_num_dec == 0, "tampered tag rejected", al, pl, d);

    /* seq_num != 0 round trip (IV = seed ^ seq) */
    ctx_set(&c, key, iv, ((uint64_t)rnd() << 32) | rnd());
    r = be->enc(&c, pl ? pt : NULL, pl, al ? aad : NULL, al, hw, &olen);
    int r2 = r ? r : be->dec(&c, hw, olen, al ? aad : NULL, al, out, &olen);
    snprintf(d, sizeof d, "ret=%d/%d", r, r2);
    result(be, r == CRYPTO_OK && r2 == CRYPTO_OK && !memcmp(out, pt, pl), "round trip seq!=0", al, pl, d);

    free(ref); free(hw); free(out); free(tmp);
}

/* ---------------------------------------------------------------- throughput */
static void bench(const char *name, enc_fn enc, size_t len) {
    uint8_t key[32], iv[12], *pt = malloc(len), *ct = malloc(len + 16), tag[16];
    rnd_bytes(key, 32); rnd_bytes(iv, 12); rnd_bytes(pt, len);
    int iters = len <= 1024 ? 2000 : 50, bad = 0;
    session_ctx_t c; ctx_set(&c, key, iv, 0);
    size_t olen;
    double t0 = now_s();
    for (int i = 0; i < iters; i++)
        bad |= enc ? enc(&c, pt, len, NULL, 0, ct, &olen) : ref_encrypt(key, iv, NULL, 0, pt, len, ct, tag);
    double dt = now_s() - t0;
    printf("  %-22s %7zu B : %9.2f MB/s  %8.1f us/op%s\n", name, len,
           (double)len * iters / dt / 1e6, dt / iters * 1e6, bad ? "  (ERRORS)" : "");
    free(pt); free(ct);
}

int main(int argc, char **argv) {
    take_hw_lock();
    int n = 200, use_dma = 1, use_lite = 1;
    uint64_t seed = 1;
    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--no-dma")) use_dma = 0;
        else if (!strcmp(argv[i], "--no-lite")) use_lite = 0;
        else if (pos++ == 0) n = atoi(argv[i]);
        else seed = strtoull(argv[i], NULL, 0);
    }
    rng_state = seed ? seed : 1;
    printf("hal_hw_test: N=%d seed=%llu (replay: hal_hw_test %d %llu)\n", n,
           (unsigned long long)seed, n, (unsigned long long)seed);

#ifdef HAVE_SODIUM
    if (sodium_init() < 0) printf("libsodium: sodium_init failed\n");
    printf("libsodium %s: crypto_aead_aes256gcm_is_available() = %d%s\n", sodium_version_string(),
           crypto_aead_aes256gcm_is_available(),
           crypto_aead_aes256gcm_is_available() ? "" : "  <-- SW backend (aes_gcm_sw.c) cannot work on this CPU");
#else
    printf("libsodium: not probed (build with -DHAVE_SODIUM -lsodium)\n");
#endif

    backend_t_ be[2] = {{"AXI-Lite", hal_aes_gcm_hw_encrypt, hal_aes_gcm_hw_decrypt, 0, 0},
                        {"DMA",      hal_aes_gcm_dma_encrypt, hal_aes_gcm_dma_decrypt, 0, 0}};
    int on[2] = {use_lite, use_dma};

    static const uint8_t zero[32] = {0};
    for (int b = 0; b < 2; b++) {
        if (!on[b]) continue;
        printf("[%s] NIST TC13/TC14\n", be[b].name);
        check_vector(&be[b], zero, zero, NULL, 0, NULL, 0);   /* TC13 */
        check_vector(&be[b], zero, zero, NULL, 0, zero, 16);  /* TC14 */
    }

    uint8_t key[32], iv[12], aad[1024], pt[4096];
    for (int i = 0; i < n; i++) {
        rnd_bytes(key, 32); key[0] |= 1;                      /* non-zero keys */
        rnd_bytes(iv, 12);
        size_t al = rnd_len(96), pl = rnd_len(4096);
        if (al > sizeof aad) al = sizeof aad;
        if (pl > sizeof pt) pl = sizeof pt;
        rnd_bytes(aad, al); rnd_bytes(pt, pl);
        for (int b = 0; b < 2; b++) if (on[b]) check_vector(&be[b], key, iv, aad, al, pt, pl);
    }

    printf("throughput (encrypt, no AAD):\n");
    size_t sizes[] = {16, 1024, 65536};
    for (int s = 0; s < 3; s++) {
        bench("OpenSSL (software)", NULL, sizes[s]);
        if (use_lite) bench("HW AXI-Lite", hal_aes_gcm_hw_encrypt, sizes[s]);
        if (use_dma)  bench("HW DMA", hal_aes_gcm_dma_encrypt, sizes[s]);
    }

    int fail = 0;
    for (int b = 0; b < 2; b++) if (on[b]) {
        printf("RESULT [%s]: %d pass, %d fail\n", be[b].name, be[b].pass, be[b].fail);
        fail += be[b].fail;
    }
    return fail ? 1 : 0;
}
