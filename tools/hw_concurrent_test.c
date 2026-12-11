/*
 * tools/hw_concurrent_test.c - AES-GCM and Keccak correct AT THE SAME TIME, in one process, through the HAL.
 *
 * Proves that the two engines of the combined bitstream work together the way the gateway uses them:
 * one thread per engine, both calling the public HAL (hal_aes_gcm_encrypt/decrypt with BACKEND_HW, which picks
 * AXI-Lite or DMA and falls back to software; hal_keccak_hash with the FPGA backend), started together on a barrier.
 * Every result is checked against OpenSSL EVP (AES-256-GCM, SHA3-224/256/384/512, SHAKE128/256), never against the
 * project's own software code.
 *
 *   AES thread    random key, 96-bit IV seed and seq_num (the HAL builds IV = seed ^ seq), AAD 0..64 B, message
 *                 0..65536 B (many odd lengths). HAL encrypt -> CT||TAG must equal OpenSSL; HAL decrypt of OpenSSL's
 *                 CT||TAG must give the plaintext; seq_num must advance by one. Every 16th op also flips one bit of
 *                 the tag, the ciphertext or the AAD: the HAL must return CRYPTO_ERR_AUTH, release no plaintext and
 *                 leave seq_num_dec unchanged.
 *   Keccak thread message 0..65536 B, mode rotating SHA3-224/256/384/512, SHAKE128/256 (SHAKE output 1..1016 B:
 *                 longer outputs are served in software by design, hal_keccak.c).
 *
 * Which path served each HAL call is read from the HAL's own counters (hal_get_stats / hal_keccak_get_stats) just
 * before and after the call; each engine's counters are only touched by that engine's thread, so the difference is
 * exact. The start and end (CLOCK_MONOTONIC) of every HAL call are recorded; the OpenSSL reference work is outside
 * those intervals. Overlap is computed only between calls the HARDWARE served (or, with --sw, between all calls).
 * An interval is the wall time of the HAL call (lock, buffer copies, register set-up and the engine), so it is an
 * upper bound on the time the engine itself was busy: timing the engine phase alone would need a hook inside the HAL.
 * To keep the wall-clock overlap honest the two threads are pinned to separate cores (the run fails if that is not
 * possible), and one warm-up call per engine runs before the barrier, so first-call set-up (mmap, buffer, lock file)
 * is not logged as a hardware interval.
 *
 * Do NOT call take_hw_lock() (hal/hal_flock.h) here: hal.c takes /run/aes_gcm_hw.lock itself for every call, and a
 * second descriptor holding it would make every AES call look "busy in another process" and go to software.
 *
 * Usage (board, as root: /dev/mem, /dev/udmabuf*, the lock files):
 *   sudo env PQ_BOARD=kr260_combined ./hw_concurrent_test [--seconds S | --ops N] [--seed N]
 *        [--aes-only | --keccak-only] [--sw] [--self-check-fail]
 *     --seconds S        run each engine for S seconds (default 20)
 *     --ops N            run N operations per engine instead (no time limit)
 *     --seed N           base seed (default: time ^ pid); the per-thread seeds are printed, rerun with --seed N
 *     --aes-only / --keccak-only   one engine only (solo baselines)
 *     --sw               software backends (BACKEND_SW, KECCAK_BACKEND_SW): checks the test itself on a PC
 *     --min-overlap PCT  with both engines, also require the time both HAL calls were in progress to be at least PCT %
 *                        of the smaller engine's total call time (default 0: at least one overlapping pair)
 *     --self-check-fail  inject one fault per check type on purpose (AES: encrypt reference, decrypt reference, a tamper
 *                        that flips nothing; Keccak: digest reference): every one must be detected, then exit 1.
 *                        Needs >= 16 AES ops for the tamper check. Failures beyond the injected ones are reported.
 *   Environment as usual, nothing special here: PQ_BOARD, AES_GCM_DMA_IRQ, KECCAK_IRQ, AES_GCM_DMA_MIN_BYTES, ...
 *
 * Exit: 0 = every check passed (and, without --sw, every engine was served by the hardware with no unexpected
 * software fallback, and with both engines at least one hardware AES call overlapped a hardware Keccak call);
 * 1 = a check failed; 2 = usage or set-up error; 3 = --self-check-fail was NOT detected (the test is broken).
 *
 * Build on the board, from the repo root (as tools/pynq_smoke.c; SOD = the libsodium install prefix with include/ and
 * lib/, e.g. extern/libsodium/install):
 *   gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -Ihal -I$SOD/include tools/hw_concurrent_test.c hal/hal.c \
 *       hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c \
 *       hal/keccak/hal_keccak.c hal/keccak/keccak_hw.c hal/keccak/keccak_sw.c \
 *       $SOD/lib/libsodium.a -lcrypto -lpthread -o build/hw_concurrent_test
 *   (_GNU_SOURCE is defined in each source file, not with -D: hal.c and keccak_hw.c define it themselves and a -D
 *    on the command line only adds "redefined" warnings. Two warnings remain, both in HAL sources: hal.c:59 -Wcomment
 *    (a slash-star inside a comment) and keccak_hw.c:801 -Wformat-truncation.)
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "../hal/hal.h"
#include "../hal/aes_gcm_dma.h"
#include "../hal/fpga_state.h"
#include "../hal/keccak/hal_keccak.h"

#define MAX_MSG      65536u
#define MAX_AAD      64u
#define TAMPER_EVERY 16u
#define MAX_PRINTS   10u           /* detailed mismatch lines per engine; all are counted */

enum { ENG_AES = 0, ENG_KEC = 1 };
static const char *ENG_NAME[2] = {"AES-GCM", "Keccak"};
/* path of one HAL call. AES: SW (BACKEND_SW asked), AXI, DMA, FALLBACK (BACKEND_HW served by SW). Keccak: SW, HW. */
enum { P_SW = 0, P_AXI = 1, P_DMA = 2, P_FALLBACK = 3, P_KHW = 4, P_COUNT = 5 };
static const char *PATH_NAME[P_COUNT] = {"software", "AXI-Lite", "DMA", "SW fallback", "FPGA"};
static const char *MODE_NAME[KECCAK_NUM_MODES] = {"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"};

/* ------------------------------------------------------------------ small helpers */
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
static uint64_t splitmix(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}
typedef struct { uint64_t s; } rng_t;      /* xorshift64*, one per thread */
static uint32_t rnd(rng_t *g) {
    g->s ^= g->s >> 12; g->s ^= g->s << 25; g->s ^= g->s >> 27;
    return (uint32_t)((g->s * 0x2545F4914F6CDD1Dull) >> 32);
}
static uint64_t rnd64(rng_t *g) { uint64_t h = rnd(g); return (h << 32) | rnd(g); }
static void rnd_bytes(rng_t *g, uint8_t *b, size_t n) {
    size_t i = 0;
    for (; i + 4 <= n; i += 4) { uint32_t v = rnd(g); memcpy(b + i, &v, 4); }
    for (; i < n; i++) b[i] = (uint8_t)rnd(g);
}
/* 0..max: 1/8 edge values, 1/2 random odd, 3/8 random */
static size_t pick_len(rng_t *g, size_t max) {
    static const size_t edge[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1023, 1024, 1025,
                                  4095, 4096, 4097, 65535, 65536};
    uint32_t r = rnd(g) % 8;
    size_t n;
    if (r == 0) n = edge[rnd(g) % (sizeof edge / sizeof edge[0])];
    else {
        n = rnd(g) % (max + 1);
        if (r <= 4) n |= 1;
    }
    return n > max ? (max & 1 ? max : max - 1) : n;
}

/* ------------------------------------------------------------------ per-call intervals */
typedef struct { uint64_t t0, t1; uint8_t path; } ival_t;
typedef struct { ival_t *v; size_t n, cap; } ivec_t;
static void ivec_push(ivec_t *a, uint64_t t0, uint64_t t1, int path) {
    if (a->n == a->cap) {
        size_t nc = a->cap ? a->cap * 2 : 65536;
        ival_t *nv = realloc(a->v, nc * sizeof *nv);
        if (!nv) { fprintf(stderr, "out of memory for the interval log\n"); exit(2); }
        a->v = nv; a->cap = nc;
    }
    a->v[a->n++] = (ival_t){t0, t1, (uint8_t)path};
}

/* ------------------------------------------------------------------ one worker = one engine, one thread */
typedef struct {
    /* configuration: written by main before the thread starts, read-only afterwards */
    int engine, sw, inject, cpu;                         /* cpu: core to pin this thread to, -1 = not pinned */
    uint64_t seed, max_ops, run_ns;
    pthread_barrier_t *bar;
    /* results: written only by this thread, read by main after pthread_join */
    uint64_t ops, calls, bytes, mismatches, auth_fail, unexpected_sw, expected_sw, hw_fail, hw_busy;
    uint64_t by_path[P_COUNT];
    uint64_t start_ns, end_ns, busy_ns;
    unsigned printed;
    int inject_done, inject_seen, pinned;
    ivec_t iv;
} __attribute__((aligned(64))) worker_t;                 /* own cache lines: no false sharing between the two workers */

static void mismatch(worker_t *w, uint64_t op, const char *what, size_t len, const uint8_t *got, const uint8_t *want,
                     size_t n, const char *extra) {
    w->mismatches++;
    if (w->printed++ >= MAX_PRINTS) return;
    char line[512];                                      /* built first, printed in one call: no interleaving between threads */
    int m = snprintf(line, sizeof line, "MISMATCH [%s] op %" PRIu64 " seed %" PRIu64 " len %zu: %s",
                     ENG_NAME[w->engine], op, w->seed, len, what);
#define ADD(...) do { if (m >= 0 && (size_t)m < sizeof line) m += snprintf(line + m, sizeof line - (size_t)m, __VA_ARGS__); } while (0)
    if (extra) ADD(" (%s)", extra);
    if (got && want) {
        size_t i = 0;
        while (i < n && got[i] == want[i]) i++;
        if (i < n) {
            ADD(": first difference at byte %zu: got", i);
            for (size_t k = i; k < n && k < i + 8; k++) ADD(" %02x", got[k]);
            ADD(" want");
            for (size_t k = i; k < n && k < i + 8; k++) ADD(" %02x", want[k]);
        }
    }
#undef ADD
    printf("%s\n", line);
}

/* GUARD bytes past every output the HAL writes must stay untouched (catches a backend writing past the length) */
#define GUARD 32u
static int guard_ok(const uint8_t *p, uint8_t fill) {
    for (unsigned i = 0; i < GUARD; i++) if (p[i] != fill) return 0;
    return 1;
}

/* ------------------------------------------------------------------ AES-GCM */
static int ref_aes_encrypt(EVP_CIPHER_CTX *c, const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad,
                           size_t al, const uint8_t *pt, size_t pl, uint8_t *ct, uint8_t tag[16]) {
    int l;
    int ok = EVP_CIPHER_CTX_reset(c) && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) &&
             EVP_EncryptInit_ex(c, NULL, NULL, key, iv) &&
             (al == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)al)) &&
             (pl == 0 || EVP_EncryptUpdate(c, ct, &l, pt, (int)pl)) &&
             EVP_EncryptFinal_ex(c, ct + pl, &l) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    return ok ? 0 : -1;
}

static int aes_path(const hal_stats_t *a, const hal_stats_t *b) {
    if (b->dma_enc != a->dma_enc || b->dma_dec != a->dma_dec) return P_DMA;
    if (b->axi_enc != a->axi_enc || b->axi_dec != a->axi_dec) return P_AXI;
    if (b->sw_fallback_enc != a->sw_fallback_enc || b->sw_fallback_dec != a->sw_fallback_dec) return P_FALLBACK;
    return P_SW;
}

/* buffers of MAX_MSG + 16 + GUARD bytes; ref = CT||TAG under the encrypt key, refd = CT||TAG under the decrypt key */
typedef struct { uint8_t *pt, *ref, *refd, *hw, *out, *tmp, *ptx; uint8_t aad[MAX_AAD], aadt[MAX_AAD]; EVP_CIPHER_CTX *evp; } aes_buf_t;
#define AES_BUF (MAX_MSG + 16 + GUARD)

/* After a rejected decrypt the backends leave the output untouched (DMA), zeroed (AXI-Lite) or filled with a marker
 * (libsodium 1.0.23 writes 0xd0), so "released" is judged against what a leaking backend would hand out, not against
 * a fill pattern: any 16-byte block equal to that block of `pt`, or a final partial block of >= 4 bytes equal to it.
 * The plaintext is random, so a chance match is <= 2^-32 per op. GCM is CTR mode: a flipped CT bit flips exactly
 * that plaintext bit, so for a CT flip the caller checks against pt AND against pt with the same bit flipped.
 * Messages of 1..3 bytes cannot be judged and are not. */
static int plaintext_released(const uint8_t *out, const uint8_t *pt, size_t pl) {
    size_t i = 0;
    for (; i + 16 <= pl; i += 16) if (!memcmp(out + i, pt + i, 16)) return 1;
    return pl - i >= 4 && !memcmp(out + i, pt + i, pl - i);
}

/* one HAL call, timed, with its path recorded. dir 0 = encrypt, 1 = decrypt */
static int aes_call(worker_t *w, int dir, session_ctx_t *c, const uint8_t *in, size_t inlen, const uint8_t *ad,
                    size_t al, uint8_t *out, size_t *olen) {
    hal_stats_t s0, s1;
    hal_get_stats(&s0);
    uint64_t t0 = now_ns();
    int r = dir == 0 ? hal_aes_gcm_encrypt(c, inlen ? in : NULL, inlen, al ? ad : NULL, al, out, olen)
                     : hal_aes_gcm_decrypt(c, in, inlen, al ? ad : NULL, al, out, olen);
    uint64_t t1 = now_ns();
    hal_get_stats(&s1);
    int p = aes_path(&s0, &s1);
    w->calls++; w->busy_ns += t1 - t0; w->by_path[p]++;
    if (p == P_FALLBACK) w->unexpected_sw++;
    if (s1.hw_busy_fallbacks != s0.hw_busy_fallbacks || s1.xproc_busy_fallbacks != s0.xproc_busy_fallbacks) w->hw_busy++;
    if (p == P_SW) {
        if (w->sw) w->expected_sw++;
        else w->unexpected_sw++;                         /* BACKEND_HW asked, but counted as BACKEND_SW: impossible */
    }
    ivec_push(&w->iv, t0, t1, p);
    return r;
}

static void build_iv(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) {   /* spec of hal/aes_gcm_sw.c build_iv */
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i));
}

static void aes_op(worker_t *w, rng_t *g, aes_buf_t *b, uint64_t op) {
    /* separate encrypt and decrypt keys, IV seeds and seq_nums (the gateway uses one per direction): a backend that
     * decrypts with the encrypt material, or advances the other direction's counter, fails */
    uint8_t key[32], seed[12], iv[12], keyd[32], seedd[12], ivd[12];
    char d[112];
    rnd_bytes(g, key, 32); rnd_bytes(g, seed, 12);
    rnd_bytes(g, keyd, 32); rnd_bytes(g, seedd, 12);
    uint64_t seq = rnd64(g) & 0x0000FFFFFFFFFFFFull, seqd = rnd64(g) & 0x0000FFFFFFFFFFFFull;   /* +1 never wraps */
    build_iv(seed, seq, iv);
    build_iv(seedd, seqd, ivd);
    size_t al = rnd(g) % (MAX_AAD + 1);
    if (rnd(g) & 1) al |= 1;
    if (al > MAX_AAD) al = MAX_AAD - 1;
    size_t pl = pick_len(g, MAX_MSG);
    rnd_bytes(g, b->aad, al);
    rnd_bytes(g, b->pt, pl);
    if (ref_aes_encrypt(b->evp, key, iv, b->aad, al, b->pt, pl, b->ref, b->ref + pl) ||
        ref_aes_encrypt(b->evp, keyd, ivd, b->aad, al, b->pt, pl, b->refd, b->refd + pl)) {
        fprintf(stderr, "OpenSSL AES-GCM reference failed\n");
        exit(2);
    }

    session_ctx_t c;
    memset(&c, 0, sizeof c);
    c.backend = w->sw ? BACKEND_SW : BACKEND_HW;
    memcpy(c.aes_key_enc, key, 32);  memcpy(c.aes_key_dec, keyd, 32);
    memcpy(c.iv_seed_enc, seed, 12); memcpy(c.iv_seed_dec, seedd, 12);
    c.seq_num_enc = seq;
    c.seq_num_dec = seqd;

    /* 1. encrypt: CT||TAG == OpenSSL (encrypt key), only seq_num_enc advances, nothing written past CT||TAG */
    size_t olen = 0;
    memset(b->hw, 0x5C, pl + 16 + GUARD);
    int r = aes_call(w, 0, &c, b->pt, pl, b->aad, al, b->hw, &olen);
    w->bytes += pl;
    int inj = w->inject && !(w->inject_done & 1);        /* --self-check-fail: corrupt this op's reference copy */
    if (inj) { b->ref[pl] ^= 0x01; w->inject_done |= 1; }
    if (r != CRYPTO_OK || olen != pl + 16 || c.seq_num_enc != seq + 1 || c.seq_num_dec != seqd ||
        memcmp(b->hw, b->ref, pl + 16) || !guard_ok(b->hw + pl + 16, 0x5C)) {
        snprintf(d, sizeof d, "ret=%d olen=%zu seq_enc+%" PRIu64 " seq_dec+%" PRIu64 " aad=%zu guard=%s", r, olen,
                 c.seq_num_enc - seq, c.seq_num_dec - seqd, al, guard_ok(b->hw + pl + 16, 0x5C) ? "ok" : "OVERWRITTEN");
        mismatch(w, op, "encrypt (CT||TAG vs OpenSSL)", pl, b->hw, b->ref, pl + 16, d);
        if (inj) w->inject_seen |= 1;
    }
    if (inj) b->ref[pl] ^= 0x01;                         /* the rest of this op uses the true reference */

    /* 2. decrypt OpenSSL's CT||TAG (decrypt key): plaintext back, only seq_num_dec advances, nothing past pl */
    memset(b->out, 0x5C, pl + 16 + GUARD);
    olen = 0;
    r = aes_call(w, 1, &c, b->refd, pl + 16, b->aad, al, b->out, &olen);
    w->bytes += pl;
    const uint8_t *want = b->pt;
    inj = w->inject && !(w->inject_done & 2) && pl > 0;  /* --self-check-fail: a wrong expected plaintext */
    if (inj) { memcpy(b->ptx, b->pt, pl); b->ptx[pl - 1] ^= 0x80; want = b->ptx; w->inject_done |= 2; }
    if (r != CRYPTO_OK || olen != pl || c.seq_num_dec != seqd + 1 || c.seq_num_enc != seq + 1 ||
        memcmp(b->out, want, pl) || !guard_ok(b->out + pl, 0x5C)) {
        snprintf(d, sizeof d, "ret=%d olen=%zu seq_dec+%" PRIu64 " seq_enc+%" PRIu64 " aad=%zu guard=%s", r, olen,
                 c.seq_num_dec - seqd, c.seq_num_enc - seq, al, guard_ok(b->out + pl, 0x5C) ? "ok" : "OVERWRITTEN");
        mismatch(w, op, "decrypt (plaintext)", pl, b->out, want, pl, d);
        if (inj) w->inject_seen |= 2;
    }

    /* 3. every 16th op: one flipped bit in TAG, CT or AAD must be rejected, nothing released, seq_num_dec unchanged */
    if (op % TAMPER_EVERY == TAMPER_EVERY - 1) {
        memcpy(b->tmp, b->refd, pl + 16);
        memcpy(b->aadt, b->aad, al);
        int target;
        do target = (int)(rnd(g) % 3); while ((target == 1 && pl == 0) || (target == 2 && al == 0));
        uint8_t bit = (uint8_t)(1u << (rnd(g) % 8));
        inj = w->inject && !(w->inject_done & 4);        /* --self-check-fail: "tamper" without flipping anything */
        if (inj) { bit = 0; w->inject_done |= 4; }
        size_t pos = 0;
        const char *tname = target == 0 ? "TAG" : target == 1 ? "CT" : "AAD";
        if (target == 0) b->tmp[pl + rnd(g) % 16] ^= bit;
        else if (target == 1) { pos = rnd(g) % pl; b->tmp[pos] ^= bit; }
        else b->aadt[rnd(g) % al] ^= bit;
        c.seq_num_dec = seqd;
        memset(b->out, 0xA5, pl + 16 + GUARD);
        olen = 0;
        r = aes_call(w, 1, &c, b->tmp, pl + 16, b->aadt, al, b->out, &olen);
        w->bytes += pl;
        int leaked = plaintext_released(b->out, b->pt, pl);
        if (target == 1 && !leaked) {                    /* CTR: a leaking backend hands out pt with that bit flipped */
            memcpy(b->ptx, b->pt, pl);
            b->ptx[pos] ^= bit;
            leaked = plaintext_released(b->out, b->ptx, pl);
        }
        int guard = guard_ok(b->out + pl, 0xA5);
        if (r != CRYPTO_ERR_AUTH || leaked || c.seq_num_dec != seqd || !guard) {
            w->auth_fail++;
            if (inj) w->inject_seen |= 4;
            if (w->printed++ < MAX_PRINTS)
                printf("AUTH-CHECK FAIL [AES-GCM] op %" PRIu64 " seed %" PRIu64 " len %zu aad %zu: flipped %s bit: "
                       "ret=%d (want %d) plaintext released=%d seq_num_dec moved=%d guard=%s%s\n",
                       op, w->seed, pl, al, tname, r, CRYPTO_ERR_AUTH, leaked, c.seq_num_dec != seqd,
                       guard ? "ok" : "OVERWRITTEN", inj ? " [injected]" : "");
        }
    }
}

/* ------------------------------------------------------------------ Keccak */
static const EVP_MD *md_for(int mode) {
    switch (mode) {
    case KECCAK_MODE_SHA3_224: return EVP_sha3_224();
    case KECCAK_MODE_SHA3_256: return EVP_sha3_256();
    case KECCAK_MODE_SHA3_384: return EVP_sha3_384();
    case KECCAK_MODE_SHA3_512: return EVP_sha3_512();
    case KECCAK_MODE_SHAKE128: return EVP_shake128();
    default:                   return EVP_shake256();
    }
}
static int ref_keccak(EVP_MD_CTX *c, int mode, const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    unsigned l = 0;
    if (!EVP_DigestInit_ex(c, md_for(mode), NULL) || !EVP_DigestUpdate(c, in, inlen)) return -1;
    if (mode >= KECCAK_MODE_SHAKE128) return EVP_DigestFinalXOF(c, out, outlen) ? 0 : -1;
    return EVP_DigestFinal_ex(c, out, &l) && l == outlen ? 0 : -1;
}

typedef struct { uint8_t *msg; uint8_t out[KECCAK_MAX_OUT_BYTES + GUARD], ref[KECCAK_MAX_OUT_BYTES]; EVP_MD_CTX *evp; } kec_buf_t;

static void keccak_op(worker_t *w, rng_t *g, kec_buf_t *b, uint64_t op) {
    static const size_t digest[4] = {28, 32, 48, 64};
    int mode = (int)(op % KECCAK_NUM_MODES);
    size_t inlen = pick_len(g, MAX_MSG);
    size_t outlen = mode < KECCAK_MODE_SHAKE128 ? digest[mode] : 1 + rnd(g) % KECCAK_MAX_OUT_BYTES;
    rnd_bytes(g, b->msg, inlen);
    if (ref_keccak(b->evp, mode, b->msg, inlen, b->ref, outlen)) { fprintf(stderr, "OpenSSL Keccak reference failed\n"); exit(2); }

    hal_keccak_stats s0, s1;
    memset(b->out, 0x5C, outlen + GUARD);
    hal_keccak_get_stats(&s0);
    uint64_t t0 = now_ns();
    int r = hal_keccak_hash(mode, b->msg, inlen, b->out, outlen);
    uint64_t t1 = now_ns();
    hal_keccak_get_stats(&s1);
    int p = s1.hw_calls != s0.hw_calls ? P_KHW : P_SW;
    w->calls++; w->busy_ns += t1 - t0; w->by_path[p]++; w->bytes += inlen;
    w->hw_fail += s1.hw_fail - s0.hw_fail;
    w->hw_busy += s1.hw_busy - s0.hw_busy;
    if (p == P_SW) {
        if (w->sw || inlen == 0) w->expected_sw++;       /* zero-length messages are hashed in software by design */
        else w->unexpected_sw++;
    }
    ivec_push(&w->iv, t0, t1, p);

    int inj = w->inject && !(w->inject_done & 1);
    if (inj) { b->ref[0] ^= 0x01; w->inject_done |= 1; }
    int guard = guard_ok(b->out + outlen, 0x5C);         /* e.g. lanes*8 bytes copied instead of outlen */
    if (r != 0 || memcmp(b->out, b->ref, outlen) || !guard) {
        char d[96];
        snprintf(d, sizeof d, "%s, out %zu B, ret=%d, path %s, guard %s", MODE_NAME[mode], outlen, r, PATH_NAME[p],
                 guard ? "ok" : "OVERWRITTEN");
        mismatch(w, op, "digest vs OpenSSL", inlen, b->out, b->ref, outlen, d);
        if (inj) w->inject_seen |= 1;
    }
}

/* ------------------------------------------------------------------ thread */
static void *worker_main(void *arg) {
    worker_t *w = arg;
    rng_t g = {w->seed ? w->seed : 1};
    aes_buf_t ab = {0};
    kec_buf_t *kb = NULL;
    if (w->engine == ENG_AES) {
        ab.pt = malloc(AES_BUF); ab.ref = malloc(AES_BUF); ab.refd = malloc(AES_BUF); ab.hw = malloc(AES_BUF);
        ab.out = malloc(AES_BUF); ab.tmp = malloc(AES_BUF); ab.ptx = malloc(AES_BUF); ab.evp = EVP_CIPHER_CTX_new();
        if (!ab.pt || !ab.ref || !ab.refd || !ab.hw || !ab.out || !ab.tmp || !ab.ptx || !ab.evp) {
            fprintf(stderr, "out of memory\n");
            exit(2);
        }
    } else {
        kb = calloc(1, sizeof *kb);
        if (!kb || !(kb->msg = malloc(MAX_MSG)) || !(kb->evp = EVP_MD_CTX_new())) { fprintf(stderr, "out of memory\n"); exit(2); }
    }
    if (w->cpu >= 0) {                                   /* one core per engine thread: wall-clock overlap is not time-slicing */
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(w->cpu, &set);
        w->pinned = pthread_setaffinity_np(pthread_self(), sizeof set, &set) == 0 && sched_getcpu() == w->cpu;
    }
    if (w->bar) pthread_barrier_wait(w->bar);
    w->start_ns = now_ns();
    uint64_t deadline = w->start_ns + w->run_ns;
    for (uint64_t op = 0;; op++) {
        if (w->max_ops ? op >= w->max_ops : now_ns() >= deadline) break;
        if (w->engine == ENG_AES) aes_op(w, &g, &ab, op);
        else keccak_op(w, &g, kb, op);
        w->ops++;
    }
    w->end_ns = now_ns();
    if (w->engine == ENG_AES) {
        free(ab.pt); free(ab.ref); free(ab.refd); free(ab.hw); free(ab.out); free(ab.tmp); free(ab.ptx);
        EVP_CIPHER_CTX_free(ab.evp);
    } else {
        free(kb->msg); EVP_MD_CTX_free(kb->evp); free(kb);
    }
    return NULL;
}

/* ------------------------------------------------------------------ overlap of the two interval logs */
static int counted(const worker_t *w, const ival_t *v) {
    return w->sw ? 1 : (v->path == P_AXI || v->path == P_DMA || v->path == P_KHW);
}
/* copy the counted intervals (sorted by start, disjoint: one thread makes one call at a time) */
static size_t select_ivals(const worker_t *w, ival_t **out) {
    size_t n = 0;
    *out = malloc((w->iv.n ? w->iv.n : 1) * sizeof **out);
    if (!*out) { fprintf(stderr, "out of memory\n"); exit(2); }
    for (size_t i = 0; i < w->iv.n; i++) if (counted(w, &w->iv.v[i])) (*out)[n++] = w->iv.v[i];
    return n;
}
/* number of intervals of a that intersect at least one interval of b (both sorted and disjoint) */
static size_t count_overlapping(const ival_t *a, size_t na, const ival_t *b, size_t nb) {
    size_t j = 0, n = 0;
    for (size_t i = 0; i < na; i++) {
        while (j < nb && b[j].t1 <= a[i].t0) j++;
        if (j < nb && b[j].t0 < a[i].t1) n++;
    }
    return n;
}
/* total time covered by both a and b */
static uint64_t both_busy_ns(const ival_t *a, size_t na, const ival_t *b, size_t nb) {
    size_t i = 0, j = 0;
    uint64_t sum = 0;
    while (i < na && j < nb) {
        uint64_t lo = a[i].t0 > b[j].t0 ? a[i].t0 : b[j].t0, hi = a[i].t1 < b[j].t1 ? a[i].t1 : b[j].t1;
        if (hi > lo) sum += hi - lo;
        if (a[i].t1 < b[j].t1) i++; else j++;
    }
    return sum;
}
static uint64_t sum_ns(const ival_t *a, size_t n) { uint64_t s = 0; for (size_t i = 0; i < n; i++) s += a[i].t1 - a[i].t0; return s; }

/* ------------------------------------------------------------------ main */
static void usage(const char *p) {
    fprintf(stderr, "usage: %s [--seconds S | --ops N] [--seed N] [--aes-only | --keccak-only] [--sw] [--self-check-fail]"
                    " [--min-overlap PCT]\n", p);
    exit(2);
}
static const char *env_or(const char *k) { const char *v = getenv(k); return v ? v : "(unset)"; }
static double pct(double a, double b) { return b > 0 ? 100.0 * a / b : 0.0; }

int main(int argc, char **argv) {
    double seconds = 20.0, min_overlap = 0.0;
    uint64_t ops = 0, seed = 0;
    int have_seed = 0, aes_on = 1, kec_on = 1, sw = 0, inject = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        char *end;
        if (!strcmp(a, "--seconds") && i + 1 < argc) {
            seconds = strtod(argv[++i], &end);
            if (*end || !(seconds > 0 && seconds <= 86400)) usage(argv[0]);   /* also rejects nan and inf */
        } else if (!strcmp(a, "--ops") && i + 1 < argc) {
            const char *v = argv[++i];
            ops = strtoull(v, &end, 0);
            if (*end || *v == '-' || ops == 0 || ops > 1000000000ull) usage(argv[0]);
        } else if (!strcmp(a, "--seed") && i + 1 < argc) {
            const char *v = argv[++i];
            seed = strtoull(v, &end, 0);
            if (*end || *v == '-' || !*v) usage(argv[0]);
            have_seed = 1;
        } else if (!strcmp(a, "--min-overlap") && i + 1 < argc) {
            min_overlap = strtod(argv[++i], &end);
            if (*end || !(min_overlap >= 0 && min_overlap <= 100)) usage(argv[0]);
        }
        else if (!strcmp(a, "--aes-only")) kec_on = 0;
        else if (!strcmp(a, "--keccak-only")) aes_on = 0;
        else if (!strcmp(a, "--sw")) sw = 1;
        else if (!strcmp(a, "--self-check-fail")) inject = 1;
        else usage(argv[0]);
    }
    if (!aes_on && !kec_on) { fprintf(stderr, "--aes-only and --keccak-only together leave nothing to run\n"); return 2; }
    if (!have_seed) seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 20);

    worker_t w[2];
    memset(w, 0, sizeof w);
    for (int e = 0; e < 2; e++) {
        w[e].engine = e; w[e].sw = sw; w[e].inject = inject; w[e].max_ops = ops;
        w[e].run_ns = (uint64_t)(seconds * 1e9);
        w[e].seed = splitmix(seed + (uint64_t)e);
    }
    int on[2] = {aes_on, kec_on};
    w[0].cpu = w[1].cpu = -1;
    if (aes_on && kec_on) {                              /* the first two cores this process may use */
        cpu_set_t set;
        int got = 0;
        if (sched_getaffinity(0, sizeof set, &set) == 0)
            for (int c = 0; c < CPU_SETSIZE && got < 2; c++) if (CPU_ISSET(c, &set)) w[got++].cpu = c;
        if (got < 2) w[0].cpu = w[1].cpu = -1;
    }

    printf("hw_concurrent_test: engines %s%s%s, backend %s, %s, base seed %" PRIu64 " (rerun: --seed %" PRIu64 ")\n",
           aes_on ? "AES-GCM" : "", aes_on && kec_on ? " + " : "", kec_on ? "Keccak" : "",
           sw ? "SOFTWARE (--sw)" : "HARDWARE", ops ? "fixed op count" : "timed", seed, seed);
    if (ops) printf("  %" PRIu64 " ops per engine\n", ops); else printf("  %.1f s per engine\n", seconds);
    for (int e = 0; e < 2; e++) if (on[e]) printf("  %s thread seed %" PRIu64 "\n", ENG_NAME[e], w[e].seed);
    printf("  env: PQ_BOARD=%s AES_GCM_DMA_IRQ=%s KECCAK_IRQ=%s AES_GCM_DMA_MIN_BYTES=%s\n", env_or("PQ_BOARD"),
           env_or("AES_GCM_DMA_IRQ"), env_or("KECCAK_IRQ"), env_or("AES_GCM_DMA_MIN_BYTES"));
    printf("       KECCAK_VERIFY=%s KECCAK_MIN_HW_BYTES=%s KECCAK_SQUEEZE_LANES=%s KECCAK_STRICT=%s\n",
           env_or("KECCAK_VERIFY"), env_or("KECCAK_MIN_HW_BYTES"), env_or("KECCAK_SQUEEZE_LANES"), env_or("KECCAK_STRICT"));
    const char *kv = getenv("KECCAK_VERIFY");
    if (kv && !strcmp(kv, "1"))
        printf("  NOTE: KECCAK_VERIFY=1 also hashes every FPGA result in software INSIDE the HAL call: the Keccak\n"
               "        intervals then include software time and the overlap figures are inflated\n");
    if (aes_on && kec_on) {
        if (w[0].cpu >= 0) printf("  threads pinned: AES-GCM on core %d, Keccak on core %d\n", w[0].cpu, w[1].cpu);
        else printf("  fewer than two cores available: the threads cannot be pinned apart\n");
        printf("  overlap requirement: %s\n", min_overlap > 0 ? "--min-overlap (see below)" : "at least one overlapping pair (--min-overlap 0)");
    }
    if (inject) printf("  --self-check-fail: faults injected on purpose (AES: encrypt and decrypt references, one tamper "
                       "that flips nothing; Keccak: one digest reference)\n");

    /* Hardware runs only on the design the loader recorded (scripts/fpga_swap.sh writes the state file): AES register
     * writes while another bitstream is loaded would program that design's DMA engine (hal/fpga_state.h). */
    if (!sw) {
        const char *need = aes_on && kec_on ? "combined" : aes_on ? "aes" : "keccak";
        int st = aes_on && kec_on ? fpga_state_is_combined() : fpga_state_is(need);
        printf("  FPGA state file %s: %s\n", fpga_state_path(), st == 1 ? "ok" : st == 0 ? "names another design" : "missing");
        if (st != 1) {
            fprintf(stderr, "refusing to touch the hardware: %s does not say '%s'%s (load it with scripts/fpga_swap.sh)\n",
                    fpga_state_path(), need, aes_on && kec_on ? "" : " or 'combined'");
            return 2;
        }
    }
    if (kec_on) {
        keccak_backend_t kb = hal_keccak_init(sw ? KECCAK_BACKEND_SW : KECCAK_BACKEND_HW);
        printf("  Keccak HAL backend: %s\n", kb == KECCAK_BACKEND_HW ? "FPGA" : "software");
        if (!sw && kb != KECCAK_BACKEND_HW) {
            fprintf(stderr, "Keccak FPGA backend not available (bitstream, state file, root?): nothing to test\n");
            return 2;
        }
    }
    if (aes_on) printf("  AES software backend (reference for fallbacks only): %s\n", hal_sw_aes_backend_name());

    /* Warm-up, outside the measurement: the first BACKEND_HW call reads the configuration, opens and maps the DMA
     * buffer and registers (and the UIO device with AES_GCM_DMA_IRQ=1) and opens the lock file. Without this, that
     * one long call would be logged as a hardware interval. One small (AXI-Lite) and one larger (DMA) message. */
    if (aes_on) {
        static uint8_t wpt[256], wct[256 + 16], wout[256];
        session_ctx_t c;
        memset(&c, 0, sizeof c);
        c.backend = sw ? BACKEND_SW : BACKEND_HW;
        c.aes_key_enc[0] = c.aes_key_dec[0] = 1;
        size_t lens[2] = {16, sizeof wpt}, ol;
        for (int i = 0; i < 2; i++) {
            c.seq_num_enc = c.seq_num_dec = 0;
            if (hal_aes_gcm_encrypt(&c, wpt, lens[i], NULL, 0, wct, &ol) != CRYPTO_OK ||
                hal_aes_gcm_decrypt(&c, wct, ol, NULL, 0, wout, &ol) != CRYPTO_OK || memcmp(wout, wpt, lens[i]))
                printf("  warm-up: AES round trip of %zu B failed (the run will show it)\n", lens[i]);
        }
    }
    if (kec_on) {
        static uint8_t wm[256], wd[32];
        hal_keccak_hash(KECCAK_MODE_SHA3_256, wm, sizeof wm, wd, sizeof wd);
    }
    hal_reset_stats();
    hal_keccak_reset_stats();

    pthread_barrier_t bar;
    int nthr = aes_on + kec_on;
    if (nthr == 2 && pthread_barrier_init(&bar, NULL, 2)) { fprintf(stderr, "pthread_barrier_init failed\n"); return 2; }
    pthread_t th[2];
    for (int e = 0; e < 2; e++) {
        if (!on[e]) continue;
        w[e].bar = nthr == 2 ? &bar : NULL;
        if (pthread_create(&th[e], NULL, worker_main, &w[e])) { fprintf(stderr, "pthread_create failed\n"); return 2; }
    }
    for (int e = 0; e < 2; e++) if (on[e]) pthread_join(th[e], NULL);
    if (nthr == 2) pthread_barrier_destroy(&bar);

    /* ---------------- per-engine report */
    int fail = 0, broken = 0, real_fail = 0;
    printf("\n");
    for (int e = 0; e < 2; e++) {
        if (!on[e]) continue;
        worker_t *x = &w[e];
        double span = (x->end_ns - x->start_ns) / 1e9;
        uint64_t hw = x->by_path[P_AXI] + x->by_path[P_DMA] + x->by_path[P_KHW];
        printf("[%s] %" PRIu64 " ops (%" PRIu64 " HAL calls) in %.3f s: %.1f ops/s, %.2f MB/s through the HAL "
               "(%.1f%% of the time inside HAL calls)\n", ENG_NAME[e], x->ops, x->calls, span,
               span > 0 ? x->ops / span : 0, span > 0 ? x->bytes / span / 1e6 : 0, pct(x->busy_ns / 1e9, span));
        printf("  paths:");
        for (int p = 0; p < P_COUNT; p++) if (x->by_path[p]) printf(" %s %" PRIu64, PATH_NAME[p], x->by_path[p]);
        printf("\n  mismatches %" PRIu64 ", auth-check failures %" PRIu64 ", unexpected SW fallbacks %" PRIu64
               ", expected SW %" PRIu64 ", HW failures %" PRIu64 ", HW busy %" PRIu64 "\n",
               x->mismatches, x->auth_fail, x->unexpected_sw, x->expected_sw, x->hw_fail, x->hw_busy);
        if (x->ops == 0) { printf("  FAIL: no operation ran\n"); fail = 1; }
        if (x->mismatches || x->auth_fail) fail = 1;
        if (!sw && hw == 0) { printf("  FAIL: the hardware served none of the calls\n"); fail = 1; }
        if (!sw && (x->unexpected_sw || x->hw_fail)) { printf("  FAIL: hardware calls fell back to software\n"); fail = 1; }
        if (!sw && e == ENG_AES && x->ops && !x->by_path[P_DMA])     /* informational: a PASS without the DMA path */
            printf("  NOTE: no AES call used the DMA path (missing /dev/udmabuf0, or AES_GCM_DMA_MIN_BYTES): "
                   "only AXI-Lite was tested\n");
        if (!sw && e == ENG_AES) {
            const char *ir = getenv("AES_GCM_DMA_IRQ");
            if (ir && !strcmp(ir, "1"))
                printf("  AES_GCM_DMA_IRQ=1: interrupt mode %s\n", hal_aes_gcm_dma_irq_available() ? "available" :
                       hal_aes_gcm_dma_irq_why());
        }
        if (inject) {
            /* AES: bit 0 encrypt compare, bit 1 decrypt compare, bit 2 tamper verdict; Keccak: bit 0 digest compare.
             * Each must have been used AND detected; failures beyond the injected ones are real and reported. */
            unsigned want = e == ENG_AES ? 7u : 1u;
            uint64_t inj_mis = e == ENG_AES ? 2 : 1, inj_auth = e == ENG_AES ? 1 : 0;
            if ((unsigned)x->inject_seen != want) {
                printf("  SELF-CHECK BROKEN: injected faults used 0x%x, detected 0x%x, expected 0x%x%s\n",
                       (unsigned)x->inject_done, (unsigned)x->inject_seen, want,
                       e == ENG_AES && !(x->inject_done & 4) ? " (the tamper check needs at least 16 AES ops)" : "");
                broken = 1;
            } else if (x->mismatches > inj_mis || x->auth_fail > inj_auth) {
                printf("  REAL FAILURES besides the injected ones: %" PRIu64 " mismatches, %" PRIu64 " auth-check failures\n",
                       x->mismatches - inj_mis, x->auth_fail - inj_auth);
                real_fail = 1;
            }
        }
    }
    hal_stats_t hs; hal_get_stats(&hs);
    hal_keccak_stats ks; hal_keccak_get_stats(&ks);
    if (aes_on)
        printf("  HAL AES stats: axi %" PRIu64 "/%" PRIu64 " dma %" PRIu64 "/%" PRIu64 " (enc/dec), sw_fallback %" PRIu64
               "/%" PRIu64 ", sw %" PRIu64 "/%" PRIu64 ", busy %" PRIu64 ", other-process busy %" PRIu64 "\n",
               hs.axi_enc, hs.axi_dec, hs.dma_enc, hs.dma_dec, hs.sw_fallback_enc, hs.sw_fallback_dec, hs.sw_enc,
               hs.sw_dec, hs.hw_busy_fallbacks, hs.xproc_busy_fallbacks);
    if (kec_on)
        printf("  HAL Keccak stats: hw_calls %lu sw_calls %lu hw_fail %lu hw_busy %lu\n",
               ks.hw_calls, ks.sw_calls, ks.hw_fail, ks.hw_busy);

    /* ---------------- overlap */
    if (aes_on && kec_on) {
        ival_t *a, *k;
        size_t na = select_ivals(&w[ENG_AES], &a), nk = select_ivals(&w[ENG_KEC], &k);
        uint64_t lo = w[0].start_ns > w[1].start_ns ? w[0].start_ns : w[1].start_ns;
        uint64_t hi = w[0].end_ns < w[1].end_ns ? w[0].end_ns : w[1].end_ns;
        double window = hi > lo ? (hi - lo) / 1e9 : 0;
        size_t ao = count_overlapping(a, na, k, nk), ko = count_overlapping(k, nk, a, na);
        double both = both_busy_ns(a, na, k, nk) / 1e9, abusy = sum_ns(a, na) / 1e9, kbusy = sum_ns(k, nk) / 1e9;
        const char *what = sw ? "HAL calls" : "HAL calls served by the hardware";
        printf("\nOverlap of %s in progress at the same time\n", what);
        printf("  (an interval is the whole HAL call: lock, buffer copies and register set-up included, so this is an\n"
               "   upper bound on the time both ENGINES computed together; the engine phase alone is not timed)\n");
        printf("  threads %s; both running: %.3f s (start offset %.3f ms)\n",
               w[0].pinned && w[1].pinned ? "pinned to separate cores" : "NOT pinned apart", window,
               (double)(w[0].start_ns > w[1].start_ns ? w[0].start_ns - w[1].start_ns : w[1].start_ns - w[0].start_ns) / 1e6);
        printf("  AES calls overlapping a Keccak call: %zu of %zu (%.1f%%)\n", ao, na, pct((double)ao, (double)na));
        printf("  Keccak calls overlapping an AES call: %zu of %zu (%.1f%%)\n", ko, nk, pct((double)ko, (double)nk));
        double smaller = abusy < kbusy ? abusy : kbusy, share = pct(both, smaller);
        printf("  time with both HAL calls in progress: %.3f s = %.1f%% of AES call time (%.3f s), %.1f%% of Keccak call "
               "time (%.3f s), %.1f%% of the common window; %.1f%% of the smaller (checked against --min-overlap %.1f)\n",
               both, pct(both, abusy), abusy, pct(both, kbusy), kbusy, pct(both, window), share, min_overlap);
        if (ao == 0 || ko == 0) { printf("  FAIL: the two engines never ran at the same time\n"); fail = 1; }
        if (share < min_overlap) { printf("  FAIL: overlap %.1f%% is below --min-overlap %.1f%%\n", share, min_overlap); fail = 1; }
        if (!(w[0].pinned && w[1].pinned)) {
            printf("  FAIL: the threads are not on separate cores, so overlapping wall time may be time-slicing\n");
            fail = 1;
        }
        free(a); free(k);
    }
    hal_keccak_shutdown();
    for (int e = 0; e < 2; e++) free(w[e].iv.v);

    if (broken) { printf("\nRESULT: SELF-CHECK BROKEN (exit 3)\n"); return 3; }
    if (inject) {
        printf("\nRESULT: FAIL as intended (--self-check-fail: every injected fault was detected)%s\n",
               real_fail ? ", AND real failures were found as well (see above)" : "");
        return 1;
    }
    printf("\nRESULT: %s\n", fail ? "FAIL" : "PASS");
    return fail ? 1 : 0;
}
