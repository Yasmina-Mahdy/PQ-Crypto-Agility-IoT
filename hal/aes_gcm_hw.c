/*
 * hal/aes_gcm_hw.c
 * HW backend — register sequence for the AES-GCM accelerator.
 *
 * Register map and operation sequence: hal/aes_gcm_regs.h
 * Byte order:   register words are big-endian (byte 0 in bits 31:24),
 *               RTL passes through.
 *
 * IV construction matches crypto_api.c and aes_gcm_sw.c:
 *   iv[0..3]  = iv_seed unchanged
 *   iv[4..11] = iv_seed XOR seq_num (little-endian)
 *
 * Output format matches libsodium: ct_out = ciphertext || 16-byte tag
 *
 * Full GCM in HW: any AAD length, any message length (AES-256, 96-bit IV,
 * 128-bit tag). Messages are fed as 16-byte blocks over AXI-Lite; the last
 * AAD block and the last data block may be partial.
 *
 * Verified in RTL co-simulation: hw/aes_gcm/cosim at tag archive/investigate-aes-gcm (build with
 * -DAES_GCM_HW_SIM, register accesses go to the simulated AXI bus).
 */

#include <string.h>
#include <time.h>
#include "hal.h"
#include "aes_gcm_regs.h"
#include "board_config.h"
#include "reg_guard.h"
#include "pq_percall.h"

/* Bits added by the RTL fix (STATUS never stale, decrypt). Pending the
 * aes_gcm_regs.h update (docs/data/aes_gcm_regs_h.patch); these guards become
 * no-ops once the header defines them. */
#ifndef AES_STATUS_TAG_READY
#define AES_STATUS_TAG_READY    (1u << 2)   /* TAG0-3 valid for last DONE */
#endif
#ifndef AES_STATUS_ERR
#define AES_STATUS_ERR          (1u << 5)   /* NEXT/DONE without INIT */
#endif
#ifndef AES_REG_BLKCFG
#define AES_REG_BLKCFG          (0x68)  /* next block: [3:0] bytes (0=16), [8] AAD */
#define AES_BLKCFG_AAD          (1u << 8)
#endif

/* Register offset check (hal/reg_guard.h): the core's register map repeats every 0x80 bytes; a bad offset never touches the hardware. */
static pq_regguard_t g_hg_core = PQ_REGGUARD_INIT("aes_gcm_hw core", AES_CORE_WINDOW);
unsigned long hal_aes_gcm_hw_reg_bad_count(void) { return pq_regguard_count(&g_hg_core); }
_Static_assert(PQ_REG_OFFSET_OK(AES_REG_BLKCFG, AES_CORE_WINDOW), "BLKCFG outside the AES core window");

#define POLL_TIMEOUT 1000000
#define POLL_DEADLINE_MS 500   /* wall-clock bound on one wait, in addition to POLL_TIMEOUT reads */
#define BLOCK_BYTES  16
#define TAG_BYTES    16
/* GCM limit for a 96-bit IV: 2^32 - 2 counter blocks */
#define GCM_MAX_MSG_BYTES ((((uint64_t)1 << 32) - 2) * BLOCK_BYTES)

/* ----------------------------------------------------------------
 * Register access
 * ---------------------------------------------------------------- */
#ifdef AES_GCM_HW_SIM
/* Provided by the co-simulation harness (offset = byte offset from base). */
uint32_t aes_gcm_sim_read(uint32_t offset);
void     aes_gcm_sim_write(uint32_t offset, uint32_t value);

typedef int hw_dev_t;
static int  hw_open(hw_dev_t *dev)
{
    *dev = 0;
    if (!pq_board_get()) return CRYPTO_ERR_BACKEND;      /* unknown PQ_BOARD: refuse */
    if (pq_id_check_mode())                              /* warn-only; the sim checks on every open */
        pq_aes_id_report(aes_gcm_sim_read(AES_REG_ID), aes_gcm_sim_read(AES_REG_VERSION));
    return CRYPTO_OK;
}
static void hw_close(hw_dev_t *dev) { (void)dev; }
void hal_aes_gcm_hw_unmap(void) { pq_aes_shadow_invalidate(); }
static void wr(hw_dev_t *dev, unsigned long reg, uint32_t v)
{ (void)dev; if (pq_regguard_ok(&g_hg_core, reg)) aes_gcm_sim_write((uint32_t)reg, v); }
static uint32_t rd(hw_dev_t *dev, unsigned long reg)
{ (void)dev; return pq_regguard_ok(&g_hg_core, reg) ? aes_gcm_sim_read((uint32_t)reg) : PQ_REG_BAD_READ; }

#else
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>

typedef volatile uint32_t *hw_dev_t;

/* The register window is opened and mapped once, on first use, and stays
 * mapped for the life of the process (open/mmap/close/munmap per call cost
 * ~40 us, about 80% of a 16-byte encrypt on the KR260). Initialisation is
 * lazy and thread-safe (double-checked, release/acquire); a failed attempt
 * is not cached, so the next call retries. */
static _Atomic(volatile uint32_t *) g_regs;
static pthread_mutex_t g_regs_lock = PTHREAD_MUTEX_INITIALIZER;

static int hw_open(hw_dev_t *dev) {
    volatile uint32_t *r = atomic_load_explicit(&g_regs, memory_order_acquire);
    if (!r) {
        pthread_mutex_lock(&g_regs_lock);
        r = atomic_load_explicit(&g_regs, memory_order_relaxed);
        if (!r) {
            const pq_board_t *board = pq_board_get();   /* NULL: unknown PQ_BOARD, never guess an address */
            if (!board) {
                pthread_mutex_unlock(&g_regs_lock);
                return CRYPTO_ERR_BACKEND;
            }
            int fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
            if (fd < 0) {
                pthread_mutex_unlock(&g_regs_lock);
                return CRYPTO_ERR_BACKEND;
            }
            void *base = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, (off_t)board->aes_base);
            close(fd);
            if (base == MAP_FAILED) {
                pthread_mutex_unlock(&g_regs_lock);
                return CRYPTO_ERR_BACKEND;
            }
            r = (volatile uint32_t *)base;
            if (pq_id_check_mode())      /* before first use; warn-only, never fails (today's bitstreams have no ID) */
                pq_aes_id_report(r[AES_REG_ID / 4], r[AES_REG_VERSION / 4]);
            atomic_store_explicit(&g_regs, r, memory_order_release);
        }
        pthread_mutex_unlock(&g_regs_lock);
    }
    *dev = r;
    return CRYPTO_OK;
}
static void hw_close(hw_dev_t *dev) { (void)dev; }   /* mapping is kept */

/* Drop the register mapping (the bitstream is about to change). The caller holds the HAL hardware
 * lock, so no call is using it; the next hw_open maps the window again. */
void hal_aes_gcm_hw_unmap(void) {
    pthread_mutex_lock(&g_regs_lock);
    pq_aes_shadow_invalidate();
    volatile uint32_t *r = atomic_exchange_explicit(&g_regs, NULL, memory_order_acq_rel);
    if (r) munmap((void *)r, 0x1000);
    pthread_mutex_unlock(&g_regs_lock);
}
/* /dev/mem + O_SYNC maps as Device memory: accesses to the same device are
 * not reordered, so no explicit barrier is needed between them. */
static void wr(hw_dev_t *dev, unsigned long reg, uint32_t v)
{ if (pq_regguard_ok(&g_hg_core, reg)) (*dev)[reg / 4] = v; }
static uint32_t rd(hw_dev_t *dev, unsigned long reg)
{ return pq_regguard_ok(&g_hg_core, reg) ? (*dev)[reg / 4] : PQ_REG_BAD_READ; }
#endif

/* bytes -> big-endian register words and back */
static void write_words(hw_dev_t *dev, unsigned long reg0, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4)
        wr(dev, reg0 + 4u * i, ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                               ((uint32_t)b[2] << 8)  |  (uint32_t)b[3]);
}
/* KEY / NONCE words through the register shadow (single-owner mode, hal/pq_percall.h): a register that already holds the value is
 * not written again. The shadow is shared with the DMA backend, so neither can leave the other with a wrong belief. */
static void write_words_s(hw_dev_t *dev, unsigned long reg0, const uint8_t *b, int n, int shadow) {
    for (int i = 0; i < n; i++, b += 4) {
        uint32_t w = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
        unsigned long r = reg0 + 4u * i;
        if (shadow && pq_shadow_hit(&pq_aes_core_shadow, (unsigned)r, w)) continue;
        wr(dev, r, w);
        if (shadow) pq_shadow_set(&pq_aes_core_shadow, (unsigned)r, w);
    }
}

static void read_words(hw_dev_t *dev, unsigned long reg0, uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4) {
        uint32_t w = rd(dev, reg0 + 4u * i);
        b[0] = (uint8_t)(w >> 24); b[1] = (uint8_t)(w >> 16);
        b[2] = (uint8_t)(w >> 8);  b[3] = (uint8_t)w;
    }
}

/* Wait until STATUS has all bits of 'mask' set (want_set) or clear. */
static int64_t now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_status(hw_dev_t *dev, uint32_t mask, int want_set) {
    int64_t deadline = now_ms() + POLL_DEADLINE_MS;
    for (long t = 0; t < POLL_TIMEOUT; t++) {
        if ((t & 0xFFF) == 0xFFF && now_ms() > deadline) return CRYPTO_ERR_BACKEND;   /* timeout */
        uint32_t s = rd(dev, AES_REG_STATUS);
        if (s & AES_STATUS_ERR) return CRYPTO_ERR_BACKEND;
        if (want_set ? ((s & mask) == mask) : ((s & mask) == 0)) return CRYPTO_OK;
    }
    return CRYPTO_ERR_BACKEND;
}

static void command(hw_dev_t *dev, uint32_t cmd) {
    wr(dev, AES_REG_CTRL, cmd);
    wr(dev, AES_REG_CTRL, 0);    /* next command needs a new rising edge */
}

/* Build per-packet IV: iv_seed XOR seq_num into bytes 4-11 */
static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

/* Feed len bytes as consecutive blocks. AAD blocks (aad != 0) only update
 * GHASH; data blocks return their output in out (may alias in). Only the
 * last block may be partial: the RTL zero-pads it for GHASH and masks it. */
static int feed_blocks(hw_dev_t *dev, int aad, const uint8_t *in, size_t len, uint8_t *out) {
    for (size_t off = 0; off < len; off += BLOCK_BYTES) {
        size_t n = (len - off < BLOCK_BYTES) ? (len - off) : BLOCK_BYTES;
        uint8_t blk[BLOCK_BYTES] = {0};
        memcpy(blk, in + off, n);

        write_words(dev, AES_REG_BLOCK0, blk, 4);
        /* BLKCFG: valid bytes (16 -> 0) and AAD flag, sampled with NEXT */
        wr(dev, AES_REG_BLKCFG, (uint32_t)(n & 0xF) | (aad ? AES_BLKCFG_AAD : 0));
        command(dev, AES_CTRL_NEXT);
        int ret = wait_status(dev, AES_STATUS_VALID, 1);
        if (ret != CRYPTO_OK) return ret;

        if (!aad) {
            read_words(dev, AES_REG_BLOCK0, blk, 4);
            memcpy(out + off, blk, n);
        }
    }
    return CRYPTO_OK;
}

/* One complete GCM operation. in = PT (encrypt) or CT (decrypt), out = the
 * other one (len bytes, may alias in); tag = tag computed over AAD and CT. */
static int hw_gcm(const uint8_t key[32], const uint8_t iv[12], int decrypt,
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[TAG_BYTES]) {
    hw_dev_t dev;
    int ret = hw_open(&dev);
    if (ret != CRYPTO_OK) return ret;

    /* INIT latches KEY, NONCE and the direction - write them first */
    const int shadow = pq_owner_aes();
    static const uint8_t j0_ctr[4] = { 0, 0, 0, 1 };
    write_words_s(&dev, AES_REG_KEY0, key, 8, shadow);
    write_words_s(&dev, AES_REG_NONCE0, iv, 3, shadow);
    write_words_s(&dev, AES_REG_NONCE3, j0_ctr, 1, shadow);   /* J0 counter for a 96-bit IV */

    command(&dev, AES_CTRL_INIT | (decrypt ? AES_CTRL_DECRYPT : 0));
    ret = wait_status(&dev, AES_STATUS_BUSY, 0);           /* key schedule + H */

    /* GCM order: all AAD blocks, then all data blocks, then the tag */
    if (ret == CRYPTO_OK) ret = feed_blocks(&dev, 1, aad, aad_len, NULL);
    if (ret == CRYPTO_OK) ret = feed_blocks(&dev, 0, in, len, out);
    if (ret == CRYPTO_OK) {
        command(&dev, AES_CTRL_DONE);
        ret = wait_status(&dev, AES_STATUS_TAG_READY, 1);
    }
    if (ret == CRYPTO_OK)
        read_words(&dev, AES_REG_TAG0, tag, 4);
    else pq_aes_shadow_invalidate();                       /* a failed job: believe nothing about the registers */

    hw_close(&dev);
    return ret;
}

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out) {
    if (!ctx || !ct_out || !ct_len_out) return CRYPTO_ERR_INVALID;
    if ((ad_len && !ad) || (pt_len && !pt)) return CRYPTO_ERR_INVALID;
    /* UNSUPPORTED (not INVALID): hal.c falls back to SW only on this code */
    if (pt_len > GCM_MAX_MSG_BYTES) return CRYPTO_ERR_UNSUPPORTED;
    /* The IV is built from seq_num: never wrap it. The last value (UINT64_MAX) is never used,
     * so the counter cannot return to 0 and repeat an IV under the same key. The session must be re-keyed. */
    if (ctx->seq_num_enc == UINT64_MAX) return CRYPTO_ERR_INVALID;

    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);

    int ret = hw_gcm(ctx->aes_key_enc, iv, 0, ad, ad_len, pt, pt_len, ct_out, ct_out + pt_len);
    if (ret != CRYPTO_OK) {
        /* timeout / core error: blocks written so far are partial output, never leave them.
         * seq_num_enc and *ct_len_out are untouched, so the caller can retry with the same IV. */
        memset(ct_out, 0, pt_len + TAG_BYTES);
        return ret;
    }

    *ct_len_out = pt_len + TAG_BYTES;  /* matches libsodium output format */
    ctx->seq_num_enc++;
    return CRYPTO_OK;
}

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out) {
    if (!ctx || !ct || !pt_len_out || ct_len < TAG_BYTES) return CRYPTO_ERR_INVALID;
    size_t pt_len = ct_len - TAG_BYTES;
    if ((ad_len && !ad) || (pt_len && !pt_out)) return CRYPTO_ERR_INVALID;
    if (pt_len > GCM_MAX_MSG_BYTES) return CRYPTO_ERR_UNSUPPORTED;   /* hal.c falls back to SW */

    uint8_t expected_tag[TAG_BYTES], computed_tag[TAG_BYTES], iv[12];
    memcpy(expected_tag, ct + pt_len, TAG_BYTES);   /* before pt_out may overwrite ct */
    build_iv(ctx->iv_seed_dec, ctx->seq_num_dec, iv);

    int ret = hw_gcm(ctx->aes_key_dec, iv, 1, ad, ad_len, ct, pt_len, pt_out, computed_tag);
    if (ret != CRYPTO_OK) {
        memset(pt_out, 0, pt_len);
        return ret;
    }

    /* Constant-time tag comparison — must not short-circuit */
    uint8_t diff = 0;
    for (int i = 0; i < TAG_BYTES; i++) diff |= computed_tag[i] ^ expected_tag[i];
    if (diff != 0) {
        memset(pt_out, 0, pt_len);     /* never release unauthenticated plaintext */
        return CRYPTO_ERR_AUTH;
    }

    *pt_len_out = pt_len;
    ctx->seq_num_dec++;
    return CRYPTO_OK;
}
