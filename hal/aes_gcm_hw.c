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
 * HW limits (current RTL): exactly one 16-byte block, no AAD. Other
 * requests return CRYPTO_ERR_UNSUPPORTED (hal.c then uses the SW backend).
 *
 * Verified in RTL co-simulation: hw/aes_gcm/cosim (build with
 * -DAES_GCM_HW_SIM, register accesses go to the simulated AXI bus).
 */

#include <string.h>
#include "hal.h"
#include "aes_gcm_regs.h"

/* Bits added by the RTL fix (STATUS never stale, decrypt). Pending the
 * aes_gcm_regs.h update (docs/aes_gcm_regs_h.patch); these guards become
 * no-ops once the header defines them. */
#ifndef AES_CTRL_DECRYPT
#define AES_CTRL_DECRYPT        (1u << 3)   /* with INIT: 1 = decrypt */
#endif
#ifndef AES_STATUS_TAG_READY
#define AES_STATUS_TAG_READY    (1u << 2)   /* TAG0-3 valid for last DONE */
#endif
#ifndef AES_STATUS_BUSY
#define AES_STATUS_BUSY         (1u << 4)   /* command pending/in progress */
#endif
#ifndef AES_STATUS_ERR
#define AES_STATUS_ERR          (1u << 5)   /* NEXT/DONE without INIT */
#endif

#define POLL_TIMEOUT 1000000
#define BLOCK_BYTES  16
#define TAG_BYTES    16

/* ----------------------------------------------------------------
 * Register access
 * ---------------------------------------------------------------- */
#ifdef AES_GCM_HW_SIM
/* Provided by the co-simulation harness (offset = byte offset from base). */
uint32_t aes_gcm_sim_read(uint32_t offset);
void     aes_gcm_sim_write(uint32_t offset, uint32_t value);

typedef int hw_dev_t;
static int  hw_open(hw_dev_t *dev)  { *dev = 0; return CRYPTO_OK; }
static void hw_close(hw_dev_t *dev) { (void)dev; }
static void wr(hw_dev_t *dev, unsigned long reg, uint32_t v)
{ (void)dev; aes_gcm_sim_write((uint32_t)(reg - AES_GCM_BASE), v); }
static uint32_t rd(hw_dev_t *dev, unsigned long reg)
{ (void)dev; return aes_gcm_sim_read((uint32_t)(reg - AES_GCM_BASE)); }

#else
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>

typedef volatile uint32_t *hw_dev_t;

static int hw_open(hw_dev_t *dev) {
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) return CRYPTO_ERR_BACKEND;
    void *base = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, AES_GCM_BASE);
    close(fd);
    if (base == MAP_FAILED) return CRYPTO_ERR_BACKEND;
    *dev = (volatile uint32_t *)base;
    return CRYPTO_OK;
}
static void hw_close(hw_dev_t *dev) { munmap((void *)*dev, 0x1000); }
/* /dev/mem + O_SYNC maps as Device memory: accesses to the same device are
 * not reordered, so no explicit barrier is needed between them. */
static void wr(hw_dev_t *dev, unsigned long reg, uint32_t v)
{ (*dev)[(reg - AES_GCM_BASE) / 4] = v; }
static uint32_t rd(hw_dev_t *dev, unsigned long reg)
{ return (*dev)[(reg - AES_GCM_BASE) / 4]; }
#endif

/* bytes -> big-endian register words and back */
static void write_words(hw_dev_t *dev, unsigned long reg0, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4)
        wr(dev, reg0 + 4u * i, ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                               ((uint32_t)b[2] << 8)  |  (uint32_t)b[3]);
}

static void read_words(hw_dev_t *dev, unsigned long reg0, uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4) {
        uint32_t w = rd(dev, reg0 + 4u * i);
        b[0] = (uint8_t)(w >> 24); b[1] = (uint8_t)(w >> 16);
        b[2] = (uint8_t)(w >> 8);  b[3] = (uint8_t)w;
    }
}

/* Wait until STATUS has all bits of 'mask' set (want_set) or clear. */
static int wait_status(hw_dev_t *dev, uint32_t mask, int want_set) {
    for (long t = 0; t < POLL_TIMEOUT; t++) {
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

/* One GCM operation on one 16-byte block. in = PT (encrypt) or CT
 * (decrypt); out = the other one; tag = tag computed over the CT. */
static int hw_gcm_one_block(const uint8_t key[32], const uint8_t iv[12], int decrypt,
                            const uint8_t in[BLOCK_BYTES], uint8_t out[BLOCK_BYTES],
                            uint8_t tag[TAG_BYTES]) {
    hw_dev_t dev;
    int ret = hw_open(&dev);
    if (ret != CRYPTO_OK) return ret;

    /* INIT latches KEY, NONCE and the direction - write them first */
    write_words(&dev, AES_REG_KEY0, key, 8);
    write_words(&dev, AES_REG_NONCE0, iv, 3);
    wr(&dev, AES_REG_NONCE3, 0x00000001);  /* J0 counter for a 96-bit IV */

    command(&dev, AES_CTRL_INIT | (decrypt ? AES_CTRL_DECRYPT : 0));
    ret = wait_status(&dev, AES_STATUS_BUSY, 0);           /* key schedule + H */

    if (ret == CRYPTO_OK) {
        write_words(&dev, AES_REG_BLOCK0, in, 4);
        command(&dev, AES_CTRL_NEXT);
        ret = wait_status(&dev, AES_STATUS_VALID, 1);
    }
    if (ret == CRYPTO_OK) {
        read_words(&dev, AES_REG_BLOCK0, out, 4);
        command(&dev, AES_CTRL_DONE);
        ret = wait_status(&dev, AES_STATUS_TAG_READY, 1);
    }
    if (ret == CRYPTO_OK)
        read_words(&dev, AES_REG_TAG0, tag, 4);

    hw_close(&dev);
    return ret;
}

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out) {
    (void)ad;
    if (pt_len != BLOCK_BYTES || ad_len != 0) return CRYPTO_ERR_UNSUPPORTED;

    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);

    int ret = hw_gcm_one_block(ctx->aes_key_enc, iv, 0, pt, ct_out, ct_out + pt_len);
    if (ret != CRYPTO_OK) return ret;

    *ct_len_out = pt_len + TAG_BYTES;  /* matches libsodium output format */
    ctx->seq_num_enc++;
    return CRYPTO_OK;
}

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out) {
    (void)ad;
    if (ct_len < TAG_BYTES) return CRYPTO_ERR_INVALID;
    if (ct_len != BLOCK_BYTES + TAG_BYTES || ad_len != 0) return CRYPTO_ERR_UNSUPPORTED;

    const uint8_t *expected_tag = ct + BLOCK_BYTES;  /* last 16 bytes of input */
    uint8_t iv[12], pt[BLOCK_BYTES], computed_tag[TAG_BYTES];
    build_iv(ctx->iv_seed_dec, ctx->seq_num_dec, iv);

    int ret = hw_gcm_one_block(ctx->aes_key_dec, iv, 1, ct, pt, computed_tag);
    if (ret != CRYPTO_OK) return ret;

    /* Constant-time tag comparison — must not short-circuit */
    uint8_t diff = 0;
    for (int i = 0; i < TAG_BYTES; i++) diff |= computed_tag[i] ^ expected_tag[i];
    if (diff != 0) {
        memset(pt, 0, sizeof pt);      /* never release unauthenticated plaintext */
        return CRYPTO_ERR_AUTH;
    }

    memcpy(pt_out, pt, BLOCK_BYTES);
    *pt_len_out = BLOCK_BYTES;
    ctx->seq_num_dec++;
    return CRYPTO_OK;
}
