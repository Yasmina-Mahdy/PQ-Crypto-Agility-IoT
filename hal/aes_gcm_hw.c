/*
 * hal/aes_gcm_hw.c
 * HW backend — real register sequence for AES-GCM accelerator.
 *
 * Register map: hal/aes_gcm_regs.h
 * Byte order:   HAL swaps (htobe32 on writes, be32toh on reads).
 *               RTL passes through. See docs/byte_order_decision.md.
 *
 * IV construction matches crypto_api.c:
 *   iv[0..3]  = iv_seed unchanged
 *   iv[4..11] = iv_seed XOR seq_num (little-endian)
 *
 * Output format matches libsodium: ct_out = ciphertext || 16-byte tag
 *   ct_len_out = pt_len + 16
 *
 * TODO Day 7 before running:
 *   1. Update AES_GCM_BASE in aes_gcm_regs.h from Vivado Address Editor
 *   2. Confirm STATUS_VALID (bit 1) is correct poll bit after CTRL_NEXT
 *      — Person B's testbench used STATUS_DONE (bit 0) for everything,
 *        but regs.h defines READY=bit0, VALID=bit1. Verify with Person B.
 *   3. Confirm RTL handles decrypt (feeds CT, outputs PT + computed tag)
 *      with no mode bit needed.
 */

#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <endian.h>
#include "hal.h"
#include "aes_gcm_regs.h"

#define POLL_TIMEOUT 1000000

static int hal_hw_mmap(void **base_out) {
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) return CRYPTO_ERR_BACKEND;
    void *base = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, AES_GCM_BASE);
    close(fd);
    if (base == MAP_FAILED) return CRYPTO_ERR_BACKEND;
    *base_out = base;
    return CRYPTO_OK;
}

/* Build per-packet IV: iv_seed XOR seq_num into bytes 4-11 */
static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

/* Write key, trigger key schedule, write IV.
 * Common setup for both encrypt and decrypt. */
static int hw_init_session(volatile uint32_t *regs,
                             const uint8_t *key,
                             const uint8_t *iv_seed,
                             uint64_t seq_num) {
    /* Step 1: Write 256-bit key — 8 words, MSB first */
    for (int i = 0; i < 8; i++) {
        uint32_t word;
        memcpy(&word, key + i * 4, 4);
        regs[(AES_REG_KEY0 - AES_GCM_BASE) / 4 + i] = htobe32(word);
    }

    /* Step 2: Trigger key schedule + H computation */
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = AES_CTRL_INIT;
    int timeout = 0;
    while (!(regs[(AES_REG_STATUS - AES_GCM_BASE) / 4] & AES_STATUS_READY)) {
        if (++timeout > POLL_TIMEOUT) return CRYPTO_ERR_BACKEND;
    }
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = 0;

    /* Step 3: Write IV (NONCE registers) */
    uint8_t iv[12];
    build_iv(iv_seed, seq_num, iv);
    for (int i = 0; i < 3; i++) {
        uint32_t word;
        memcpy(&word, iv + i * 4, 4);
        regs[(AES_REG_NONCE0 - AES_GCM_BASE) / 4 + i] = htobe32(word);
    }
    /* NONCE3 = 0x00000001 always — J0 counter for 96-bit IV, value is symmetric,
     * no byte swap needed */
    regs[(AES_REG_NONCE3 - AES_GCM_BASE) / 4] = 0x00000001;

    return CRYPTO_OK;
}

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out) {
    /* AAD not yet supported — no AAD registers in current RTL */
    (void)ad; (void)ad_len;

    void *base;
    if (hal_hw_mmap(&base) != CRYPTO_OK) return CRYPTO_ERR_BACKEND;
    volatile uint32_t *regs = (volatile uint32_t *)base;

    /* Key schedule + IV */
    if (hw_init_session(regs, ctx->aes_key_enc,
                         ctx->iv_seed_enc, ctx->seq_num_enc) != CRYPTO_OK) {
        munmap(base, 0x1000);
        return CRYPTO_ERR_BACKEND;
    }

    /* Step 4: Encrypt each 16-byte block */
    size_t n_blocks = (pt_len + 15) / 16;
    for (size_t b = 0; b < n_blocks; b++) {
        /* Pad last block with zeros */
        uint8_t din[16] = {0};
        size_t blen = (pt_len - b * 16 < 16) ? (pt_len - b * 16) : 16;
        memcpy(din, pt + b * 16, blen);

        /* Write plaintext to BLOCK registers */
        for (int i = 0; i < 4; i++) {
            uint32_t word;
            memcpy(&word, din + i * 4, 4);
            regs[(AES_REG_BLOCK0 - AES_GCM_BASE) / 4 + i] = htobe32(word);
        }

        /* Trigger encryption */
        regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = AES_CTRL_NEXT;
        int timeout = 0;
        /* TODO: confirm STATUS_VALID (bit 1) vs STATUS_READY (bit 0) with Person B */
        while (!(regs[(AES_REG_STATUS - AES_GCM_BASE) / 4] & AES_STATUS_VALID)) {
            if (++timeout > POLL_TIMEOUT) { munmap(base, 0x1000); return CRYPTO_ERR_BACKEND; }
        }
        regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = 0;

        /* Read ciphertext from BLOCK registers (same address, read direction) */
        for (int i = 0; i < 4; i++) {
            uint32_t word = regs[(AES_REG_BLOCK0 - AES_GCM_BASE) / 4 + i];
            word = be32toh(word);
            memcpy(ct_out + b * 16 + i * 4, &word, 4);
        }
    }

    /* Step 5: Finalize — trigger GHASH tag computation */
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = AES_CTRL_DONE;
    int timeout = 0;
    while (!(regs[(AES_REG_STATUS - AES_GCM_BASE) / 4] & AES_STATUS_READY)) {
        if (++timeout > POLL_TIMEOUT) { munmap(base, 0x1000); return CRYPTO_ERR_BACKEND; }
    }
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = 0;

    /* Step 6: Read 16-byte authentication tag, append after ciphertext */
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[(AES_REG_TAG0 - AES_GCM_BASE) / 4 + i];
        word = be32toh(word);
        memcpy(ct_out + pt_len + i * 4, &word, 4);
    }

    *ct_len_out = pt_len + 16;  /* matches libsodium output format */
    munmap(base, 0x1000);
    ctx->seq_num_enc++;
    return CRYPTO_OK;
}

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out) {
    (void)ad; (void)ad_len;

    if (ct_len < 16) return CRYPTO_ERR_INVALID;
    size_t pt_len = ct_len - 16;
    const uint8_t *expected_tag = ct + pt_len;  /* last 16 bytes of input */

    void *base;
    if (hal_hw_mmap(&base) != CRYPTO_OK) return CRYPTO_ERR_BACKEND;
    volatile uint32_t *regs = (volatile uint32_t *)base;

    /* Key schedule + IV — using dec fields */
    if (hw_init_session(regs, ctx->aes_key_dec,
                         ctx->iv_seed_dec, ctx->seq_num_dec) != CRYPTO_OK) {
        munmap(base, 0x1000);
        return CRYPTO_ERR_BACKEND;
    }

    /* Feed ciphertext blocks, get plaintext blocks back */
    size_t n_blocks = (pt_len + 15) / 16;
    for (size_t b = 0; b < n_blocks; b++) {
        uint8_t din[16] = {0};
        size_t blen = (pt_len - b * 16 < 16) ? (pt_len - b * 16) : 16;
        memcpy(din, ct + b * 16, blen);

        for (int i = 0; i < 4; i++) {
            uint32_t word;
            memcpy(&word, din + i * 4, 4);
            regs[(AES_REG_BLOCK0 - AES_GCM_BASE) / 4 + i] = htobe32(word);
        }

        regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = AES_CTRL_NEXT;
        int timeout = 0;
        while (!(regs[(AES_REG_STATUS - AES_GCM_BASE) / 4] & AES_STATUS_VALID)) {
            if (++timeout > POLL_TIMEOUT) { munmap(base, 0x1000); return CRYPTO_ERR_BACKEND; }
        }
        regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = 0;

        for (int i = 0; i < 4; i++) {
            uint32_t word = regs[(AES_REG_BLOCK0 - AES_GCM_BASE) / 4 + i];
            word = be32toh(word);
            memcpy(pt_out + b * 16 + i * 4, &word, 4);
        }
    }

    /* Finalize — RTL computes GHASH tag over the ciphertext it received */
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = AES_CTRL_DONE;
    int timeout = 0;
    while (!(regs[(AES_REG_STATUS - AES_GCM_BASE) / 4] & AES_STATUS_READY)) {
        if (++timeout > POLL_TIMEOUT) { munmap(base, 0x1000); return CRYPTO_ERR_BACKEND; }
    }
    regs[(AES_REG_CTRL - AES_GCM_BASE) / 4] = 0;

    /* Read RTL-computed tag */
    uint8_t computed_tag[16];
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[(AES_REG_TAG0 - AES_GCM_BASE) / 4 + i];
        word = be32toh(word);
        memcpy(computed_tag + i * 4, &word, 4);
    }

    munmap(base, 0x1000);

    /* Constant-time tag comparison — must not short-circuit */
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= computed_tag[i] ^ expected_tag[i];
    if (diff != 0) return CRYPTO_ERR_AUTH;

    *pt_len_out = pt_len;
    ctx->seq_num_dec++;
    return CRYPTO_OK;
}
