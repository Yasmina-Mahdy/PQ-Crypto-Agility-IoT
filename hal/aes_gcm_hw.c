/*
 * hal/aes_gcm_hw.c
 * HW backend stub — Day 5.
 *
 * Day 5 goal: confirm /dev/mem is accessible without a crash.
 *   mmap() to AES_GCM_BASE, then return CRYPTO_ERR_BACKEND cleanly.
 *
 * Day 7: replace the stub body with real register writes.
 *   Register sequence (from aes_gcm_regs.h + byte_order_decision.md):
 *   1. Write KEY0-KEY7   — htobe32() each word
 *   2. Assert CTRL_INIT  — poll STATUS_READY
 *   3. Write NONCE0-2    — htobe32() each word (iv_seed XOR seq_num)
 *      Write NONCE3      — always 0x00000001 (J0 counter, no swap)
 *   4. For each 16-byte plaintext block:
 *        Write BLOCK0-3  — htobe32()
 *        Assert CTRL_NEXT — poll STATUS_VALID
 *        Read  BLOCK0-3  — be32toh() → ciphertext
 *   5. Assert CTRL_DONE — poll STATUS_READY
 *   6. Read  TAG0-3     — be32toh() → tag
 *
 * NOTE: AES_GCM_BASE = 0xA0000000 is a placeholder.
 *   Update it in aes_gcm_regs.h after Vivado assigns the address.
 */

#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include "hal.h"
#include "aes_gcm_regs.h"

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

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out) {
    (void)ctx; (void)pt; (void)pt_len; (void)ad; (void)ad_len;
    (void)ct_out; (void)ct_len_out;

    void *base;
    if (hal_hw_mmap(&base) != CRYPTO_OK)
        return CRYPTO_ERR_BACKEND;

    /* Day 7: real register sequence goes here */

    munmap(base, 0x1000);
    return CRYPTO_ERR_BACKEND;  /* HW not live yet */
}

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out) {
    (void)ctx; (void)ct; (void)ct_len; (void)ad; (void)ad_len;
    (void)pt_out; (void)pt_len_out;
    return CRYPTO_ERR_BACKEND;  /* HW not live yet */
}
