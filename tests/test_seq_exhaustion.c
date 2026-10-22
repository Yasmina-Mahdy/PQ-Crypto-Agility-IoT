/**
 * test_seq_exhaustion.c — encrypt must refuse instead of wrapping seq_num_enc
 *
 * The IV is iv_seed XOR seq_num; if the counter wrapped to 0 the IVs would repeat under the same key.
 * At seq_num_enc == UINT64_MAX every encrypt entry point returns CRYPTO_ERR_INVALID, writes nothing
 * and leaves the counter alone. The HW and DMA backends are called directly: the check runs before
 * any device is opened, so this needs no hardware (on a PC a real attempt would fail with BACKEND).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "hal.h"
#include "aes_gcm_dma.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static void ctx_init(session_ctx_t *c, uint64_t seq) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_SW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)(i + 9);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = (uint8_t)(0x30 + i);
    c->seq_num_enc = seq;
}

int main(void) {
    printf("=== test_seq_exhaustion ===\n");
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    uint8_t pt[40], ct[56], sentinel[56]; size_t cl = 12345;
    for (int i = 0; i < 40; i++) pt[i] = (uint8_t)i;
    memset(sentinel, 0xEE, sizeof sentinel);
    session_ctx_t c;

    ctx_init(&c, UINT64_MAX); memset(ct, 0xEE, sizeof ct); cl = 12345;
    CHECK("aead_encrypt at UINT64_MAX -> CRYPTO_ERR_INVALID", aead_encrypt(&c, pt, 40, ct, &cl, NULL, 0) == CRYPTO_ERR_INVALID);
    CHECK("... seq_num_enc stays UINT64_MAX (no wrap to 0)", c.seq_num_enc == UINT64_MAX);
    CHECK("... nothing written to the output", memcmp(ct, sentinel, sizeof ct) == 0 && cl == 12345);

    ctx_init(&c, UINT64_MAX);
    CHECK("hal_aes_gcm_encrypt (SW backend) refuses", hal_aes_gcm_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_INVALID && c.seq_num_enc == UINT64_MAX);
    ctx_init(&c, UINT64_MAX);
    CHECK("hal_aes_gcm_sw_encrypt refuses", hal_aes_gcm_sw_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_INVALID && c.seq_num_enc == UINT64_MAX);
    ctx_init(&c, UINT64_MAX);
    CHECK("hal_aes_gcm_hw_encrypt refuses (before any /dev/mem access)", hal_aes_gcm_hw_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_INVALID && c.seq_num_enc == UINT64_MAX);
    ctx_init(&c, UINT64_MAX);
    CHECK("hal_aes_gcm_dma_encrypt refuses (before any device access)", hal_aes_gcm_dma_encrypt(&c, pt, 40, NULL, 0, ct, &cl) == CRYPTO_ERR_INVALID && c.seq_num_enc == UINT64_MAX);

    /* one before the limit still works, and is correct */
    ctx_init(&c, UINT64_MAX - 1);
    uint8_t iv[12], ref[56]; unsigned long long rl;
    memcpy(iv, c.iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)((UINT64_MAX - 1) >> (8 * i));   /* little-endian seq */
    crypto_aead_aes256gcm_encrypt(ref, &rl, pt, 40, NULL, 0, NULL, iv, c.aes_key_enc);
    CHECK("seq = UINT64_MAX-1 encrypts OK and matches libsodium", aead_encrypt(&c, pt, 40, ct, &cl, NULL, 0) == CRYPTO_OK && cl == 56 && memcmp(ct, ref, 56) == 0);
    CHECK("... counter is now UINT64_MAX", c.seq_num_enc == UINT64_MAX);
    CHECK("... and the next encrypt is refused", aead_encrypt(&c, pt, 40, ct, &cl, NULL, 0) == CRYPTO_ERR_INVALID && c.seq_num_enc == UINT64_MAX);

    /* normal operation unaffected */
    ctx_init(&c, 0);
    CHECK("seq = 0 works as before", aead_encrypt(&c, pt, 40, ct, &cl, NULL, 0) == CRYPTO_OK && c.seq_num_enc == 1);

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
