/*
 * hw_error_paths.c — error-path checks for the HW backends on the board (stage 2, u-dma-buf loaded).
 * Needs root (/dev/mem, /dev/udmabuf0). Never programs a wrong DMA address: every request either fits the
 * buffer or is refused by the HAL before any register is touched.
 *
 * Build (repo root):
 *   SOD=extern/libsodium/src/libsodium
 *   gcc -O2 -Wall -o hw_error_paths tools/hw_error_paths.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/aes_gcm_sw.c \
 *       -Ihal -I$SOD/include $SOD/.libs/libsodium.a -lpthread
 * Run:  sudo ./hw_error_paths
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "../hal/hal_flock.h"

static int fails;
#define SHOW(label, got, want) do { int g_ = (got); printf("  %-62s -> %d (%s)  %s\n", label, g_, \
    g_ == CRYPTO_OK ? "OK" : g_ == CRYPTO_ERR_AUTH ? "AUTH" : g_ == CRYPTO_ERR_INVALID ? "INVALID" : \
    g_ == CRYPTO_ERR_UNSUPPORTED ? "UNSUPPORTED" : g_ == CRYPTO_ERR_BACKEND ? "BACKEND" : "other", \
    g_ == (want) ? "[as expected]" : "[UNEXPECTED]"); if (g_ != (want)) fails++; } while (0)
#define CHECK(label, expr) do { int ok_ = (expr); printf("  %-62s %s\n", label, ok_ ? "[ok]" : "[FAILED]"); if (!ok_) fails++; } while (0)

static void ctx_init(session_ctx_t *c, int dec_too) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(i + 1); if (dec_too) c->aes_key_dec[i] = (uint8_t)(i + 1); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0xA0 + i); if (dec_too) c->iv_seed_dec[i] = (uint8_t)(0xA0 + i); }
}
static int same_as_libsodium(const session_ctx_t *c0, const uint8_t *pt, size_t n, const uint8_t *got) {
    uint8_t iv[12]; memcpy(iv, c0->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c0->seq_num_enc >> (8 * i));
    uint8_t *ref = malloc(n + 16); unsigned long long l;
    crypto_aead_aes256gcm_encrypt(ref, &l, pt, n, NULL, 0, NULL, iv, c0->aes_key_enc);
    int eq = memcmp(ref, got, n + 16) == 0; free(ref); return eq;
}

typedef int (*enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
typedef int (*dec_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);

static void tamper_tests(const char *name, enc_fn enc, dec_fn dec) {
    printf("\n[%s] tampered input\n", name);
    uint8_t pt[100], ct[116], out[100], ad[5] = {1, 2, 3, 4, 5}; size_t cl = 0, ol = 0;
    for (int i = 0; i < 100; i++) pt[i] = (uint8_t)(i * 3 + 1);
    session_ctx_t tx, rx; ctx_init(&tx, 0); ctx_init(&rx, 1);
    SHOW("encrypt 100 B + 5 B AAD", enc(&tx, pt, 100, ad, 5, ct, &cl), CRYPTO_OK);
    uint8_t bad[116];
    memcpy(bad, ct, cl); bad[cl - 1] ^= 0x01;                   /* flip a tag bit */
    memset(out, 0xAA, sizeof out); ol = 0;
    SHOW("decrypt with flipped TAG bit", dec(&rx, bad, cl, ad, 5, out, &ol), CRYPTO_ERR_AUTH);
    int leaked = memcmp(out, pt, 100) == 0;
    int untouched = 1, zeroed = 1; for (int i = 0; i < 100; i++) { if (out[i] != 0xAA) untouched = 0; if (out[i] != 0) zeroed = 0; }
    printf("    pt_out afterwards: %s; plaintext released: %s; seq_num_dec = %llu (want 0)\n",
           untouched ? "untouched (0xAA sentinel)" : zeroed ? "wiped to zero" : "other contents", leaked ? "YES (BAD)" : "no", (unsigned long long)rx.seq_num_dec);
    CHECK("no plaintext released, seq_num_dec unchanged", !leaked && rx.seq_num_dec == 0);
    memcpy(bad, ct, cl); bad[7] ^= 0x80;
    SHOW("decrypt with flipped CIPHERTEXT bit", dec(&rx, bad, cl, ad, 5, out, &ol), CRYPTO_ERR_AUTH);
    uint8_t ad2[5] = {1, 2, 3, 4, 6};
    SHOW("decrypt with wrong AAD", dec(&rx, ct, cl, ad2, 5, out, &ol), CRYPTO_ERR_AUTH);
    SHOW("decrypt shorter than a tag (8 B)", dec(&rx, ct, 8, ad, 5, out, &ol), CRYPTO_ERR_INVALID);
    ol = 0; memset(out, 0, sizeof out);
    SHOW("NEXT operation: valid decrypt still works", dec(&rx, ct, cl, ad, 5, out, &ol), CRYPTO_OK);
    CHECK("... plaintext correct, seq_num_dec == 1", ol == 100 && memcmp(out, pt, 100) == 0 && rx.seq_num_dec == 1);
}

int main(void) {
    take_hw_lock();
    if (sodium_init() < 0) return 2;
    printf("=== hw_error_paths (DMA buffer %s) ===\n", "see sysfs: /sys/class/u-dma-buf/udmabuf0/size");

    tamper_tests("AXI-Lite", hal_aes_gcm_hw_encrypt, hal_aes_gcm_hw_decrypt);
    tamper_tests("DMA", hal_aes_gcm_dma_encrypt, hal_aes_gcm_dma_decrypt);

    printf("\n[DMA] oversize requests (1 MiB buffer: out_off + out_len must fit)\n");
    size_t big = 2u << 20, fit = 524272, over = 524273;           /* fit: out_off 524288 + out_len 524288 = 1048576 */
    uint8_t *pt = malloc(big), *ct = malloc(big + 16); size_t cl = 0;
    for (size_t i = 0; i < big; i++) pt[i] = (uint8_t)(i * 7 + 3);
    session_ctx_t c; ctx_init(&c, 0);
    uint8_t small[16], sct[32]; size_t sl; memcpy(small, pt, 16);

    SHOW("encrypt 2 MiB (far over the buffer)", hal_aes_gcm_dma_encrypt(&c, pt, big, NULL, 0, ct, &cl), CRYPTO_ERR_UNSUPPORTED);
    CHECK("... seq_num_enc unchanged (0)", c.seq_num_enc == 0);
    session_ctx_t c0 = c;
    SHOW("NEXT operation: encrypt 16 B", hal_aes_gcm_dma_encrypt(&c, small, 16, NULL, 0, sct, &sl), CRYPTO_OK);
    CHECK("... output == libsodium, seq_num_enc == 1", same_as_libsodium(&c0, small, 16, sct) && c.seq_num_enc == 1);

    c0 = c;
    SHOW("encrypt 524272 B (largest that fits)", hal_aes_gcm_dma_encrypt(&c, pt, fit, NULL, 0, ct, &cl), CRYPTO_OK);
    CHECK("... output == libsodium", cl == fit + 16 && same_as_libsodium(&c0, pt, fit, ct));
    uint64_t seq_before = c.seq_num_enc;
    SHOW("encrypt 524273 B (one byte over)", hal_aes_gcm_dma_encrypt(&c, pt, over, NULL, 0, ct, &cl), CRYPTO_ERR_UNSUPPORTED);
    CHECK("... seq_num_enc unchanged", c.seq_num_enc == seq_before);
    c0 = c;
    SHOW("NEXT operation: encrypt 16 B", hal_aes_gcm_dma_encrypt(&c, small, 16, NULL, 0, sct, &sl), CRYPTO_OK);
    CHECK("... output == libsodium", same_as_libsodium(&c0, small, 16, sct));

    uint8_t *ad = malloc(big); memset(ad, 0x5A, big);
    SHOW("encrypt with 2 MiB AAD", hal_aes_gcm_dma_encrypt(&c, small, 16, ad, big, sct, &sl), CRYPTO_ERR_UNSUPPORTED);
    c0 = c;
    SHOW("NEXT operation: encrypt 16 B", hal_aes_gcm_dma_encrypt(&c, small, 16, NULL, 0, sct, &sl), CRYPTO_OK);
    CHECK("... output == libsodium", same_as_libsodium(&c0, small, 16, sct));

    printf("\n[AXI-Lite] oversize request (limit 2^32-2 blocks = ~64 GiB; refused before any register access)\n");
    session_ctx_t a; ctx_init(&a, 0);
    SHOW("encrypt pt_len = 2^40 (small valid pointer)", hal_aes_gcm_hw_encrypt(&a, small, (size_t)1 << 40, NULL, 0, sct, &sl), CRYPTO_ERR_UNSUPPORTED);
    CHECK("... seq_num_enc unchanged", a.seq_num_enc == 0);
    c0 = a;
    SHOW("NEXT operation: encrypt 16 B", hal_aes_gcm_hw_encrypt(&a, small, 16, NULL, 0, sct, &sl), CRYPTO_OK);
    CHECK("... output == libsodium", same_as_libsodium(&c0, small, 16, sct));

    printf("\n%s: %d unexpected result(s)\n", fails ? "FAIL" : "ALL AS EXPECTED", fails);
    return fails ? 1 : 0;
}
