/**
 * test_aead_len_cap.c — aead_encrypt/aead_decrypt refuse requests above the AES-GCM length limit with
 * CRYPTO_ERR_INVALID before any backend (libsodium would abort the process) is reached.
 * The buffers are tiny: the cap check must not read or write them. Both BACKEND_SW and BACKEND_HW are tried.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

int main(void) {
    printf("=== test_aead_len_cap ===\n");
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    static uint8_t buf[64]; size_t ol = 777; session_ctx_t c;
    const size_t max = (size_t)AEAD_MAX_PLAINTEXT_BYTES;
    for (int b = 0; b < 2; b++) {
        memset(&c, 0, sizeof c); c.backend = b ? BACKEND_HW : BACKEND_SW;
        const char *n = b ? "HW" : "SW"; char lab[96];
        snprintf(lab, sizeof lab, "%s: aead_encrypt, plaintext_len = cap+1 -> CRYPTO_ERR_INVALID", n);
        CHECK(lab, aead_encrypt(&c, buf, max + 1, buf, &ol, NULL, 0) == CRYPTO_ERR_INVALID);
        snprintf(lab, sizeof lab, "%s: aead_encrypt, plaintext_len = SIZE_MAX -> CRYPTO_ERR_INVALID", n);
        CHECK(lab, aead_encrypt(&c, buf, SIZE_MAX, buf, &ol, NULL, 0) == CRYPTO_ERR_INVALID);
        snprintf(lab, sizeof lab, "%s: aead_decrypt, plaintext length = cap+1 -> CRYPTO_ERR_INVALID", n);
        CHECK(lab, aead_decrypt(&c, buf, max + 1 + 16, buf, &ol, NULL, 0) == CRYPTO_ERR_INVALID);
        snprintf(lab, sizeof lab, "%s: aead_decrypt, ciphertext_len = SIZE_MAX -> CRYPTO_ERR_INVALID", n);
        CHECK(lab, aead_decrypt(&c, buf, SIZE_MAX, buf, &ol, NULL, 0) == CRYPTO_ERR_INVALID);
        snprintf(lab, sizeof lab, "%s: nothing written, counters untouched", n);
        CHECK(lab, ol == 777 && c.seq_num_enc == 0 && c.seq_num_dec == 0);
    }
    memset(&c, 0, sizeof c); c.backend = BACKEND_SW;
    uint8_t pt[16] = {1}, ct[32], back[16]; size_t cl = 0, pl = 0;
    CHECK("a normal request is still accepted",
          aead_encrypt(&c, pt, 16, ct, &cl, NULL, 0) == CRYPTO_OK && cl == 32 &&
          (c.seq_num_dec = 0, aead_decrypt(&c, ct, cl, back, &pl, NULL, 0) == CRYPTO_OK) && pl == 16 && memcmp(back, pt, 16) == 0);
    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
