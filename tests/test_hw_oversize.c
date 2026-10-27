/**
 * test_hw_oversize.c — F8: an over-limit message on the AXI-Lite backend must
 * return CRYPTO_ERR_UNSUPPORTED (so hal.c falls back to software), not
 * CRYPTO_ERR_INVALID. The size check runs before any register access and no
 * buffer is read, so nothing here touches /dev/mem or allocates the huge size.
 * Genuinely invalid arguments must still return CRYPTO_ERR_INVALID.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* GCM limit for a 96-bit IV: 2^32 - 2 counter blocks of 16 bytes */
#define LIMIT ((((uint64_t)1 << 32) - 2) * 16)

int main(void) {
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
    uint8_t buf[64] = {0}, out[64]; size_t ol = 0;

    printf("\n[F8] AXI-Lite over-limit -> UNSUPPORTED\n");
    CHECK("encrypt pt_len = limit+1 -> UNSUPPORTED",
          hal_aes_gcm_hw_encrypt(&c, buf, LIMIT + 1, NULL, 0, out, &ol) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("decrypt ct_len = limit+16+1 -> UNSUPPORTED",
          hal_aes_gcm_hw_decrypt(&c, buf, LIMIT + 16 + 1, NULL, 0, out, &ol) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("seq_num_enc unchanged after refusal", c.seq_num_enc == 0);
    CHECK("seq_num_dec unchanged after refusal", c.seq_num_dec == 0);

    printf("\n[F8] real argument errors stay INVALID\n");
    CHECK("encrypt ad_len>0 with NULL ad -> INVALID",
          hal_aes_gcm_hw_encrypt(&c, buf, 16, NULL, 4, out, &ol) == CRYPTO_ERR_INVALID);
    CHECK("encrypt pt_len>0 with NULL pt -> INVALID",
          hal_aes_gcm_hw_encrypt(&c, NULL, 16, NULL, 0, out, &ol) == CRYPTO_ERR_INVALID);
    CHECK("decrypt ct_len < tag -> INVALID",
          hal_aes_gcm_hw_decrypt(&c, buf, 8, NULL, 0, out, &ol) == CRYPTO_ERR_INVALID);
    CHECK("decrypt ad_len>0 with NULL ad -> INVALID",
          hal_aes_gcm_hw_decrypt(&c, buf, 32, NULL, 4, out, &ol) == CRYPTO_ERR_INVALID);

    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
