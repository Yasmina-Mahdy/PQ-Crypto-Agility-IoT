/**
 * test_session_wipe.c — session teardown. session_destroy() already exists
 * (crypto_api.c) and zeroes the whole session_ctx_t with sodium_memzero.
 * Checks every key / IV seed / counter / id byte is zero afterwards, NULL is rejected.
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static int all_zero(const void *p, size_t n) {
    const uint8_t *b = p; for (size_t i = 0; i < n; i++) if (b[i]) return 0; return 1;
}

int main(void) {
    session_ctx_t c;
    memset(&c, 0xA5, sizeof c);              /* every byte non-zero */
    c.seq_num_enc = 123456; c.seq_num_dec = 654321;
    CHECK("pre: keys non-zero", !all_zero(c.aes_key_enc, 32) && !all_zero(c.aes_key_dec, 32));

    CHECK("session_destroy OK", session_destroy(&c) == CRYPTO_OK);
    CHECK("aes_key_enc zero", all_zero(c.aes_key_enc, 32));
    CHECK("aes_key_dec zero", all_zero(c.aes_key_dec, 32));
    CHECK("iv_seed_enc zero", all_zero(c.iv_seed_enc, 12));
    CHECK("iv_seed_dec zero", all_zero(c.iv_seed_dec, 12));
    CHECK("seq numbers zero", c.seq_num_enc == 0 && c.seq_num_dec == 0);
    CHECK("session_id zero", all_zero(c.session_id, 16));
    CHECK("entire struct zero", all_zero(&c, sizeof c));
    CHECK("NULL -> CRYPTO_ERR_INVALID", session_destroy(NULL) == CRYPTO_ERR_INVALID);

    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
