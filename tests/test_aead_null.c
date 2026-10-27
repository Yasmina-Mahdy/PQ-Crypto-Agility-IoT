/**
 * test_aead_null.c — F7: NULL output (and input) pointers to aead_encrypt /
 * aead_decrypt return CRYPTO_ERR_INVALID and change no state.
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

int main(void) {
    if (sodium_init() < 0) return 1;
    session_ctx_t a, b; memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
    a.backend = b.backend = BACKEND_SW;
    randombytes_buf(a.aes_key_enc, 32); randombytes_buf(a.iv_seed_enc, 12);
    memcpy(b.aes_key_dec, a.aes_key_enc, 32); memcpy(b.iv_seed_dec, a.iv_seed_enc, 12);

    uint8_t pt[32], ad[4] = {1,2,3,4}, ct[32 + 16], out[32];
    size_t ctl = 0, outl = 0;
    memset(pt, 0x61, sizeof pt);

    printf("\n[F7] aead_encrypt\n");
    CHECK("NULL ctx",          aead_encrypt(NULL, pt, 32, ct, &ctl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL ciphertext_out", aead_encrypt(&a, pt, 32, NULL, &ctl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL ciphertext_len_out", aead_encrypt(&a, pt, 32, ct, NULL, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL plaintext with len>0", aead_encrypt(&a, NULL, 32, ct, &ctl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL ad with ad_len>0", aead_encrypt(&a, pt, 32, ct, &ctl, NULL, 4) == CRYPTO_ERR_INVALID);
    CHECK("seq_num_enc unchanged after rejections", a.seq_num_enc == 0);
    CHECK("valid call still works", aead_encrypt(&a, pt, 32, ct, &ctl, ad, 4) == CRYPTO_OK && ctl == 48);
    CHECK("NULL ad with ad_len==0 is allowed", aead_encrypt(&a, pt, 32, ct, &ctl, NULL, 0) == CRYPTO_OK);

    /* re-encrypt message 0 and 1 cleanly for the decrypt checks */
    memset(&a.seq_num_enc, 0, sizeof a.seq_num_enc);
    aead_encrypt(&a, pt, 32, ct, &ctl, ad, 4);

    printf("\n[F7] aead_decrypt\n");
    CHECK("NULL ctx",          aead_decrypt(NULL, ct, ctl, out, &outl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL plaintext_out", aead_decrypt(&b, ct, ctl, NULL, &outl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL plaintext_len_out", aead_decrypt(&b, ct, ctl, out, NULL, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL ciphertext", aead_decrypt(&b, NULL, ctl, out, &outl, ad, 4) == CRYPTO_ERR_INVALID);
    CHECK("NULL ad with ad_len>0", aead_decrypt(&b, ct, ctl, out, &outl, NULL, 4) == CRYPTO_ERR_INVALID);
    CHECK("seq_num_dec unchanged after rejections", b.seq_num_dec == 0);
    CHECK("valid call still works",
          aead_decrypt(&b, ct, ctl, out, &outl, ad, 4) == CRYPTO_OK && outl == 32 && memcmp(out, pt, 32) == 0);

    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
