/*
 * fpga/golden/verify_vs_libsodium.c
 * Checks every case in gcm_cases.h: the golden model must equal libsodium
 * (ct||tag), and the published NIST CT/TAG where the case has them.
 * Exit status 0 only if all cases pass.
 *
 * Build / run:  make verify   (needs libsodium, see Makefile)
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "aes256_ecb.h"
#include "aes256_gcm.h"
#include "gcm_cases.h"

static void to_hex(const uint8_t *b, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
    out[2 * n] = 0;
}

int main(void) {
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) {
        fprintf(stderr, "libsodium AES-256-GCM not available\n");
        return 2;
    }
    int fails = 0;
    for (size_t n = 0; n < N_GCM_CASES; n++) {
        const gcm_case_t *c = &GCM_CASES[n];
        uint8_t key[32], iv[12], aad[CASE_MAX], pt[CASE_MAX];
        uint8_t g_ct[CASE_MAX + 1], g_tag[16], s_out[CASE_MAX + 16];
        size_t aad_len, pt_len;
        unsigned long long s_len = 0;
        expand_case(c, key, iv, aad, &aad_len, pt, &pt_len);

        AES256_GCM_encrypt(key, iv, aad_len ? aad : NULL, aad_len, pt_len ? pt : NULL, pt_len, g_ct, g_tag);
        crypto_aead_aes256gcm_encrypt(s_out, &s_len, pt, pt_len, aad, aad_len, NULL, iv, key);

        int ok_sodium = s_len == pt_len + 16 && memcmp(g_ct, s_out, pt_len) == 0 &&
                        memcmp(g_tag, s_out + pt_len, 16) == 0;
        int ok_nist = 1;
        char hx[2 * CASE_MAX + 2];
        if (c->exp_ct && c->exp_ct[0]) { to_hex(g_ct, pt_len, hx); ok_nist &= strcmp(hx, c->exp_ct) == 0; }
        if (c->exp_tag)                { to_hex(g_tag, 16, hx);    ok_nist &= strcmp(hx, c->exp_tag) == 0; }

        printf("%-4s %-30s AAD %3zu B  PT %3zu B  libsodium:%s  NIST:%s\n",
               (ok_sodium && ok_nist) ? "PASS" : "FAIL", c->name, aad_len, pt_len,
               ok_sodium ? "match" : "MISMATCH",
               (c->exp_tag || (c->exp_ct && c->exp_ct[0])) ? (ok_nist ? "match" : "MISMATCH") : "n/a");
        if (!ok_sodium || !ok_nist) fails++;
    }
    printf("\n%zu cases, %d failed\n", (size_t)N_GCM_CASES, fails);
    return fails ? 1 : 0;
}
