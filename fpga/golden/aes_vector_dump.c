/*
 * fpga/golden/aes_vector_dump.c
 * Prints test vectors to stdout. Person B pastes this into their testbench.
 *
 * Usage: ./aes_vector_dump > fpga/golden/vectors.txt
 *        then send fpga/golden/vectors.txt to Person B.
 *
 * Sections:
 *   1. ECB vector (FIPS 197 C.3)     — Person B uses for Phase 1 testbench debug
 *   2. GCM cases from gcm_cases.h, in order of growing complexity:
 *        TC13 (empty PT/AAD), TC14 (one block), single block with non-zero key,
 *        AAD only / AAD + data, multi-block (incl. NIST TC15), partial blocks
 *        (incl. NIST TC16 with AAD), long AAD, board key/IV.
 *      Each is cross-checked against libsodium: make verify
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "aes256_ecb.h"
#include "aes256_gcm.h"
#include "gcm_cases.h"

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

int main(void) {

    /* ================================================================
     * 1. AES-256 ECB — FIPS 197 Appendix C.3
     * Person B uses this for Phase 1 of simulation debugging.
     * ================================================================ */
    {
        printf("# AES-256 ECB — FIPS 197 Appendix C.3\n");

        static const uint8_t key[32] = {
            0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,
            0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
            0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f
        };
        static const uint8_t pt[16] = {
            0x00,0x11,0x22,0x33, 0x44,0x55,0x66,0x77,
            0x88,0x99,0xaa,0xbb, 0xcc,0xdd,0xee,0xff
        };

        uint8_t ct[16];
        AES256_ECB_encrypt(key, pt, ct);

        print_hex("KEY", key, 32);
        print_hex("PT ", pt,  16);
        print_hex("CT ", ct,  16);
        printf("# Expected CT: 8ea2b7ca516745bfeafc49904b496089\n");
        printf("\n");
    }

    /* ================================================================
     * 2.. AES-256-GCM cases from gcm_cases.h (NIST TC13-TC16 plus empty PT,
     * single block, AAD, multi-block, partial block, long AAD, non-zero keys).
     * Same line format for every case:  KEY / IV / PT / AAD / CT / TAG,
     * followed by "# Expected" lines where a NIST value exists.
     * Each case is checked against libsodium by verify_vs_libsodium.
     * ================================================================ */
    for (size_t n = 0; n < N_GCM_CASES; n++) {
        const gcm_case_t *c = &GCM_CASES[n];
        uint8_t key[32], iv[12], aad[CASE_MAX], pt[CASE_MAX], ct[CASE_MAX + 1], tag[16];
        size_t aad_len, pt_len;
        expand_case(c, key, iv, aad, &aad_len, pt, &pt_len);
        AES256_GCM_encrypt(key, iv, aad_len ? aad : NULL, aad_len,
                           pt_len ? pt : NULL, pt_len, ct, tag);

        printf("# %s  [%s]  (AAD %zu B, PT %zu B)\n", c->title, c->name, aad_len, pt_len);
        print_hex("KEY", key, 32);
        print_hex("IV ", iv,  12);
        if (pt_len)  print_hex("PT ", pt,  pt_len);  else printf("PT : (empty)\n");
        if (aad_len) print_hex("AAD", aad, aad_len); else printf("AAD: (empty)\n");
        if (pt_len)  print_hex("CT ", ct,  pt_len);  else printf("CT : (empty)\n");
        print_hex("TAG", tag, 16);
        if (c->exp_ct  && c->exp_ct[0]) printf("# Expected CT:  %s\n", c->exp_ct);
        if (c->exp_tag)                 printf("# Expected TAG: %s\n", c->exp_tag);
        printf("\n");
    }

    return 0;
}
