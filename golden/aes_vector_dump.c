/*
 * golden/aes_vector_dump.c
 * Prints test vectors to stdout. Person B pastes this into their testbench.
 *
 * Usage: ./aes_vector_dump > vectors.txt
 *        then send vectors.txt to Person B.
 *
 * Three sections:
 *   1. ECB vector (FIPS 197 C.3)     — Person B uses for Phase 1 testbench debug
 *   2. GCM TC13 (empty PT/AAD)       — isolates tag path, no GHASH complexity
 *   3. GCM TC14 (16-byte zero PT)    — adds one GHASH block
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "aes256_ecb.h"
#include "aes256_gcm.h"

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
     * 2. AES-256-GCM TC13 — NIST SP 800-38D
     * Key=0, IV=0, PT=empty, AAD=empty.
     * Tag only — no ciphertext. Isolates the tag path.
     * ================================================================ */
    {
        printf("# AES-256-GCM TC13 — NIST SP 800-38D (empty PT, empty AAD)\n");

        static const uint8_t key[32] = {0};
        static const uint8_t iv[12]  = {0};

        uint8_t ct[1];
        uint8_t tag[16];
        AES256_GCM_encrypt(key, iv, NULL, 0, NULL, 0, ct, tag);

        print_hex("KEY", key, 32);
        print_hex("IV ", iv,  12);
        printf("PT : (empty)\n");
        printf("AAD: (empty)\n");
        printf("CT : (empty)\n");
        print_hex("TAG", tag, 16);
        printf("# Expected TAG: 530f8afbc74536b9a963b4f1c4cb738b\n");
        printf("\n");
    }

    /* ================================================================
     * 3. AES-256-GCM TC14 — NIST SP 800-38D
     * Key=0, IV=0, PT=16 zero bytes, AAD=empty.
     * One block of ciphertext + tag. Exercises one GHASH block.
     * ================================================================ */
    {
        printf("# AES-256-GCM TC14 — NIST SP 800-38D (16-byte zero PT, empty AAD)\n");

        static const uint8_t key[32] = {0};
        static const uint8_t iv[12]  = {0};
        static const uint8_t pt[16]  = {0};

        uint8_t ct[16];
        uint8_t tag[16];
        AES256_GCM_encrypt(key, iv, NULL, 0, pt, 16, ct, tag);

        print_hex("KEY", key, 32);
        print_hex("IV ", iv,  12);
        print_hex("PT ", pt,  16);
        printf("AAD: (empty)\n");
        print_hex("CT ", ct,  16);
        print_hex("TAG", tag, 16);
        printf("# Expected CT:  cea7403d4d606b6e074ec5d3baf39d18\n");
        printf("# Expected TAG: d0d1c8a799996bf0265b98b5d48ab919\n");
        printf("\n");
    }

    return 0;
}
