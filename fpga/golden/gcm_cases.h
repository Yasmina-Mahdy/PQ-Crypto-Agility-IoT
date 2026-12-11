/*
 * fpga/golden/gcm_cases.h
 * AES-256-GCM test cases shared by aes_vector_dump.c (prints them for the XSim
 * testbench) and verify_vs_libsodium.c (checks each against libsodium).
 *
 * key/iv/aad/pt are hex strings. When aad_hex/pt_hex is NULL the data is
 * generated: aad_len bytes of  (i*0x07 + 0x80), pt_len bytes of (i*0x1d + 0x11),
 * both mod 256. exp_ct / exp_tag are published NIST values where available
 * (NULL otherwise): the dump prints them as "# Expected ..." and the
 * verifier checks the golden model against them too.
 */
#pragma once
#include <stddef.h>

typedef struct {
    const char *name;       /* short id, no spaces */
    const char *title;      /* comment line */
    const char *key, *iv;   /* 64 / 24 hex chars */
    const char *aad_hex;    /* NULL -> generated, "" -> empty */
    size_t      aad_len;    /* used when aad_hex == NULL */
    const char *pt_hex;     /* NULL -> generated, "" -> empty */
    size_t      pt_len;     /* used when pt_hex == NULL */
    const char *exp_ct;     /* NULL if none */
    const char *exp_tag;
} gcm_case_t;

#define K_ZERO "0000000000000000000000000000000000000000000000000000000000000000"
#define K_SEQ  "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
#define K_NIST "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
#define K_RAND "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
#define IV_ZERO "000000000000000000000000"
#define IV_NIST "cafebabefacedbaddecaf888"
#define IV_SEQ  "a0a1a2a3a4a5a6a7a8a9aaab"   /* iv_seed used by hal_hw_test / diag_nonzero */
#define IV_FF   "ffffffffffffffffffffffff"

static const gcm_case_t GCM_CASES[] = {
    /* ---- NIST SP 800-38D, zero key / zero IV ---- */
    { "tc13_empty",
      "AES-256-GCM TC13 — NIST SP 800-38D (empty PT, empty AAD)",
      K_ZERO, IV_ZERO, "", 0, "", 0,
      "", "530f8afbc74536b9a963b4f1c4cb738b" },
    { "tc14_one_block",
      "AES-256-GCM TC14 — NIST SP 800-38D (16-byte zero PT, empty AAD)",
      K_ZERO, IV_ZERO, "", 0, "00000000000000000000000000000000", 0,
      "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919" },

    /* ---- single block, non-zero key and IV ---- */
    { "single_block_nzkey",
      "single block (16 B PT), non-zero key and IV, no AAD",
      K_SEQ, IV_SEQ, "", 0, NULL, 16, NULL, NULL },

    /* ---- AAD ---- */
    { "aad_only",
      "empty PT with 20-byte AAD (partial AAD block), non-zero key",
      K_RAND, IV_NIST, NULL, 20, "", 0, NULL, NULL },
    { "aad_one_block_pt_one_block",
      "16-byte AAD (exactly one block) + 16-byte PT",
      K_SEQ, IV_SEQ, NULL, 16, NULL, 16, NULL, NULL },
    { "aad_two_blocks_pt_two_blocks",
      "32-byte AAD + 32-byte PT (block-aligned AAD and data)",
      K_RAND, IV_NIST, NULL, 32, NULL, 32, NULL, NULL },

    /* ---- multi block ---- */
    { "tc15_multi_block",
      "AES-256-GCM TC15 — NIST (64-byte PT = 4 blocks, no AAD)",
      K_NIST, IV_NIST, "", 0,
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", 0,
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
      "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
      "b094dac5d93471bdec1a502270e3cc6c" },
    { "multi_block_256",
      "256-byte PT (16 blocks), non-zero key, no AAD",
      K_RAND, IV_SEQ, "", 0, NULL, 256, NULL, NULL },

    /* ---- partial last block ---- */
    { "partial_1",  "1-byte PT (partial block), no AAD",  K_SEQ, IV_SEQ, "", 0, NULL, 1,  NULL, NULL },
    { "partial_15", "15-byte PT (partial block), no AAD", K_SEQ, IV_SEQ, "", 0, NULL, 15, NULL, NULL },
    { "partial_37", "37-byte PT (2 blocks + 5 bytes), no AAD", K_RAND, IV_NIST, "", 0, NULL, 37, NULL, NULL },
    { "tc16_aad_partial",
      "AES-256-GCM TC16 — NIST (60-byte PT with partial last block + 20-byte AAD)",
      K_NIST, IV_NIST,
      "feedfacedeadbeeffeedfacedeadbeefabaddad2", 0,
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", 0,
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
      "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
      "76fc6ece0f4e1768cddf8853bb2d551b" },

    /* ---- long AAD ---- */
    { "long_aad_100",
      "100-byte AAD (6 blocks + 4 bytes) + 48-byte PT",
      K_RAND, IV_SEQ, NULL, 100, NULL, 48, NULL, NULL },
    { "long_aad_256_pt_one_block",
      "256-byte AAD (16 blocks) + 16-byte PT",
      K_SEQ, IV_NIST, NULL, 256, NULL, 16, NULL, NULL },
    { "long_aad_empty_pt",
      "100-byte AAD, empty PT (tag over AAD only)",
      K_SEQ, IV_FF, NULL, 100, "", 0, NULL, NULL },

    /* ---- the key/IV the board tests use (diag_nonzero / bench) ---- */
    { "board_key_64",
      "key={1..32}, IV seed A0.. (as hal_hw_test / diag_nonzero), 64-byte PT",
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
      IV_SEQ, "", 0, NULL, 64, NULL, NULL },
    { "board_key_aad_partial",
      "board key/IV, 21-byte AAD + 45-byte PT (both partial)",
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
      IV_SEQ, NULL, 21, NULL, 45, NULL, NULL },
};
#define N_GCM_CASES (sizeof GCM_CASES / sizeof GCM_CASES[0])

/* ---- helpers shared by the two programs ---- */
#include <stdint.h>
#include <string.h>

#define CASE_MAX 512

static inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static inline size_t hex_to_bytes(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hex_nibble(h[2*i]) << 4 | hex_nibble(h[2*i+1]));
    return n;
}
/* Expand a case into byte buffers. Returns lengths via *aad_len, *pt_len. */
static inline void expand_case(const gcm_case_t *c, uint8_t key[32], uint8_t iv[12],
                               uint8_t *aad, size_t *aad_len, uint8_t *pt, size_t *pt_len) {
    hex_to_bytes(c->key, key);
    hex_to_bytes(c->iv, iv);
    if (c->aad_hex) *aad_len = hex_to_bytes(c->aad_hex, aad);
    else { *aad_len = c->aad_len; for (size_t i = 0; i < *aad_len; i++) aad[i] = (uint8_t)(i * 0x07 + 0x80); }
    if (c->pt_hex) *pt_len = hex_to_bytes(c->pt_hex, pt);
    else { *pt_len = c->pt_len; for (size_t i = 0; i < *pt_len; i++) pt[i] = (uint8_t)(i * 0x1d + 0x11); }
}
