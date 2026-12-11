/*
 * fpga/golden/aes256_ecb.c
 * AES-256 ECB golden reference model.
 * Purpose: byte-exact oracle for RTL testbench (NOT used in production path —
 * the HAL SW path calls libsodium for real AES-GCM).
 *
 * Day 1: KeyExpansion, SubBytes, ShiftRows, MixColumns
 * Day 2: AddRoundKey, AES256_ECB_encrypt
 */

#include <stdint.h>
#include <string.h>
#include "aes256_ecb.h"

/* ================================================================
 * AES S-box — FIPS 197 Figure 7 (copy verbatim, do not compute)
 * ================================================================ */
static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

/* xtime: multiply by x in GF(2^8).
 * If MSB is 1: shift left, then XOR reduction polynomial 0x1b.
 * If MSB is 0: just shift left. */
static uint8_t xtime(uint8_t a) {
    return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0x00));
}

/* Round constants — RCON[i] = x^(i-1) mod (x^8+x^4+x^3+x+1).
 * Index 0 unused. Used as RCON[i/8] in KeyExpansion. */
static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

/* ================================================================
 * Day 1 — individual transforms
 * ================================================================ */

/*
 * KeyExpansion: 256-bit key → 60 round-key words (15 round keys, 4 words each).
 * AES-256: Nk=8, Nr=14, key schedule length = 4*(Nr+1) = 60 words.
 *
 * First 8 words (w[0..7]) = key bytes directly.
 * Every 8th word (i%8==0): RotWord → SubWord → XOR RCON.
 * Every word at offset 4 (i%8==4): SubWord only.
 * All other words: w[i] = w[i-8] XOR w[i-1].
 */
void KeyExpansion(const uint8_t *key, uint32_t *w) {
    uint32_t temp;
    int i = 0;

    /* Load key directly into first 8 words */
    while (i < 8) {
        w[i] = ((uint32_t)key[4*i]   << 24)
              | ((uint32_t)key[4*i+1] << 16)
              | ((uint32_t)key[4*i+2] <<  8)
              | ((uint32_t)key[4*i+3]);
        i++;
    }

    /* Derive remaining 52 words */
    while (i < 60) {
        temp = w[i-1];
        if (i % 8 == 0) {
            /* RotWord: rotate left by 1 byte */
            temp = (temp << 8) | (temp >> 24);
            /* SubWord: apply S-box to each byte */
            temp = ((uint32_t)SBOX[(temp >> 24) & 0xFF] << 24)
                 | ((uint32_t)SBOX[(temp >> 16) & 0xFF] << 16)
                 | ((uint32_t)SBOX[(temp >>  8) & 0xFF] <<  8)
                 | ((uint32_t)SBOX[(temp      ) & 0xFF]);
            /* XOR round constant into top byte */
            temp ^= ((uint32_t)RCON[i / 8] << 24);
        } else if (i % 8 == 4) {
            /* SubWord only (no RotWord, no RCON) */
            temp = ((uint32_t)SBOX[(temp >> 24) & 0xFF] << 24)
                 | ((uint32_t)SBOX[(temp >> 16) & 0xFF] << 16)
                 | ((uint32_t)SBOX[(temp >>  8) & 0xFF] <<  8)
                 | ((uint32_t)SBOX[(temp      ) & 0xFF]);
        }
        w[i] = w[i-8] ^ temp;
        i++;
    }
}

/*
 * SubBytes: substitute every byte through the S-box.
 * state[row][col] — applied identically to all 16 bytes.
 */
void SubBytes(uint8_t state[4][4]) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            state[r][c] = SBOX[state[r][c]];
}

/*
 * ShiftRows: rotate row i left by i positions.
 * Row 0: no change.
 * Row 1: shift left 1 (first byte goes to end).
 * Row 2: shift left 2 (swap first pair with second pair).
 * Row 3: shift left 3 = shift right 1 (last byte goes to front).
 */
void ShiftRows(uint8_t state[4][4]) {
    uint8_t tmp;

    /* Row 1 — shift left 1 */
    tmp = state[1][0];
    state[1][0] = state[1][1]; state[1][1] = state[1][2];
    state[1][2] = state[1][3]; state[1][3] = tmp;

    /* Row 2 — shift left 2 (two swaps) */
    tmp = state[2][0]; state[2][0] = state[2][2]; state[2][2] = tmp;
    tmp = state[2][1]; state[2][1] = state[2][3]; state[2][3] = tmp;

    /* Row 3 — shift left 3 = rotate right 1 */
    tmp = state[3][3];
    state[3][3] = state[3][2]; state[3][2] = state[3][1];
    state[3][1] = state[3][0]; state[3][0] = tmp;
}

/*
 * MixColumns: mix each column using GF(2^8) arithmetic.
 * Each column [s0,s1,s2,s3] is multiplied by the MDS matrix:
 *   [2 3 1 1]
 *   [1 2 3 1]
 *   [1 1 2 3]
 *   [3 1 1 2]
 * where multiplication is in GF(2^8) via xtime().
 * "3*x" = xtime(x) XOR x  (multiply by 2 then add x)
 */
void MixColumns(uint8_t state[4][4]) {
    for (int c = 0; c < 4; c++) {
        uint8_t s0 = state[0][c];
        uint8_t s1 = state[1][c];
        uint8_t s2 = state[2][c];
        uint8_t s3 = state[3][c];

        state[0][c] =  xtime(s0)         ^ (xtime(s1) ^ s1) ^  s2              ^  s3;
        state[1][c] =  s0                ^  xtime(s1)        ^ (xtime(s2) ^ s2) ^  s3;
        state[2][c] =  s0                ^  s1               ^  xtime(s2)       ^ (xtime(s3) ^ s3);
        state[3][c] = (xtime(s0) ^ s0)   ^  s1               ^  s2              ^  xtime(s3);
    }
}

/* ================================================================
 * Day 2 — full cipher
 * ================================================================ */

/*
 * AddRoundKey: XOR round key into state.
 * round key i = words w[4i .. 4i+3].
 * Each word maps to one column (MSB = row 0).
 */
void AddRoundKey(uint8_t state[4][4], const uint32_t *w, int round) {
    for (int c = 0; c < 4; c++) {
        uint32_t rk = w[round * 4 + c];
        state[0][c] ^= (rk >> 24) & 0xFF;
        state[1][c] ^= (rk >> 16) & 0xFF;
        state[2][c] ^= (rk >>  8) & 0xFF;
        state[3][c] ^= (rk      ) & 0xFF;
    }
}

/*
 * AES256_ECB_encrypt: full AES-256 block encryption.
 *
 * CRITICAL: AES state is COLUMN-MAJOR.
 *   state[row][col] = plaintext[row + 4*col]
 * NOT row + 16*col. Getting this wrong gives a permutation of the
 * expected output — the most common Day 2 bug.
 *
 * 14 rounds for AES-256:
 *   - Rounds 1..13: SubBytes, ShiftRows, MixColumns, AddRoundKey
 *   - Round 14 (final): SubBytes, ShiftRows, AddRoundKey (NO MixColumns)
 */
void AES256_ECB_encrypt(const uint8_t *key, const uint8_t *pt, uint8_t *ct) {
    uint32_t w[60];
    uint8_t  state[4][4];

    KeyExpansion(key, w);

    /* Load plaintext — column-major */
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            state[r][c] = pt[r + 4*c];

    AddRoundKey(state, w, 0);

    for (int round = 1; round <= 13; round++) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);   /* applied in rounds 1..13 only */
        AddRoundKey(state, w, round);
    }

    /* Final round — no MixColumns */
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, w, 14);

    /* Unload — column-major */
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            ct[r + 4*c] = state[r][c];
}
