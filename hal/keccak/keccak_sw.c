/*
 * hal/keccak/keccak_sw.c
 * Portable software Keccak-f[1600] sponge. See keccak_sw.h.
 */

#include <string.h>
#include "keccak_sw.h"
#include "keccak_regs.h"

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "keccak_sw.c assumes a little-endian host"
#endif

#define ROTL64(x, y) (((x) << (y)) | ((x) >> (64 - (y))))

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
/* Keccak-f[1600] with the whole state in local variables. Generated from the rho/pi tables
 * of the previous loop version (rotations 1,3,6,10,... and lane chain 10,7,11,...) and
 * checked against hashlib and the NIST vectors. */
static void keccakf(uint64_t st[25]) {
    uint64_t a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24;
    uint64_t b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24;
    uint64_t c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;
    a0 = st[0];
    a1 = st[1];
    a2 = st[2];
    a3 = st[3];
    a4 = st[4];
    a5 = st[5];
    a6 = st[6];
    a7 = st[7];
    a8 = st[8];
    a9 = st[9];
    a10 = st[10];
    a11 = st[11];
    a12 = st[12];
    a13 = st[13];
    a14 = st[14];
    a15 = st[15];
    a16 = st[16];
    a17 = st[17];
    a18 = st[18];
    a19 = st[19];
    a20 = st[20];
    a21 = st[21];
    a22 = st[22];
    a23 = st[23];
    a24 = st[24];
    for (int r = 0; r < 24; r++) {
        c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        d0 = c4 ^ ((c1 << 1) | (c1 >> 63));
        d1 = c0 ^ ((c2 << 1) | (c2 >> 63));
        d2 = c1 ^ ((c3 << 1) | (c3 >> 63));
        d3 = c2 ^ ((c4 << 1) | (c4 >> 63));
        d4 = c3 ^ ((c0 << 1) | (c0 >> 63));
        a0 ^= d0;
        a1 ^= d1;
        a2 ^= d2;
        a3 ^= d3;
        a4 ^= d4;
        a5 ^= d0;
        a6 ^= d1;
        a7 ^= d2;
        a8 ^= d3;
        a9 ^= d4;
        a10 ^= d0;
        a11 ^= d1;
        a12 ^= d2;
        a13 ^= d3;
        a14 ^= d4;
        a15 ^= d0;
        a16 ^= d1;
        a17 ^= d2;
        a18 ^= d3;
        a19 ^= d4;
        a20 ^= d0;
        a21 ^= d1;
        a22 ^= d2;
        a23 ^= d3;
        a24 ^= d4;
        b0 = a0;
        b1 = ((a6 << 44) | (a6 >> 20));
        b2 = ((a12 << 43) | (a12 >> 21));
        b3 = ((a18 << 21) | (a18 >> 43));
        b4 = ((a24 << 14) | (a24 >> 50));
        b5 = ((a3 << 28) | (a3 >> 36));
        b6 = ((a9 << 20) | (a9 >> 44));
        b7 = ((a10 << 3) | (a10 >> 61));
        b8 = ((a16 << 45) | (a16 >> 19));
        b9 = ((a22 << 61) | (a22 >> 3));
        b10 = ((a1 << 1) | (a1 >> 63));
        b11 = ((a7 << 6) | (a7 >> 58));
        b12 = ((a13 << 25) | (a13 >> 39));
        b13 = ((a19 << 8) | (a19 >> 56));
        b14 = ((a20 << 18) | (a20 >> 46));
        b15 = ((a4 << 27) | (a4 >> 37));
        b16 = ((a5 << 36) | (a5 >> 28));
        b17 = ((a11 << 10) | (a11 >> 54));
        b18 = ((a17 << 15) | (a17 >> 49));
        b19 = ((a23 << 56) | (a23 >> 8));
        b20 = ((a2 << 62) | (a2 >> 2));
        b21 = ((a8 << 55) | (a8 >> 9));
        b22 = ((a14 << 39) | (a14 >> 25));
        b23 = ((a15 << 41) | (a15 >> 23));
        b24 = ((a21 << 2) | (a21 >> 62));
        a0 = b0 ^ (~b1 & b2);
        a1 = b1 ^ (~b2 & b3);
        a2 = b2 ^ (~b3 & b4);
        a3 = b3 ^ (~b4 & b0);
        a4 = b4 ^ (~b0 & b1);
        a5 = b5 ^ (~b6 & b7);
        a6 = b6 ^ (~b7 & b8);
        a7 = b7 ^ (~b8 & b9);
        a8 = b8 ^ (~b9 & b5);
        a9 = b9 ^ (~b5 & b6);
        a10 = b10 ^ (~b11 & b12);
        a11 = b11 ^ (~b12 & b13);
        a12 = b12 ^ (~b13 & b14);
        a13 = b13 ^ (~b14 & b10);
        a14 = b14 ^ (~b10 & b11);
        a15 = b15 ^ (~b16 & b17);
        a16 = b16 ^ (~b17 & b18);
        a17 = b17 ^ (~b18 & b19);
        a18 = b18 ^ (~b19 & b15);
        a19 = b19 ^ (~b15 & b16);
        a20 = b20 ^ (~b21 & b22);
        a21 = b21 ^ (~b22 & b23);
        a22 = b22 ^ (~b23 & b24);
        a23 = b23 ^ (~b24 & b20);
        a24 = b24 ^ (~b20 & b21);
        a0 ^= RC[r];
    }
    st[0] = a0;
    st[1] = a1;
    st[2] = a2;
    st[3] = a3;
    st[4] = a4;
    st[5] = a5;
    st[6] = a6;
    st[7] = a7;
    st[8] = a8;
    st[9] = a9;
    st[10] = a10;
    st[11] = a11;
    st[12] = a12;
    st[13] = a13;
    st[14] = a14;
    st[15] = a15;
    st[16] = a16;
    st[17] = a17;
    st[18] = a18;
    st[19] = a19;
    st[20] = a20;
    st[21] = a21;
    st[22] = a22;
    st[23] = a23;
    st[24] = a24;
}

int keccak_sw_init(keccak_sw_ctx *c, int mode) {
    memset(c, 0, sizeof(*c));
    switch (mode) {
    case KECCAK_MODE_SHA3_224: c->rate = 144; c->pad = 0x06; break;
    case KECCAK_MODE_SHA3_256: c->rate = 136; c->pad = 0x06; break;
    case KECCAK_MODE_SHA3_384: c->rate = 104; c->pad = 0x06; break;
    case KECCAK_MODE_SHA3_512: c->rate = 72;  c->pad = 0x06; break;
    case KECCAK_MODE_SHAKE128: c->rate = 168; c->pad = 0x1F; break;
    case KECCAK_MODE_SHAKE256: c->rate = 136; c->pad = 0x1F; break;
    default: return -1;
    }
    return 0;
}

void keccak_sw_absorb(keccak_sw_ctx *c, const uint8_t *in, size_t len) {
    uint8_t *s = (uint8_t *)c->st;
    size_t i = 0;
    while (i < len) {
        if (!(c->pos & 7) && len - i >= 8) {          /* whole lane: one 64-bit XOR (rate is a multiple of 8) */
            uint64_t w;
            memcpy(&w, in + i, 8);
            c->st[c->pos >> 3] ^= w;
            c->pos += 8; i += 8;
        } else {
            s[c->pos++] ^= in[i++];
        }
        if (c->pos == c->rate) { keccakf(c->st); c->pos = 0; }
    }
}

void keccak_sw_finalize(keccak_sw_ctx *c) {
    uint8_t *s = (uint8_t *)c->st;
    s[c->pos] ^= c->pad;
    s[c->rate - 1] ^= 0x80;
    keccakf(c->st);
    c->pos = 0;
    c->squeezing = 1;
}

void keccak_sw_squeeze(keccak_sw_ctx *c, uint8_t *out, size_t len) {
    uint8_t *s = (uint8_t *)c->st;
    while (len) {
        if (c->pos == c->rate) { keccakf(c->st); c->pos = 0; }
        size_t n = c->rate - c->pos;
        if (n > len) n = len;
        memcpy(out, s + c->pos, n);
        c->pos += n; out += n; len -= n;
    }
}

int keccak_sw_hash(int mode, const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t outlen) {
    keccak_sw_ctx c;
    if (keccak_sw_init(&c, mode) != 0) return -1;
    keccak_sw_absorb(&c, in, inlen);
    keccak_sw_finalize(&c);
    keccak_sw_squeeze(&c, out, outlen);
    return 0;
}

size_t keccak_digest_len(int mode) {
    switch (mode) {
    case KECCAK_MODE_SHA3_224: return 28;
    case KECCAK_MODE_SHA3_256: return 32;
    case KECCAK_MODE_SHA3_384: return 48;
    case KECCAK_MODE_SHA3_512: return 64;
    default: return 0;
    }
}
