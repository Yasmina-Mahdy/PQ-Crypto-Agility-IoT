/*
 * l2_test_hmac.h -- HMAC-SHA256 for the layer-2 unit tests (test_l2_stream, test_l2_stale), so
 * `make test-l2` needs no crypto library. Same signature as crypto_api.h's hmac_sha256 (and
 * l2s_mac_fn). Test code only: the real builds use crypto_api's (libsodium / wolfCrypt).
 * test_hmac_selftest() checks it against RFC 4231 test cases 1 and 2.
 */
#ifndef L2_TEST_HMAC_H
#define L2_TEST_HMAC_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } t_sha256;

static const uint32_t T_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

#define T_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void t_sha256_block(t_sha256 *c, const uint8_t *p)
{
    uint32_t w[64], a, b, d, e, f, g, h, cc;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = T_ROR(w[i-15], 7) ^ T_ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = T_ROR(w[i-2], 17) ^ T_ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (T_ROR(e, 6) ^ T_ROR(e, 11) ^ T_ROR(e, 25)) + ((e & f) ^ (~e & g)) + T_K[i] + w[i];
        uint32_t t2 = (T_ROR(a, 2) ^ T_ROR(a, 13) ^ T_ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void t_sha256_init(t_sha256 *c)
{
    static const uint32_t iv[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}

static void t_sha256_update(t_sha256 *c, const uint8_t *p, size_t n)
{
    c->len += n;
    while (n--) { c->buf[c->n++] = *p++; if (c->n == 64) { t_sha256_block(c, c->buf); c->n = 0; } }
}

static void t_sha256_final(t_sha256 *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0;
    t_sha256_update(c, &pad, 1);
    while (c->n != 56) t_sha256_update(c, &z, 1);
    for (int i = 7; i >= 0; i--) { uint8_t b = (uint8_t)(bits >> (8 * i)); t_sha256_update(c, &b, 1); }
    for (int i = 0; i < 8; i++) { out[4*i] = (uint8_t)(c->h[i] >> 24); out[4*i+1] = (uint8_t)(c->h[i] >> 16); out[4*i+2] = (uint8_t)(c->h[i] >> 8); out[4*i+3] = (uint8_t)c->h[i]; }
}

static int test_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *out)
{
    uint8_t k[64] = {0}, ipad[64], opad[64], inner[32];
    t_sha256 c;
    if (key_len > 64) { t_sha256_init(&c); t_sha256_update(&c, key, key_len); t_sha256_final(&c, k); }
    else memcpy(k, key, key_len);
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    t_sha256_init(&c); t_sha256_update(&c, ipad, 64); t_sha256_update(&c, msg, msg_len); t_sha256_final(&c, inner);
    t_sha256_init(&c); t_sha256_update(&c, opad, 64); t_sha256_update(&c, inner, 32); t_sha256_final(&c, out);
    return 0;
}

/* RFC 4231 test cases 1 and 2. 1 = both match. */
__attribute__((unused)) static int test_hmac_selftest(void)
{
    static const uint8_t exp1[32] = { 0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
                                      0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7 };
    static const uint8_t exp2[32] = { 0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
                                      0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43 };
    uint8_t k1[20], out[32];
    memset(k1, 0x0b, sizeof k1);
    test_hmac_sha256(k1, sizeof k1, (const uint8_t *)"Hi There", 8, out);
    if (memcmp(out, exp1, 32)) return 0;
    test_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
    return memcmp(out, exp2, 32) == 0;
}

#endif /* L2_TEST_HMAC_H */
