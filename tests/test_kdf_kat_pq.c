/*
 * test_kdf_kat_pq.c — known-answer test for kdf_derive with ML-KEM-768 sized public values:
 * pk_gateway = the KEM ciphertext (1088 B), pk_peer = the decapsulating side's public key (1184 B).
 * Same source built against Crypto/src/kdf.c (libsodium, the gateway) and Crypto/src/crypto_api_wolf.c
 * (wolfCrypt, the device); both must give the hardcoded keys, which were generated with kdf.c and
 * cross-checked with an independent RFC 5869 HKDF-SHA256 computation. Also checks the length limits.
 * Run with "print" to dump the values for the current backend.
 */
#include <stdio.h>
#include <string.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"

static void fill(uint8_t *p, size_t n, uint8_t start) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(start + i); }
static void dump(const char *n, const uint8_t *p, size_t l) { printf("%s ", n); for (size_t i = 0; i < l; i++) printf("%02x", p[i]); printf("\n"); }

/* Generated with Crypto/src/kdf.c, cross-checked with an independent RFC 5869 computation:
 * secret = 00..1f, nonce_gw = 40.., nonce_peer = 80.., pk_gateway = a0.. (1088 B), pk_peer = c0.. (1184 B). */
static const uint8_t KAT_KEY_ENC[32] = {0xac,0xbf,0x5e,0x2e,0xc3,0xf5,0x44,0xac,0xdb,0xf9,0x98,0x84,0x5d,0x66,0xd2,0xe2,0x84,0x46,0x73,0x93,0xc7,0xcb,0x3f,0xdc,0x5e,0x4d,0x39,0x41,0x0c,0x21,0x1c,0x62};
static const uint8_t KAT_IV_ENC[12]  = {0x06,0x4c,0xf2,0x82,0x2a,0x05,0x4e,0x99,0x6d,0x4f,0x69,0xba};
static const uint8_t KAT_KEY_DEC[32] = {0xc4,0xf5,0xe3,0xc1,0xf6,0x03,0x60,0x46,0xdf,0x43,0x16,0x69,0x7a,0x42,0x61,0xbb,0x9d,0xea,0x38,0xbd,0x10,0x3a,0xb6,0x59,0x79,0xf4,0x15,0xc5,0x05,0x48,0x38,0x83};
static const uint8_t KAT_IV_DEC[12]  = {0xfb,0x94,0xb0,0xb8,0x43,0x83,0x1b,0xbb,0xc2,0x31,0x8a,0xef};

int main(int argc, char **argv)
{
    uint8_t secret[32], ngw[NONCE_SIZE], npe[NONCE_SIZE];
    static uint8_t ct[KYBER768_CT_SIZE], pk[KYBER768_PK_SIZE];
    fill(secret, 32, 0x00); fill(ngw, NONCE_SIZE, 0x40); fill(npe, NONCE_SIZE, 0x80);
    fill(ct, sizeof(ct), 0xa0); fill(pk, sizeof(pk), 0xc0);

    session_ctx_t gw, pe, sw;
    memset(&gw, 0, sizeof gw); memset(&pe, 0, sizeof pe); memset(&sw, 0, sizeof sw);
    int rc1 = kdf_derive(&gw, secret, 32, ngw, npe, ct, sizeof(ct), pk, sizeof(pk), PARTY_GATEWAY);
    int rc2 = kdf_derive(&pe, secret, 32, ngw, npe, ct, sizeof(ct), pk, sizeof(pk), PARTY_PEER);
    /* wrong order: gateway-first is part of the binding; the lengths differ (1184 / 1088) so this also
     * exercises the length handling */
    int rc3 = kdf_derive(&sw, secret, 32, ngw, npe, pk, sizeof(pk), ct, sizeof(ct), PARTY_GATEWAY);
    if (rc1 || rc2 || rc3) { printf("FAIL: kdf_derive returned %d %d %d\n", rc1, rc2, rc3); return 1; }

    if (argc > 1 && !strcmp(argv[1], "print")) {
        dump("KEY_ENC", gw.aes_key_enc, 32); dump("IV_ENC", gw.iv_seed_enc, 12);
        dump("KEY_DEC", gw.aes_key_dec, 32); dump("IV_DEC", gw.iv_seed_dec, 12);
        return 0;
    }
    int fail = 0;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fail = 1; } } while (0)
    CHECK("gateway enc key == KAT (ct 1088 B, pk 1184 B)", !memcmp(gw.aes_key_enc, KAT_KEY_ENC, 32));
    CHECK("gateway enc iv   == KAT",  !memcmp(gw.iv_seed_enc, KAT_IV_ENC, 12));
    CHECK("gateway dec key == KAT",   !memcmp(gw.aes_key_dec, KAT_KEY_DEC, 32));
    CHECK("gateway dec iv   == KAT",  !memcmp(gw.iv_seed_dec, KAT_IV_DEC, 12));
    CHECK("peer keys mirror the gateway's", !memcmp(pe.aes_key_enc, gw.aes_key_dec, 32) && !memcmp(pe.aes_key_dec, gw.aes_key_enc, 32));
    CHECK("swapped pk order differs", memcmp(sw.aes_key_enc, gw.aes_key_enc, 32) != 0);

    /* length limits: 1184 is the cap, 0 / NULL / 1185 are refused */
    session_ctx_t t; memset(&t, 0, sizeof t);
    static uint8_t big[KYBER768_PK_SIZE + 1];
    CHECK("pk length 1185 refused", kdf_derive(&t, secret, 32, ngw, npe, big, KYBER768_PK_SIZE + 1, pk, 32, PARTY_PEER) == CRYPTO_ERR_INVALID);
    CHECK("pk length 0 refused",    kdf_derive(&t, secret, 32, ngw, npe, pk, 0, pk, 32, PARTY_PEER) == CRYPTO_ERR_INVALID);
    CHECK("NULL pk refused",        kdf_derive(&t, secret, 32, ngw, npe, NULL, 32, pk, 32, PARTY_PEER) == CRYPTO_ERR_INVALID);
    CHECK("1184 + 1184 accepted",   kdf_derive(&t, secret, 32, ngw, npe, pk, KYBER768_PK_SIZE, pk, KYBER768_PK_SIZE, PARTY_PEER) == CRYPTO_OK);
    puts(fail ? "FAILED" : "ALL PASSED");
    return fail;
}
