/*
 * test_kdf_kat.c — known-answer test for kdf_derive, shared by both implementations:
 * Crypto/src/kdf.c (libsodium) and Crypto/src/crypto_api_wolf.c (wolfCrypt, the ESP32 device).
 * Same source, built twice (make test-kdf-kat); both must produce the hardcoded keys below,
 * which were generated with Crypto/src/kdf.c. Catches any divergence of the HKDF salt, labels,
 * info layout (label || nonce_gw || nonce_peer || pk_gateway || pk_peer) or party mapping.
 * Run with "print" to dump the values for the current backend.
 */
#include <stdio.h>
#include <string.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"

static void fill(uint8_t *p, size_t n, uint8_t start) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(start + i); }
static void dump(const char *n, const uint8_t *p, size_t l) { printf("%s ", n); for (size_t i = 0; i < l; i++) printf("%02x", p[i]); printf("\n"); }

/* Generated with Crypto/src/kdf.c (and cross-checked against an independent RFC 5869 HKDF-SHA256):
 * secret = 00..1f, nonce_gw = 40.., nonce_peer = 80.., pk_gateway = a0.. (32 B), pk_peer = c0.. (32 B). */
static const uint8_t KAT_KEY_ENC[32] = {0x44,0x69,0x76,0x5b,0x97,0x85,0x5b,0x70,0x49,0xf4,0x0e,0xe9,0x00,0xdf,0x4d,0xb9,0xd5,0xe7,0x43,0x55,0xd3,0xb1,0x11,0xb2,0xda,0x03,0x3d,0x8f,0xa2,0x01,0x71,0xf3};
static const uint8_t KAT_IV_ENC[12]  = {0xb9,0x0d,0xb7,0x8c,0x2b,0x9e,0x1b,0x62,0xe4,0x56,0xce,0xa3};
static const uint8_t KAT_KEY_DEC[32] = {0x81,0xc8,0x8a,0x3d,0xd9,0x32,0xdd,0xef,0x98,0xec,0x46,0xa6,0x81,0x97,0x5d,0xb4,0xc9,0x2b,0xc6,0x1e,0x19,0x09,0x9e,0xe6,0x58,0xb1,0x1b,0x8e,0xa7,0x4f,0x2a,0x13};
static const uint8_t KAT_IV_DEC[12]  = {0xc9,0x2e,0x46,0x2e,0x03,0xf9,0xf6,0x1f,0x69,0x6d,0x9f,0x09};

int main(int argc, char **argv)
{
    uint8_t secret[32], ngw[NONCE_SIZE], npe[NONCE_SIZE], pkg[32], pkp[32];
    fill(secret, 32, 0x00); fill(ngw, NONCE_SIZE, 0x40); fill(npe, NONCE_SIZE, 0x80);
    fill(pkg, 32, 0xa0);    fill(pkp, 32, 0xc0);

    session_ctx_t gw, pe, sw;
    memset(&gw, 0, sizeof gw); memset(&pe, 0, sizeof pe); memset(&sw, 0, sizeof sw);
    int rc1 = kdf_derive(&gw, secret, 32, ngw, npe, pkg, 32, pkp, 32, PARTY_GATEWAY);
    int rc2 = kdf_derive(&pe, secret, 32, ngw, npe, pkg, 32, pkp, 32, PARTY_PEER);
    int rc3 = kdf_derive(&sw, secret, 32, ngw, npe, pkp, 32, pkg, 32, PARTY_GATEWAY); /* wrong pk order */
    if (rc1 || rc2 || rc3) { printf("FAIL: kdf_derive returned %d %d %d\n", rc1, rc2, rc3); return 1; }

    if (argc > 1 && !strcmp(argv[1], "print")) {
        dump("KEY_ENC", gw.aes_key_enc, 32); dump("IV_ENC", gw.iv_seed_enc, 12);
        dump("KEY_DEC", gw.aes_key_dec, 32); dump("IV_DEC", gw.iv_seed_dec, 12);
        return 0;
    }
    int fail = 0;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fail = 1; } } while (0)
    CHECK("gateway enc key == KAT",   !memcmp(gw.aes_key_enc, KAT_KEY_ENC, 32));
    CHECK("gateway enc iv   == KAT",  !memcmp(gw.iv_seed_enc, KAT_IV_ENC, 12));
    CHECK("gateway dec key == KAT",   !memcmp(gw.aes_key_dec, KAT_KEY_DEC, 32));
    CHECK("gateway dec iv   == KAT",  !memcmp(gw.iv_seed_dec, KAT_IV_DEC, 12));
    CHECK("peer enc == gateway dec",  !memcmp(pe.aes_key_enc, gw.aes_key_dec, 32) && !memcmp(pe.iv_seed_enc, gw.iv_seed_dec, 12));
    CHECK("peer dec == gateway enc",  !memcmp(pe.aes_key_dec, gw.aes_key_enc, 32) && !memcmp(pe.iv_seed_dec, gw.iv_seed_enc, 12));
    CHECK("swapped pk order differs", memcmp(sw.aes_key_enc, gw.aes_key_enc, 32) != 0);
    CHECK("seq counters reset",       gw.seq_num_enc == 0 && gw.seq_num_dec == 0);
    puts(fail ? "FAILED" : "ALL PASSED");
    return fail;
}
