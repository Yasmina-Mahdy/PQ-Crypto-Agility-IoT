/*
 * test_sw_aes_chooser.c - the software AES-GCM of the HAL is OpenSSL (hal/aes_gcm_sw_openssl.c, run with the CPU
 * crypto instructions masked, see sw_baseline.h) by default; hal_sw_aes_force_libsodium_for_test(1) switches to
 * libsodium's AES-GCM. libsodium is the reference.
 *   1. NIST GCM TC13 / TC14 (AES-256) and random vectors: identical CT||TAG to libsodium, both directions
 *   2. tampered tag / ciphertext / AAD: CRYPTO_ERR_AUTH, plaintext buffer zeroed, seq_num_dec unchanged
 *   3. ct_len < 16: CRYPTO_ERR_AUTH, same as libsodium's path
 *   4. the hardware known-answer probe (its reference is the SW backend) passes and still detects wrong output
 *   5. hook on: backend is libsodium and the output is unchanged (identical to OpenSSL)
 *   6. the process runs in baseline mode (no CPU AES/PMULL/SHA in OpenSSL)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"
#include "sw_baseline.h"

static int failures;
#define CHECK(c, msg) do { if (c) printf("  ok:   %s\n", msg); else { printf("  FAIL: %s\n", msg); failures++; } } while (0)

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) { rs ^= rs >> 12; rs ^= rs << 25; rs ^= rs >> 27; return (uint32_t)((rs * 0x2545F4914F6CDD1Dull) >> 32); }
static void rnd_bytes(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd(); }

static void mk(session_ctx_t *c, const uint8_t key[32], const uint8_t seed[12], uint64_t seq) {
    memset(c, 0, sizeof *c);
    memcpy(c->aes_key_enc, key, 32); memcpy(c->aes_key_dec, key, 32);
    memcpy(c->iv_seed_enc, seed, 12); memcpy(c->iv_seed_dec, seed, 12);
    c->seq_num_enc = c->seq_num_dec = seq;
}
static void iv_of(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) {
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i));
}

/* one vector: HAL (forced OpenSSL) vs libsodium directly; then HAL decrypt of libsodium's output */
static int vector(const uint8_t key[32], const uint8_t seed[12], uint64_t seq,
                  const uint8_t *ad, size_t al, const uint8_t *pt, size_t pl) {
    uint8_t iv[12]; iv_of(seed, seq, iv);
    uint8_t *ref = malloc(pl + 16), *got = malloc(pl + 16), *dec = malloc(pl + 1);
    unsigned long long rl = 0; size_t gl = 0, dl = 0;
    session_ctx_t c; mk(&c, key, seed, seq);
    crypto_aead_aes256gcm_encrypt(ref, &rl, pt, pl, ad, al, NULL, iv, key);
    int ok = hal_aes_gcm_sw_encrypt(&c, pt, pl, ad, al, got, &gl) == CRYPTO_OK
          && gl == rl && !memcmp(ref, got, gl) && c.seq_num_enc == seq + 1;
    ok = ok && hal_aes_gcm_sw_decrypt(&c, ref, rl, ad, al, dec, &dl) == CRYPTO_OK
          && dl == pl && (pl == 0 || !memcmp(dec, pt, pl)) && c.seq_num_dec == seq + 1;
    free(ref); free(got); free(dec);
    return ok;
}

static int axi_calls, dma_calls, corrupt;
static int axi_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ axi_calls++; int r = hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol); if (corrupt && r == CRYPTO_OK) o[0] ^= 1; return r; }
static int dma_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ dma_calls++; return hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_ok(void) { return CRYPTO_OK; }

int main(void) {
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: libsodium AES-256-GCM not available (reference)\n"); return 0; }
    if (!hal_sw_aes_openssl_compiled()) { printf("FAIL: built without HAL_SW_AES_OPENSSL\n"); return 1; }
    printf("test_sw_aes_chooser\n");
    CHECK(!strcmp(hal_sw_aes_backend_name(), "openssl"), "default: backend is openssl");
    CHECK(pq_sw_baseline_mode() == 1, "baseline mode (CPU crypto instructions masked): PQ_ACCEL is not set");
    hal_sw_aes_force_libsodium_for_test(1);
    CHECK(!strcmp(hal_sw_aes_backend_name(), "libsodium"), "hook on: backend is libsodium");
    hal_sw_aes_force_libsodium_for_test(0);
    CHECK(!strcmp(hal_sw_aes_backend_name(), "openssl"), "hook off: backend is openssl");

    /* 1. known answers + random vectors */
    uint8_t zk[32] = {0}, zs[12] = {0}, z16[16] = {0};
    static const uint8_t tc14c[32] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18,
                                      0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    static const uint8_t tc13t[16] = {0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b};
    session_ctx_t c; uint8_t out[64]; size_t ol;
    mk(&c, zk, zs, 0);
    CHECK(hal_aes_gcm_sw_encrypt(&c, NULL, 0, NULL, 0, out, &ol) == CRYPTO_OK && ol == 16 && !memcmp(out, tc13t, 16), "NIST TC13 (empty PT): tag matches the published value");
    mk(&c, zk, zs, 0);
    CHECK(hal_aes_gcm_sw_encrypt(&c, z16, 16, NULL, 0, out, &ol) == CRYPTO_OK && ol == 32 && !memcmp(out, tc14c, 32), "NIST TC14 (16 zero bytes): CT||TAG matches the published value");
    CHECK(vector(zk, zs, 0, NULL, 0, NULL, 0) && vector(zk, zs, 0, NULL, 0, z16, 16), "TC13/TC14 identical to libsodium, both directions");
    int allok = 1; static uint8_t buf[70000], adb[300];
    static const size_t lens[] = {0,1,15,16,17,31,32,33,63,64,65,255,256,1000,4096,65536};
    for (int i = 0; i < 300 && allok; i++) {
        uint8_t k[32], s[12]; rnd_bytes(k, 32); rnd_bytes(s, 12); rnd_bytes(adb, sizeof adb);
        size_t pl = (i % 3 == 0) ? lens[rnd() % 16] : rnd() % 2000, al = (rnd() & 1) ? lens[rnd() % 11] : 0;
        rnd_bytes(buf, pl);
        uint64_t seq = (i % 5 == 0) ? UINT64_MAX - 1 - (rnd() % 3) : ((uint64_t)rnd() << 32 | rnd());
        if (seq == UINT64_MAX) seq--;
        allok = vector(k, s, seq, adb, al, buf, pl);
    }
    CHECK(allok, "300 random key/IV/seq/AAD/length vectors: identical to libsodium, both directions");
    { uint8_t k[32], s[12]; rnd_bytes(k, 32); rnd_bytes(s, 12); rnd_bytes(buf, sizeof buf);
      CHECK(vector(k, s, 7, adb, 300, buf, 70000), "70000-byte message with 300-byte AAD"); }

    /* 2. tampering: plaintext buffer zeroed, seq_num_dec untouched */
    { uint8_t k[32], s[12], ad[20], pt[100], ct[116], dec[100]; size_t cl, dl = 0;
      rnd_bytes(k, 32); rnd_bytes(s, 12); rnd_bytes(ad, 20); rnd_bytes(pt, 100);
      mk(&c, k, s, 3);
      hal_aes_gcm_sw_encrypt(&c, pt, 100, ad, 20, ct, &cl);
      for (int w = 0; w < 3; w++) {                      /* 0: tag, 1: ciphertext, 2: AAD */
          uint8_t t[116], a2[20]; memcpy(t, ct, 116); memcpy(a2, ad, 20);
          if (w == 0) t[115] ^= 0x80; else if (w == 1) t[40] ^= 1; else a2[5] ^= 1;
          memset(dec, 0xAA, sizeof dec);
          c.seq_num_dec = 3;
          int r = hal_aes_gcm_sw_decrypt(&c, t, 116, a2, 20, dec, &dl);
          int zero = 1; for (int i = 0; i < 100; i++) if (dec[i]) zero = 0;
          char m[96]; snprintf(m, sizeof m, "tampered %s: AUTH, plaintext zeroed, seq_num_dec unchanged", w == 0 ? "tag" : w == 1 ? "ciphertext" : "AAD");
          CHECK(r == CRYPTO_ERR_AUTH && zero && c.seq_num_dec == 3, m);
      }
      c.seq_num_dec = 3;
      CHECK(hal_aes_gcm_sw_decrypt(&c, ct, 116, ad, 20, dec, &dl) == CRYPTO_OK && dl == 100 && !memcmp(dec, pt, 100), "untampered message still decrypts"); }

    /* 3. ct_len < 16, and the same codes with the hook off (libsodium) */
    { uint8_t ct[20] = {0}, dec[8]; size_t dl = 99; int all_auth = 1;
      for (int force = 1; force >= 0; force--) {
          hal_sw_aes_force_libsodium_for_test(!force);
          mk(&c, zk, zs, 0);
          for (size_t n = 0; n < 16; n++) {
              int r = hal_aes_gcm_sw_decrypt(&c, ct, n, NULL, 0, dec, &dl);
              if (r != CRYPTO_ERR_AUTH) all_auth = 0;
          }
          if (hal_aes_gcm_sw_decrypt(&c, ct, 16, NULL, 0, NULL, &dl) != CRYPTO_ERR_AUTH) all_auth = 0;  /* all-zero tag: wrong, not short */
          if (c.seq_num_dec != 0) all_auth = 0;
      }
      CHECK(all_auth, "ct_len 0..15 (and a bad 16-byte message): CRYPTO_ERR_AUTH, seq_num_dec unchanged, same with libsodium");
      hal_sw_aes_force_libsodium_for_test(0); }

    /* 4. hardware probe uses the chosen backend as its reference */
    { char state[] = "/tmp/test_sw_aes_chooser_XXXXXX"; int fd = mkstemp(state); close(fd); unlink(state);
      setenv("PQ_FPGA_STATE_FILE", state, 1);
      hal_set_hw_backends_for_test(axi_enc, axi_dec, dma_enc, dma_dec, dma_ok);
      CHECK(hal_aes_gcm_hw_probe() == CRYPTO_OK && axi_calls == 1 && dma_calls == 1 && hal_aes_gcm_hw_attached(),
            "probe passes with the OpenSSL reference (AXI-Lite and DMA, attached)");
      corrupt = 1;
      CHECK(hal_aes_gcm_hw_probe() != CRYPTO_OK && !hal_aes_gcm_hw_attached(), "probe still fails on wrong hardware output");
      corrupt = 0; hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL); }

    /* 5. hook on: libsodium, identical output */
    hal_sw_aes_force_libsodium_for_test(1);
    CHECK(!strcmp(hal_sw_aes_backend_name(), "libsodium"), "hook on: backend is libsodium");
    CHECK(vector(zk, zs, 0, NULL, 0, z16, 16), "hook on: TC14 output unchanged");
    hal_sw_aes_force_libsodium_for_test(0);

    printf(failures ? "SW AES CHOOSER: %d FAILURE(S)\n" : "SW AES CHOOSER: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}
