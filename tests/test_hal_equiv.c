/**
 * test_hal_equiv.c — HAL SW backend must be byte-identical to crypto_api
 *
 * With identical key, iv_seed and seq_num:
 *   hal_aes_gcm_encrypt (BACKEND_SW)  ==  aead_encrypt        (ct||tag, len, seq)
 *   hal_aes_gcm_decrypt (BACKEND_SW)  <-> aead_decrypt        (both directions)
 *
 * SW backend only: nothing here selects BACKEND_HW or opens /dev/mem.
 * This is the equivalence the HAL rewire of crypto_api.c must preserve.
 */

#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "hal.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(label, expr)                                      \
    do {                                                        \
        tests_run++;                                            \
        if (expr) {                                             \
            tests_passed++;                                     \
        } else {                                                \
            printf("  FAIL  %s  (line %d)\n", label, __LINE__); \
        }                                                       \
    } while (0)

#define MAXLEN 1100

static void make_ctx(session_ctx_t *c, uint8_t salt, uint64_t seq_enc, uint64_t seq_dec) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_SW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(salt + i);        c->aes_key_dec[i] = (uint8_t)(salt ^ (0x90 + i)); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(salt * 5 + i);    c->iv_seed_dec[i] = (uint8_t)(0xD0 - salt - i); }
    c->seq_num_enc = seq_enc;
    c->seq_num_dec = seq_dec;
}

int main(void) {
    printf("=== test_hal_equiv ===\n");
    if (sodium_init() < 0) { printf("sodium_init failed\n"); return 1; }
    if (!crypto_aead_aes256gcm_is_available()) {
        printf("SKIP: crypto_aead_aes256gcm not available on this CPU\n");
        return 0;
    }

    static const size_t   lens[]  = {0, 1, 15, 16, 17, 31, 32, 33, 64, 255, 256, 1000, MAXLEN};
    static const size_t   adls[]  = {0, 1, 16, 20};
    static const uint64_t seqs[]  = {0, 1, 0xFFull, 0x100000000ull, 0xFEDCBA9876543210ull};
    uint8_t pt[MAXLEN], ad[32];
    for (int i = 0; i < MAXLEN; i++) pt[i] = (uint8_t)(i * 31 + 7);
    for (int i = 0; i < 32; i++) ad[i] = (uint8_t)(0xE0 + i);

    int cases = 0, enc_identical = 0, seq_equal = 0, dec_hal_of_api = 0, dec_api_of_hal = 0, dec_dir_b = 0, tamper = 0;

    for (size_t li = 0; li < sizeof lens / sizeof *lens; li++)
    for (size_t ai = 0; ai < sizeof adls / sizeof *adls; ai++)
    for (size_t si = 0; si < sizeof seqs / sizeof *seqs; si++) {
        size_t n = lens[li], al = adls[ai];
        uint8_t salt = (uint8_t)(li * 16 + ai * 4 + si + 1);
        session_ctx_t api_ctx, hal_ctx;
        make_ctx(&api_ctx, salt, seqs[si], seqs[si] ^ 0x55);
        make_ctx(&hal_ctx, salt, seqs[si], seqs[si] ^ 0x55);

        uint8_t ct_api[MAXLEN + 16], ct_hal[MAXLEN + 16], out[MAXLEN + 16];
        size_t la = 0, lh = 0, lo = 0;
        cases++;

        /* encrypt: identical bytes, length and seq */
        int ra = aead_encrypt(&api_ctx, pt, n, ct_api, &la, al ? ad : NULL, al);
        int rh = hal_aes_gcm_encrypt(&hal_ctx, pt, n, al ? ad : NULL, al, ct_hal, &lh);
        if (ra == CRYPTO_OK && rh == CRYPTO_OK && la == n + 16 && lh == la && memcmp(ct_api, ct_hal, la) == 0) enc_identical++;
        else printf("  FAIL  encrypt mismatch n=%zu ad=%zu seq=0x%llx\n", n, al, (unsigned long long)seqs[si]);
        if (api_ctx.seq_num_enc == hal_ctx.seq_num_enc && hal_ctx.seq_num_enc == seqs[si] + 1) seq_equal++;

        /* decrypt direction A: peer holds the matching dec fields */
        session_ctx_t peer_api, peer_hal;
        make_ctx(&peer_api, salt, 0, seqs[si]);
        memcpy(peer_api.aes_key_dec, api_ctx.aes_key_enc, 32);
        memcpy(peer_api.iv_seed_dec, api_ctx.iv_seed_enc, 12);
        peer_hal = peer_api;

        /* HAL decrypts what crypto_api encrypted */
        if (hal_aes_gcm_decrypt(&peer_hal, ct_api, la, al ? ad : NULL, al, out, &lo) == CRYPTO_OK &&
            lo == n && memcmp(out, pt, n) == 0 && peer_hal.seq_num_dec == seqs[si] + 1) dec_hal_of_api++;
        /* crypto_api decrypts what the HAL encrypted */
        lo = 0; memset(out, 0, sizeof out);
        if (aead_decrypt(&peer_api, ct_hal, lh, out, &lo, al ? ad : NULL, al) == CRYPTO_OK &&
            lo == n && memcmp(out, pt, n) == 0 && peer_api.seq_num_dec == seqs[si] + 1) dec_api_of_hal++;

        /* decrypt direction B: the _dec fields of the sender side, via the other end's _enc */
        session_ctx_t b_enc, b_dec_hal, b_dec_api;
        make_ctx(&b_enc, salt, seqs[si], 0);
        make_ctx(&b_dec_hal, salt, 0, seqs[si]);
        memcpy(b_dec_hal.aes_key_dec, b_enc.aes_key_enc, 32);
        memcpy(b_dec_hal.iv_seed_dec, b_enc.iv_seed_enc, 12);
        b_dec_api = b_dec_hal;
        uint8_t ct_b[MAXLEN + 16]; size_t lb = 0, lo2 = 0, lo3 = 0; uint8_t o2[MAXLEN + 16], o3[MAXLEN + 16];
        hal_aes_gcm_encrypt(&b_enc, pt, n, al ? ad : NULL, al, ct_b, &lb);
        if (hal_aes_gcm_decrypt(&b_dec_hal, ct_b, lb, al ? ad : NULL, al, o2, &lo2) == CRYPTO_OK &&
            aead_decrypt(&b_dec_api, ct_b, lb, o3, &lo3, al ? ad : NULL, al) == CRYPTO_OK &&
            lo2 == n && lo3 == n && memcmp(o2, pt, n) == 0 && memcmp(o3, pt, n) == 0) dec_dir_b++;

        /* tamper: both reject with CRYPTO_ERR_AUTH, seq unchanged */
        session_ctx_t t_hal, t_api;
        make_ctx(&t_hal, salt, 0, seqs[si]);
        memcpy(t_hal.aes_key_dec, api_ctx.aes_key_enc, 32);
        memcpy(t_hal.iv_seed_dec, api_ctx.iv_seed_enc, 12);
        t_api = t_hal;
        uint8_t bad[MAXLEN + 16];
        memcpy(bad, ct_api, la); bad[la - 1] ^= 1;
        if (hal_aes_gcm_decrypt(&t_hal, bad, la, al ? ad : NULL, al, out, &lo) == CRYPTO_ERR_AUTH &&
            aead_decrypt(&t_api, bad, la, out, &lo, al ? ad : NULL, al) == CRYPTO_ERR_AUTH &&
            t_hal.seq_num_dec == seqs[si] && t_api.seq_num_dec == seqs[si]) tamper++;
    }

    #define REPORT(name, v) do { char l[96]; snprintf(l, sizeof l, "%s (%d/%d cases)", name, v, cases); \
        tests_run++; if (v == cases) { tests_passed++; printf("  PASS  %s\n", l); } else printf("  FAIL  %s\n", l); } while (0)
    REPORT("encrypt: HAL SW ct||tag and length identical to aead_encrypt", enc_identical);
    REPORT("encrypt: seq_num_enc advances identically (+1)", seq_equal);
    REPORT("decrypt: HAL decrypts aead_encrypt output", dec_hal_of_api);
    REPORT("decrypt: aead_decrypt decrypts HAL output", dec_api_of_hal);
    REPORT("round trip, other direction (HAL enc -> HAL dec and aead dec)", dec_dir_b);
    REPORT("tampered tag: both return CRYPTO_ERR_AUTH, seq unchanged", tamper);

    /* sanity: BACKEND_SW is what hal.c dispatches on */
    session_ctx_t c; make_ctx(&c, 9, 0, 0);
    CHECK("test contexts use BACKEND_SW", c.backend == BACKEND_SW);

    printf("\nResults: %d / %d passed (%d parameter combinations)\n", tests_passed, tests_run, cases);
    return (tests_passed == tests_run) ? 0 : 1;
}
