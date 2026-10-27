/**
 * test_hal_backend_sim.c — error paths of the AXI-Lite and DMA backends against a fake
 * register file. aes_gcm_hw.c and aes_gcm_dma.c are compiled with -DAES_GCM_HW_SIM, so their
 * register accesses and the DMA buffer come from the stubs below and nothing opens /dev/mem.
 * The stubs model only what these error paths need (a STATUS value, a stuck DMA, a buffer).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake hardware ---- */
static uint32_t sim_status;        /* what STATUS reads as */
static int      sim_dma_stuck;     /* DMASR never reports IOC, DMACR reset bit never clears */
static unsigned long sim_status_reads;
static uint8_t  sim_buf[4096] __attribute__((aligned(64)));

uint32_t aes_gcm_sim_read(uint32_t offset) { if (offset == 0x44) { sim_status_reads++; return sim_status; } return 0; }
void     aes_gcm_sim_write(uint32_t offset, uint32_t value) { (void)offset; (void)value; }
uint32_t aes_gcm_sim_dma_read(uint32_t offset) { return (sim_dma_stuck && offset == 0x00) ? (1u << 2) : 0; }
void     aes_gcm_sim_dma_write(uint32_t offset, uint32_t value) { (void)offset; (void)value; }
int      aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size)
{ *virt = sim_buf; *phys = 0x10000000u; *size = sizeof sim_buf; return 0; }

#include "aes_gcm_dma.h"

static void make_ctx(session_ctx_t *c) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)i;
}

int main(void) {
    printf("=== test_hal_backend_sim ===\n");
    session_ctx_t c; uint8_t pt[32] = {1}, ct[64]; size_t ol = 0;

    printf("\n[F6] DMA timeout is reported as CRYPTO_ERR_BACKEND, also when the reset does not complete\n");
    make_ctx(&c); sim_dma_stuck = 1; sim_status = 0;
    CHECK("DMA encrypt with a stuck engine -> CRYPTO_ERR_BACKEND, seq unchanged",
          hal_aes_gcm_dma_encrypt(&c, pt, sizeof pt, NULL, 0, ct, &ol) == CRYPTO_ERR_BACKEND && c.seq_num_enc == 0);
    sim_dma_stuck = 0;

    printf("\n[F7] NULL output pointers -> CRYPTO_ERR_INVALID in every backend\n");
    {
        typedef int (*enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
        typedef int (*dec_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
        struct { const char *n; enc_fn e; dec_fn d; } be[] = {
            { "sw",  hal_aes_gcm_sw_encrypt,  hal_aes_gcm_sw_decrypt  },
            { "axi", hal_aes_gcm_hw_encrypt,  hal_aes_gcm_hw_decrypt  },
            { "dma", hal_aes_gcm_dma_encrypt, hal_aes_gcm_dma_decrypt },
        };
        uint8_t in[48] = {2}, out[64]; size_t len = 0; char lab[96];
        for (int i = 0; i < 3; i++) {
            make_ctx(&c);
            snprintf(lab, sizeof lab, "%s encrypt: NULL ct_out", be[i].n);
            CHECK(lab, be[i].e(&c, in, 32, NULL, 0, NULL, &len) == CRYPTO_ERR_INVALID);
            snprintf(lab, sizeof lab, "%s encrypt: NULL ct_len_out", be[i].n);
            CHECK(lab, be[i].e(&c, in, 32, NULL, 0, out, NULL) == CRYPTO_ERR_INVALID);
            snprintf(lab, sizeof lab, "%s decrypt: NULL pt_out with plaintext", be[i].n);
            CHECK(lab, be[i].d(&c, in, 48, NULL, 0, NULL, &len) == CRYPTO_ERR_INVALID);
            snprintf(lab, sizeof lab, "%s decrypt: NULL pt_len_out", be[i].n);
            CHECK(lab, be[i].d(&c, in, 48, NULL, 0, out, NULL) == CRYPTO_ERR_INVALID);
            snprintf(lab, sizeof lab, "%s: NULL ctx", be[i].n);
            CHECK(lab, be[i].e(NULL, in, 32, NULL, 0, out, &len) == CRYPTO_ERR_INVALID);
            snprintf(lab, sizeof lab, "%s: seq_num untouched by the rejected calls", be[i].n);
            CHECK(lab, c.seq_num_enc == 0 && c.seq_num_dec == 0);
        }
    }

    printf("\n[F8] request too large for a backend -> CRYPTO_ERR_UNSUPPORTED (the code hal.c falls back on)\n");
    {
        /* (2^32-2) GCM blocks is the 96-bit-IV limit; the pointers are never dereferenced */
        static uint8_t dummy[1];
        size_t big = (((size_t)1 << 32) - 2) * 16 + 1;
        make_ctx(&c);
        CHECK("axi encrypt: oversize -> UNSUPPORTED", hal_aes_gcm_hw_encrypt(&c, dummy, big, NULL, 0, dummy, &ol) == CRYPTO_ERR_UNSUPPORTED);
        CHECK("axi decrypt: oversize -> UNSUPPORTED", hal_aes_gcm_hw_decrypt(&c, dummy, big + 16, NULL, 0, dummy, &ol) == CRYPTO_ERR_UNSUPPORTED);
        CHECK("dma encrypt: oversize -> UNSUPPORTED", hal_aes_gcm_dma_encrypt(&c, dummy, big, NULL, 0, dummy, &ol) == CRYPTO_ERR_UNSUPPORTED);
        CHECK("dma decrypt: oversize -> UNSUPPORTED", hal_aes_gcm_dma_decrypt(&c, dummy, big + 16, NULL, 0, dummy, &ol) == CRYPTO_ERR_UNSUPPORTED);
        CHECK("seq_num untouched", c.seq_num_enc == 0 && c.seq_num_dec == 0);
        /* not tested through hal.c: the SW fallback for such a length is libsodium's, which aborts
         * (sodium_misuse) above 2^36-32 bytes - see docs/hal_audit.md F8 */
    }

    printf("\n[F5] AXI-Lite timeout / core error: clean return, no partial output, state untouched\n");
    {
        enum { N = 40 };
        uint8_t in[N + 16], out[N + 16], ref[N + 16]; size_t len = 99;
        memset(in, 0x5A, sizeof in);
        for (int mode = 0; mode < 2; mode++) {
            const char *what = mode ? "STATUS.ERR" : "STATUS never VALID (timeout)";
            sim_status = mode ? (1u << 5) : 0;
            char lab[96];
            make_ctx(&c); memset(out, 0xEE, sizeof out); sim_status_reads = 0;
            int r = hal_aes_gcm_hw_encrypt(&c, in, N, NULL, 0, out, &len);
            snprintf(lab, sizeof lab, "encrypt, %s -> CRYPTO_ERR_BACKEND", what);
            CHECK(lab, r == CRYPTO_ERR_BACKEND);
            memset(ref, 0, sizeof ref);
            snprintf(lab, sizeof lab, "encrypt, %s: output wiped, seq and length untouched", what);
            CHECK(lab, memcmp(out, ref, N + 16) == 0 && c.seq_num_enc == 0 && len == 99);
            make_ctx(&c); memset(out, 0xEE, sizeof out);
            r = hal_aes_gcm_hw_decrypt(&c, in, N + 16, NULL, 0, out, &len);
            snprintf(lab, sizeof lab, "decrypt, %s -> CRYPTO_ERR_BACKEND, plaintext wiped", what);
            CHECK(lab, r == CRYPTO_ERR_BACKEND && memcmp(out, ref, N) == 0 && c.seq_num_dec == 0 && len == 99);
        }
        sim_status = 0;
        CHECK("the timeout polls are bounded (about 1M reads per wait)", sim_status_reads < 5000000UL);
    }

    printf("\n[F5/option 4] after a timeout or STATUS.ERR hal.c uses SW for the rest of the process\n");
    {
        uint32_t modes[2] = { 0, 1u << 5 };
        for (int m = 0; m < 2; m++) {
            hal_set_hw_backend_for_test(NULL, NULL);           /* clears the failed flag */
            uint8_t pt2[20], out1[36], out2[36], ref1[36]; size_t l1 = 0, l2 = 0; char lab[96];
            for (int i = 0; i < 20; i++) pt2[i] = (uint8_t)(i + 9);
            session_ctx_t s1; make_ctx(&s1);
            { uint8_t iv[12]; memcpy(iv, s1.iv_seed_enc, 12); unsigned long long l;
              crypto_aead_aes256gcm_encrypt(ref1, &l, pt2, 20, NULL, 0, NULL, iv, s1.aes_key_enc); }
            sim_status = modes[m];
            int r = hal_aes_gcm_encrypt(&s1, pt2, 20, NULL, 0, out1, &l1);
            snprintf(lab, sizeof lab, "%s: failing call is served by SW (OK, correct, seq advanced once)", m ? "STATUS.ERR" : "timeout");
            CHECK(lab, r == CRYPTO_OK && l1 == 36 && memcmp(out1, ref1, 36) == 0 && s1.seq_num_enc == 1);
            unsigned long reads = sim_status_reads;
            session_ctx_t s2; make_ctx(&s2); sim_status = 0;     /* even a healthy-looking STATUS is not used now */
            r = hal_aes_gcm_encrypt(&s2, pt2, 20, NULL, 0, out2, &l2);
            snprintf(lab, sizeof lab, "%s: later call does not touch the accelerator and is correct", m ? "STATUS.ERR" : "timeout");
            CHECK(lab, r == CRYPTO_OK && sim_status_reads == reads && memcmp(out2, ref1, 36) == 0);
            size_t dl = 0; uint8_t dec[20]; session_ctx_t s3; make_ctx(&s3); reads = sim_status_reads;
            r = hal_aes_gcm_decrypt(&s3, out2, 36, NULL, 0, dec, &dl);
            snprintf(lab, sizeof lab, "%s: decrypt also SW-only", m ? "STATUS.ERR" : "timeout");
            CHECK(lab, r == CRYPTO_OK && dl == 20 && memcmp(dec, pt2, 20) == 0 && sim_status_reads == reads);
        }
        hal_set_hw_backend_for_test(NULL, NULL);
        sim_status = 0;
    }

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
