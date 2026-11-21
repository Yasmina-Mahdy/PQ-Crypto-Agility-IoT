/**
 * test_reg_bounds.c - register-offset bounds check (hal/reg_guard.h) in the AES DMA driver.
 * B's cores repeat their register map across the window (Keccak every 0x20, AES every 0x80), so a wrong offset would silently hit a
 * real register. The drivers' register helpers refuse an offset that is not 4-byte aligned or not below the window: a read gives
 * 0xFFFFFFFF, a write does nothing, one line is logged once, a counter counts. Valid offsets are unchanged.
 * Both drivers are #included (their statics are visible): the AES DMA driver in simulation with recording sim hooks, the Keccak
 * (The Keccak driver has its own file, test_reg_bounds_keccak.c: both define now_ms.)
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define AES_GCM_HW_SIM 1
#include "hal.h"
#include "../hal/aes_gcm_dma.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- recording sim hooks for the AES driver ---- */
static unsigned n_cr, n_cw, n_dr, n_dw; static uint32_t last_cw_off, last_cr_off, last_dw_off;
/* the fakes LOG every access that reaches them, in order: 'r'/'w' = core read/write, 'R'/'W' = DMA block read/write */
static struct { char k; uint32_t off, val; } tr[512]; static unsigned ntr;
static void tlog(char k, uint32_t off, uint32_t v) { if (ntr < 512) { tr[ntr].k = k; tr[ntr].off = off; tr[ntr].val = v; ntr++; } }
uint32_t aes_gcm_sim_read(uint32_t off) { n_cr++; last_cr_off = off; tlog('r', off, 0); return 0x11111111u; }
void aes_gcm_sim_write(uint32_t off, uint32_t v) { n_cw++; last_cw_off = off; tlog('w', off, v); }
uint32_t aes_gcm_sim_dma_read(uint32_t off) { n_dr++; tlog('R', off, 0); return 0x22222222u; }
void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) { n_dw++; last_dw_off = off; tlog('W', off, v); }
int aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size) { static uint8_t b[4096] __attribute__((aligned(64))); *virt = b; *phys = 0x10000000u; *size = sizeof b; return 0; }

static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) { fflush(stderr); dup2(cap_saved, 2); close(cap_saved); rewind(cap_f); size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f); return cap_txt; }
static int count_of(const char *h, const char *n) { int c = 0; for (const char *p = h; (p = strstr(p, n)); p += strlen(n)) c++; return c; }

int main(void) {
    printf("=== test_reg_bounds ===\n");
    unsetenv("PQ_ID_CHECK"); unsetenv("PQ_BOARD");
    CHECK("windows are named constants: AES core 0x80, AXI DMA block 0x60", AES_CORE_WINDOW == 0x80u && PQ_AXI_DMA_WINDOW == 0x60u);
    CHECK("the offset predicate: aligned and below the window (compile-time checks of every constant are _Static_asserts in the headers)",
          PQ_REG_OFFSET_OK(0x7C, 0x80) && !PQ_REG_OFFSET_OK(0x80, 0x80) && !PQ_REG_OFFSET_OK(0x7E, 0x80) && PQ_REG_OFFSET_OK(0x1C, 0x20) && !PQ_REG_OFFSET_OK(0x20, 0x20));

    printf("\n[a] AES DMA driver core registers (window 0x80)\n");
    dma_dev_t d; memset(&d, 0, sizeof d);
    n_cr = n_cw = 0;
    gcm_wr(&d, AES_REG_CTRL, 1); gcm_wr(&d, AES_REG_VERSION, 2); uint32_t v = gcm_rd(&d, AES_REG_VERSION); uint32_t s = gcm_rd(&d, AES_REG_STATUS);
    CHECK("valid offsets (CTRL 0x40, STATUS 0x44, VERSION 0x7C) reach the hardware unchanged, nothing counted", n_cw == 2 && n_cr == 2 && v == 0x11111111u && s == 0x11111111u && last_cw_off == AES_REG_VERSION && hal_aes_gcm_dma_reg_bad_count() == 0);
    n_cr = n_cw = 0;
    cap_start();
    uint32_t bad_offs[] = { 0x80, 0x90, 0x100, 0x7E, 0x41, 0xFFFFFFF0u, 0xFFFFFFFFu };
    int all_ff = 1;
    for (unsigned i = 0; i < sizeof bad_offs / sizeof *bad_offs; i++) { gcm_wr(&d, bad_offs[i], 0xDEAD); if (gcm_rd(&d, bad_offs[i]) != 0xFFFFFFFFu) all_ff = 0; }
    const char *t = cap_stop();
    CHECK("bad offsets (0x80, 0x90 = alias of 0x10, 0x100, unaligned 0x7E / 0x41, huge): reads return 0xFFFFFFFF, nothing reaches the hardware", all_ff && n_cw == 0 && n_cr == 0);
    CHECK("  ...every bad access is counted (7 reads + 7 writes)", hal_aes_gcm_dma_reg_bad_count() == 14);
    CHECK("  ...the message is printed once only, with the offset, the window and the driver", count_of(t, "register offset") == 1 && strstr(t, "aes_gcm_dma core") && strstr(t, "0x80") && count_of(t, "\n") == 1);
    n_cw = 0; unsigned long before = hal_aes_gcm_dma_reg_bad_count(); last_cw_off = 0;
    uint8_t key[32]; memset(key, 7, sizeof key);
    cap_start(); gcm_words(&d, 0x78, key, 8); cap_stop();                    /* indexed words: 0x78, 0x7C inside; 0x80 .. 0x94 outside */
    CHECK("an indexed block that runs off the end (gcm_words from 0x78, 8 words): the 2 words inside are written, the 6 outside are refused, none lands on an alias", n_cw == 2 && last_cw_off == 0x7C && hal_aes_gcm_dma_reg_bad_count() - before == 6);

    printf("\n[b] AES DMA driver AXI DMA block (window 0x60)\n");
    n_dr = n_dw = 0; before = hal_aes_gcm_dma_reg_bad_count();
    dma_wr(&d, DMA_S2MM_LENGTH, 1); dma_wr(&d, DMA_S2MM_DMASR, 1); uint32_t dv = dma_rd(&d, DMA_S2MM_DMASR);
    CHECK("valid DMA offsets (S2MM_LENGTH 0x58, S2MM_DMASR 0x34) unchanged", n_dw == 2 && n_dr == 1 && dv == 0x22222222u && hal_aes_gcm_dma_reg_bad_count() == before);
    cap_start(); dma_wr(&d, 0x60, 1); dma_wr(&d, 0x35, 1); uint32_t dbad = dma_rd(&d, 0x100); cap_stop();
    CHECK("0x60 (first byte past the block), unaligned 0x35, 0x100: refused, read gives 0xFFFFFFFF", n_dw == 2 && n_dr == 1 && dbad == 0xFFFFFFFFu && hal_aes_gcm_dma_reg_bad_count() - before == 3);

    printf("\n[d] each kind of bad access on its own: out-of-range / misaligned x read / write, core and DMA block\n");
    {
        struct { const char *what; int dma; int is_write; uint32_t off; } k[] = {
            { "core read, out of range (0x90)", 0, 0, 0x90 }, { "core write, out of range (0x90)", 0, 1, 0x90 },
            { "core read, misaligned (0x45)", 0, 0, 0x45 },   { "core write, misaligned (0x45)", 0, 1, 0x45 },
            { "DMA read, out of range (0x60)", 1, 0, 0x60 },  { "DMA write, out of range (0x60)", 1, 1, 0x60 },
            { "DMA read, misaligned (0x35)", 1, 0, 0x35 },    { "DMA write, misaligned (0x35)", 1, 1, 0x35 } };
        for (unsigned i = 0; i < 8; i++) {
            char lab[200]; unsigned long c0 = hal_aes_gcm_dma_reg_bad_count(); unsigned t0 = ntr; uint32_t rv = 0;
            cap_start();
            if (k[i].dma) { if (k[i].is_write) dma_wr(&d, k[i].off, 0xBEEF); else rv = dma_rd(&d, k[i].off); }
            else          { if (k[i].is_write) gcm_wr(&d, k[i].off, 0xBEEF);  else rv = gcm_rd(&d, k[i].off); }
            const char *m = cap_stop();
            snprintf(lab, sizeof lab, "%s: no access reaches the fake, %scounter +1, no message (already logged once for this block)", k[i].what, k[i].is_write ? "" : "returns 0xFFFFFFFF, ");
            CHECK(lab, ntr == t0 && (k[i].is_write || rv == 0xFFFFFFFFu) && hal_aes_gcm_dma_reg_bad_count() == c0 + 1 && count_of(m, "register offset") == 0);
        }
    }

    printf("\n[e] every defined offset passes through unchanged, in order (the first and last key, nonce, result and tag word included)\n");
    {
        uint32_t core[] = { AES_REG_KEY0, AES_REG_KEY1, AES_REG_KEY2, AES_REG_KEY3, AES_REG_KEY4, AES_REG_KEY5, AES_REG_KEY6, AES_REG_KEY7,
                            AES_REG_BLOCK0, AES_REG_BLOCK1, AES_REG_BLOCK2, AES_REG_BLOCK3, AES_REG_NONCE0, AES_REG_NONCE1, AES_REG_NONCE2, AES_REG_NONCE3,
                            AES_REG_CTRL, AES_REG_STATUS, AES_REG_TAG0, AES_REG_TAG1, AES_REG_TAG2, AES_REG_TAG3, AES_REG_ID, AES_REG_VERSION,
                            AES_REG_AAD_LEN, AES_REG_MSG_LEN };
        uint32_t dmar[] = { DMA_MM2S_DMACR, DMA_MM2S_DMASR, DMA_MM2S_SA, DMA_MM2S_SA_MSB, DMA_MM2S_LENGTH, DMA_S2MM_DMACR, DMA_S2MM_DMASR, DMA_S2MM_DA, DMA_S2MM_DA_MSB, DMA_S2MM_LENGTH };
        unsigned nc = sizeof core / sizeof *core, nd = sizeof dmar / sizeof *dmar, ok = 1;
        unsigned long c0 = hal_aes_gcm_dma_reg_bad_count(); ntr = 0;
        for (unsigned i = 0; i < nc; i++) { gcm_wr(&d, core[i], 0xC0DE0000u + i); (void)gcm_rd(&d, core[i]); }
        for (unsigned i = 0; i < nd; i++) { dma_wr(&d, dmar[i], 0xD0DE0000u + i); (void)dma_rd(&d, dmar[i]); }
        for (unsigned i = 0; i < nc; i++) if (tr[2 * i].k != 'w' || tr[2 * i].off != core[i] || tr[2 * i].val != 0xC0DE0000u + i || tr[2 * i + 1].k != 'r' || tr[2 * i + 1].off != core[i]) ok = 0;
        for (unsigned i = 0; i < nd; i++) { unsigned j = 2 * nc + 2 * i; if (tr[j].k != 'W' || tr[j].off != dmar[i] || tr[j].val != 0xD0DE0000u + i || tr[j + 1].k != 'R' || tr[j + 1].off != dmar[i]) ok = 0; }
        CHECK("all 26 core offsets and 10 DMA offsets: a write then a read each reaches the fake with exactly that offset (and value), in the order issued, nothing counted", ok && ntr == 2 * (nc + nd) && hal_aes_gcm_dma_reg_bad_count() == c0);
        ntr = 0; uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)i; uint8_t iv[12]; memset(iv, 3, 12);
        gcm_words(&d, AES_REG_KEY0, key, 8); gcm_words(&d, AES_REG_NONCE0, iv, 3);
        CHECK("indexed words: the key (8 words) goes to 0x00,0x04 .. 0x1C and the nonce (3 words) to 0x30,0x34,0x38, in order, first and last included",
              ntr == 11 && tr[0].off == 0x00 && tr[7].off == 0x1C && tr[8].off == 0x30 && tr[10].off == 0x38 && tr[3].off == 0x0C && hal_aes_gcm_dma_reg_bad_count() == c0);
    }

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
