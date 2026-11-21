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
uint32_t aes_gcm_sim_read(uint32_t off) { n_cr++; last_cr_off = off; return 0x11111111u; }
void aes_gcm_sim_write(uint32_t off, uint32_t v) { (void)v; n_cw++; last_cw_off = off; }
uint32_t aes_gcm_sim_dma_read(uint32_t off) { (void)off; n_dr++; return 0x22222222u; }
void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) { (void)v; n_dw++; last_dw_off = off; }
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

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
