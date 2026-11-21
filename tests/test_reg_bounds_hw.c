/**
 * test_reg_bounds_hw.c - register-offset bounds check in the AES AXI-Lite driver (aes_gcm_hw.c, #included, simulation). Same rule as
 * test_reg_bounds.c: the AES core's register map repeats every 0x80 bytes, so an offset that is not word aligned or not below
 * AES_CORE_WINDOW is refused (read 0xFFFFFFFF, write dropped, one log line, counter). Valid offsets are unchanged.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define AES_GCM_HW_SIM 1
#include "../hal/aes_gcm_hw.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)
static unsigned n_r, n_w; static uint32_t last_w;
static struct { char k; uint32_t off, val; } tr[256]; static unsigned ntr;      /* every access that reaches the fake, in order */
static void tlog(char k, uint32_t off, uint32_t v) { if (ntr < 256) { tr[ntr].k = k; tr[ntr].off = off; tr[ntr].val = v; ntr++; } }
uint32_t aes_gcm_sim_read(uint32_t off) { n_r++; tlog('r', off, 0); return 0x33333333u; }
void aes_gcm_sim_write(uint32_t off, uint32_t v) { n_w++; last_w = off; tlog('w', off, v); }
static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) { fflush(stderr); dup2(cap_saved, 2); close(cap_saved); rewind(cap_f); size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f); return cap_txt; }
static int count_of(const char *h, const char *n) { int c = 0; for (const char *p = h; (p = strstr(p, n)); p += strlen(n)) c++; return c; }

int main(void) {
    printf("=== test_reg_bounds_hw ===\n");
    hw_dev_t dev; memset((void *)&dev, 0, sizeof dev);
    CHECK("window constant 0x80; BLKCFG 0x68 is inside it (static assert in the driver)", AES_CORE_WINDOW == 0x80u && PQ_REG_OFFSET_OK(AES_REG_BLKCFG, AES_CORE_WINDOW));
    wr(&dev, AES_REG_BLKCFG, 1); wr(&dev, AES_REG_ID, 1); uint32_t a = rd(&dev, AES_REG_STATUS), b = rd(&dev, AES_REG_VERSION);
    CHECK("valid offsets reach the hardware, nothing counted", n_w == 2 && n_r == 2 && a == 0x33333333u && b == 0x33333333u && last_w == AES_REG_ID && hal_aes_gcm_hw_reg_bad_count() == 0);
    n_r = n_w = 0;
    uint32_t bad[] = { 0x80, 0x90, 0x1C0, 0x45, 0xFFFFFFF0u };
    int all_ff = 1;
    for (unsigned i = 0; i < 5; i++) { wr(&dev, bad[i], 1); if (rd(&dev, bad[i]) != 0xFFFFFFFFu) all_ff = 0; }
    CHECK("bad offsets (0x80, 0x90 = alias of 0x10, 0x1C0, unaligned 0x45, huge): reads 0xFFFFFFFF, nothing reaches the hardware, 10 counted", all_ff && n_w == 0 && n_r == 0 && hal_aes_gcm_hw_reg_bad_count() == 10);
    printf("\n[b] each kind of bad access on its own, message once\n");
    {
        struct { const char *what; int is_write; uint32_t off; } k[] = {
            { "read, out of range (0x90)", 0, 0x90 }, { "write, out of range (0x90)", 1, 0x90 }, { "read, misaligned (0x45)", 0, 0x45 }, { "write, misaligned (0x45)", 1, 0x45 } };
        /* the guard has already logged its one line in the loop above: a fresh process-level count is not possible, so check the line count over the whole run */
        for (unsigned i = 0; i < 4; i++) {
            char lab[160]; unsigned long c0 = hal_aes_gcm_hw_reg_bad_count(); unsigned t0 = ntr; uint32_t rv = 0;
            cap_start(); if (k[i].is_write) wr(&dev, k[i].off, 0xBEEF); else rv = rd(&dev, k[i].off); const char *m = cap_stop();
            snprintf(lab, sizeof lab, "%s: no access reaches the fake, %scounter +1, no further message", k[i].what, k[i].is_write ? "" : "returns 0xFFFFFFFF, ");
            CHECK(lab, ntr == t0 && (k[i].is_write || rv == 0xFFFFFFFFu) && hal_aes_gcm_hw_reg_bad_count() == c0 + 1 && count_of(m, "register offset") == 0);
        }
    }
    printf("\n[c] the message is logged once per process (fresh guard)\n");
    {
        pq_regguard_t fresh = PQ_REGGUARD_INIT("aes_gcm_hw core", AES_CORE_WINDOW);
        cap_start(); for (int i = 0; i < 5; i++) { pq_regguard_ok(&fresh, 0x90); pq_regguard_ok(&fresh, 0x45); } const char *m = cap_stop();
        CHECK("10 bad offsets through a fresh guard: exactly one line (offset, window, driver), counter 10", count_of(m, "register offset") == 1 && pq_regguard_count(&fresh) == 10 && strstr(m, "aes_gcm_hw core") && strstr(m, "0x80"));
    }

    printf("\n[d] every defined offset passes through unchanged, in order (first and last key, nonce, result and tag word included)\n");
    {
        uint32_t core[] = { AES_REG_KEY0, AES_REG_KEY1, AES_REG_KEY2, AES_REG_KEY3, AES_REG_KEY4, AES_REG_KEY5, AES_REG_KEY6, AES_REG_KEY7,
                            AES_REG_BLOCK0, AES_REG_BLOCK1, AES_REG_BLOCK2, AES_REG_BLOCK3, AES_REG_NONCE0, AES_REG_NONCE1, AES_REG_NONCE2, AES_REG_NONCE3,
                            AES_REG_CTRL, AES_REG_STATUS, AES_REG_TAG0, AES_REG_TAG1, AES_REG_TAG2, AES_REG_TAG3, AES_REG_ID, AES_REG_VERSION, AES_REG_BLKCFG };
        unsigned n = sizeof core / sizeof *core, ok = 1; unsigned long c0 = hal_aes_gcm_hw_reg_bad_count(); ntr = 0;
        for (unsigned i = 0; i < n; i++) { wr(&dev, core[i], 0xC0DE0000u + i); (void)rd(&dev, core[i]); }
        for (unsigned i = 0; i < n; i++) if (tr[2 * i].k != 'w' || tr[2 * i].off != core[i] || tr[2 * i].val != 0xC0DE0000u + i || tr[2 * i + 1].k != 'r' || tr[2 * i + 1].off != core[i]) ok = 0;
        CHECK("all 25 defined core offsets: a write then a read each reaches the fake with exactly that offset (and value), in order, nothing counted", ok && ntr == 2 * n && hal_aes_gcm_hw_reg_bad_count() == c0);
        ntr = 0; uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
        for (unsigned i = 0; i < 8; i++) wr(&dev, AES_REG_KEY0 + 4u * i, 1);
        for (unsigned i = 0; i < 4; i++) { (void)rd(&dev, AES_REG_BLOCK0 + 4u * i); (void)rd(&dev, AES_REG_TAG0 + 4u * i); }
        CHECK("indexed words built as base + 4*i: key 0x00 .. 0x1C, result words 0x20 .. 0x2C, tag words 0x48 .. 0x54 all reach the fake", ntr == 16 && tr[0].off == 0x00 && tr[7].off == 0x1C && tr[8].off == 0x20 && tr[14].off == 0x2C && tr[15].off == 0x54 && hal_aes_gcm_hw_reg_bad_count() == c0);
        (void)key;
    }

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
