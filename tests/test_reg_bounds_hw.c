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
uint32_t aes_gcm_sim_read(uint32_t off) { (void)off; n_r++; return 0x33333333u; }
void aes_gcm_sim_write(uint32_t off, uint32_t v) { (void)v; n_w++; last_w = off; }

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
    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
