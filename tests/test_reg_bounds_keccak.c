/**
 * test_reg_bounds_keccak.c - register-offset bounds check in the Keccak driver (hal/keccak/keccak_hw.c, #included). The Keccak core repeats its
 * register map every 0x20 bytes (the AXI DMA block is 0x60), so a bad offset would silently hit a real register (0x30 aliases CTRL 0x10:
 * a stray soft reset). Fake /dev/mem windows of plain memory pre-filled with sentinels make "the aliased register was touched" visible.
 * Refused offsets: read 0xFFFFFFFF, write dropped, one log line, counter. Valid offsets are unchanged.
 */
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "../hal/keccak/keccak_hw.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake /dev/mem for the Keccak driver ---- */
#define FAKE_FD 777
static volatile uint32_t *W_DMA, *W_IP;
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (path && strcmp(path, "/dev/mem") == 0) return FAKE_FD;
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
int close(int fd) { if (fd == FAKE_FD) return 0; return (int)syscall(SYS_close, fd); }
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        void *p = NULL; if (posix_memalign(&p, 4096, len) != 0) return MAP_FAILED;
        memset(p, 0, len);
        if ((unsigned long)off == PQ_BOARD_PYNQZ2.keccak_dma_base) W_DMA = p;
        if ((unsigned long)off == PQ_BOARD_PYNQZ2.keccak_ip_base) W_IP = p;
        return p;
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) { (void)addr; (void)len; return 0; }

static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) { fflush(stderr); dup2(cap_saved, 2); close(cap_saved); rewind(cap_f); size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f); return cap_txt; }
static int count_of(const char *h, const char *n) { int c = 0; for (const char *p = h; (p = strstr(p, n)); p += strlen(n)) c++; return c; }

int main(void) {
    printf("=== test_reg_bounds_keccak ===\n");
    const char *t;
    unsetenv("PQ_ID_CHECK");
    CHECK("windows are named constants: Keccak core 0x20, AXI DMA block 0x60", KECCAK_CORE_WINDOW == 0x20u && PQ_AXI_DMA_WINDOW == 0x60u);
    printf("\n[c] Keccak driver (core window 0x20, DMA block 0x60), fake windows pre-filled with sentinels\n");
    setenv("PQ_BOARD", "pynqz2", 1); pq_board_reset();
    setenv("KECCAK_TIMEOUT_MS", "20", 1); setenv("KECCAK_LOCKFILE", "/tmp/test_reg_bounds.lock", 1);
    setenv("KECCAK_PHYS_BASE", "0x10000000", 1); setenv("KECCAK_PHYS_SIZE", "0x10000", 1);
    CHECK("driver opens on the fake windows", keccak_hw_open() == KECCAK_OK && W_IP && W_DMA);
    for (unsigned i = 0; i < 0x40; i++) W_IP[i] = 0xA5000000u | i;           /* the core window and a few aliases beyond it */
    for (unsigned i = 0; i < 0x40; i++) W_DMA[i] = 0xB5000000u | i;
    keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0x1234);
    CHECK("valid offset: SCRATCH 0xC write and read back, nothing counted", keccak_hw_reg_read(1, KECCAK_REG_SCRATCH) == 0x1234 && W_IP[KECCAK_REG_SCRATCH >> 2] == 0x1234 && keccak_hw_reg_bad_count() == 0);
    cap_start();
    keccak_hw_reg_write(1, 0x30, 0xDEAD);            /* 0x30 would alias CTRL (0x10): a stray soft reset */
    keccak_hw_reg_write(1, KECCAK_CORE_WINDOW, 0xDEAD);
    keccak_hw_reg_write(1, 0x0D, 0xDEAD);            /* unaligned */
    uint32_t r1 = keccak_hw_reg_read(1, 0x38), r2 = keccak_hw_reg_read(1, 0x21), r3 = keccak_hw_reg_read(1, 0xFFFFFFF0u);
    t = cap_stop();
    CHECK("bad core offsets (0x30 = alias of CTRL, 0x20, unaligned 0x0D): writes never reach the window (sentinels intact, CTRL untouched)",
          W_IP[KECCAK_REG_CTRL >> 2] == (0xA5000000u | (KECCAK_REG_CTRL >> 2)) && W_IP[0x30 >> 2] == (0xA5000000u | (0x30 >> 2)) && W_IP[KECCAK_CORE_WINDOW >> 2] == (0xA5000000u | (KECCAK_CORE_WINDOW >> 2)) && W_IP[0x0D >> 2] == 0x1234 /* SCRATCH, as written above, not 0xDEAD */);
    CHECK("  ...reads return 0xFFFFFFFF; all 6 counted; the message is printed once", r1 == 0xFFFFFFFFu && r2 == 0xFFFFFFFFu && r3 == 0xFFFFFFFFu && keccak_hw_reg_bad_count() == 6 && count_of(t, "register offset") == 1 && strstr(t, "hal/keccak core"));
    unsigned long kb = keccak_hw_reg_bad_count();
    keccak_hw_reg_write(0, DMA_S2MM_LENGTH, 0x77);
    CHECK("valid DMA offset (S2MM_LENGTH 0x58) written", W_DMA[DMA_S2MM_LENGTH >> 2] == 0x77 && keccak_hw_reg_bad_count() == kb);
    cap_start(); keccak_hw_reg_write(0, PQ_AXI_DMA_WINDOW, 0xDEAD); keccak_hw_reg_write(0, 0x31, 0xDEAD); cap_stop();
    CHECK("DMA block: 0x60 and unaligned 0x31 refused (sentinels intact), counted", W_DMA[PQ_AXI_DMA_WINDOW >> 2] == (0xB5000000u | (PQ_AXI_DMA_WINDOW >> 2)) && W_DMA[0x31 >> 2] == (0xB5000000u | (0x31 >> 2)) && keccak_hw_reg_bad_count() == kb + 2);
    CHECK("the guard is per block: DMA window (0x60) does not widen the core window: offset 0x40 on the core is refused", (cap_start(), keccak_hw_reg_read(1, 0x40) == 0xFFFFFFFFu) && (cap_stop(), 1));
    printf("\n[d] each kind of bad access on its own: out-of-range / misaligned x read / write, core and DMA block\n");
    {
        struct { const char *what; int blk; int is_write; uint32_t off; } k[] = {
            { "core read, out of range (0x30)", 1, 0, 0x30 }, { "core write, out of range (0x30)", 1, 1, 0x30 },
            { "core read, misaligned (0x0D)", 1, 0, 0x0D },   { "core write, misaligned (0x0D)", 1, 1, 0x0D },
            { "DMA read, out of range (0x60)", 0, 0, 0x60 },  { "DMA write, out of range (0x60)", 0, 1, 0x60 },
            { "DMA read, misaligned (0x31)", 0, 0, 0x31 },    { "DMA write, misaligned (0x31)", 0, 1, 0x31 } };
        for (unsigned i = 0; i < 8; i++) {
            char lab[200]; unsigned long c0 = keccak_hw_reg_bad_count(); uint32_t rv = 0;
            volatile uint32_t *w = k[i].blk ? W_IP : W_DMA; uint32_t before[0x40]; for (unsigned j = 0; j < 0x40; j++) before[j] = w[j];
            cap_start();
            if (k[i].is_write) keccak_hw_reg_write(k[i].blk, k[i].off, 0xBEEF); else rv = keccak_hw_reg_read(k[i].blk, k[i].off);
            const char *m = cap_stop(); int same = 1; for (unsigned j = 0; j < 0x40; j++) if (w[j] != before[j]) same = 0;
            snprintf(lab, sizeof lab, "%s: the window is untouched, %scounter +1, no further message", k[i].what, k[i].is_write ? "" : "returns 0xFFFFFFFF, ");
            CHECK(lab, same && (k[i].is_write || rv == 0xFFFFFFFFu) && keccak_hw_reg_bad_count() == c0 + 1 && count_of(m, "register offset") == 0);
        }
    }

    printf("\n[e] every defined offset passes through unchanged (core: MODE .. VERSION; DMA block: all ten registers)\n");
    {
        uint32_t core[] = { KECCAK_REG_MODE, KECCAK_REG_OUT_LANES, KECCAK_REG_STATUS, KECCAK_REG_SCRATCH, KECCAK_REG_CTRL, KECCAK_REG_ID, KECCAK_REG_VERSION };
        uint32_t dmar[] = { DMA_MM2S_DMACR, DMA_MM2S_DMASR, DMA_MM2S_SA, DMA_MM2S_SA_MSB, DMA_MM2S_LENGTH, DMA_S2MM_DMACR, DMA_S2MM_DMASR, DMA_S2MM_DA, DMA_S2MM_DA_MSB, DMA_S2MM_LENGTH };
        unsigned long c0 = keccak_hw_reg_bad_count(); int ok = 1;
        for (unsigned i = 0; i < 7; i++) {
            uint32_t v = 0xC0DE0000u + i; keccak_hw_reg_write(1, core[i], v);
            if (W_IP[core[i] >> 2] != v || keccak_hw_reg_read(1, core[i]) != v) ok = 0;
            for (unsigned j = 0; j < 8; j++) if (j != core[i] / 4 && j < 8 && W_IP[j] == v) ok = 0;      /* landed nowhere else (no alias) */
        }
        CHECK("all 7 core offsets (incl. CTRL 0x10, ID 0x18, VERSION 0x1C): written to exactly that window word, read back, nowhere else", ok);
        ok = 1;
        for (unsigned i = 0; i < 10; i++) {
            uint32_t v = 0xD0DE0000u + i; keccak_hw_reg_write(0, dmar[i], v);
            if (W_DMA[dmar[i] >> 2] != v || keccak_hw_reg_read(0, dmar[i]) != v) ok = 0;
        }
        CHECK("all 10 DMA-block offsets (first MM2S_DMACR 0x00, last S2MM_LENGTH 0x58): written and read back at exactly that word", ok && keccak_hw_reg_bad_count() == c0);
    }
    keccak_hw_close();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
