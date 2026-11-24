/**
 * test_keccak_board.c - the REAL Keccak driver (hal_keccak/keccak_hw.c, no -DKECCAK_SIM) against fake hardware.
 *
 * open() of /dev/mem and mmap() are replaced (see below): the register windows and the DMA buffer are plain
 * memory, so nothing touches real hardware and no root is needed. What the driver wrote is read back from that
 * memory; "no hardware access" is proved by counting open("/dev/mem") and mmap() calls.
 *
 *   (a) KR260 default: the driver maps exactly the old addresses (KECCAK_*_DEFAULT == the board preset)
 *   (b) pynqz2 with no Keccak addresses: refused before /dev/mem is opened, never the KR260 addresses
 *   (c) *_MSB DMA registers: written on the 64-bit KR260 DMA, NOT written on a 32-bit DMA (pynqz2) - on all three
 *       code paths (FIFO drain, safe path, fast path); each MSB register holds a sentinel that only a write clears
 *   (d) env overrides (KECCAK_DMA_BASE / KECCAK_IP_BASE) are used; bad ones are refused with a message and no access
 *   (e) the DMA buffer name comes from the board config (KECCAK_UDMABUF overrides)
 *
 * The pynqz2 addresses used below (0x43C00000 / 0x43C10000) are ARBITRARY TEST VALUES for fake memory; they are not
 * the PYNQ-Z2's Keccak addresses (there are none yet).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include "keccak_hw.h"
#include "keccak_regs.h"
#include "board_config.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---------------------------------------------------------------- fake /dev/mem and mmap */
#define FAKE_FD 777
static int n_devmem_open, n_mmap;
static unsigned long mapped_off[16]; static size_t mapped_len[16]; static void *mapped_ptr[16]; static int n_mapped;
static unsigned long g_expect_ip;            /* offset of the keccak_0 window: its STATUS gets fake_status */
static uint32_t fake_status;

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (path && strcmp(path, "/dev/mem") == 0) { n_devmem_open++; return FAKE_FD; }
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
int close(int fd) { if (fd == FAKE_FD) return 0; return (int)syscall(SYS_close, fd); }

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        n_mmap++;
        void *p = NULL;
        if (posix_memalign(&p, 4096, len) != 0) return MAP_FAILED;
        memset(p, 0, len);
        if (n_mapped < 16) { mapped_off[n_mapped] = (unsigned long)off; mapped_len[n_mapped] = len; mapped_ptr[n_mapped++] = p; }
        if (len == KECCAK_MAP_SIZE) {
            volatile uint32_t *w = p;
            w[KECCAK_REG_STATUS >> 2] = ((unsigned long)off == g_expect_ip) ? fake_status : 0;   /* keccak_0 STATUS */
            w[DMA_MM2S_SA_MSB >> 2] = 0xDEADBEEFu;                /* sentinels: only a driver write clears them */
            w[DMA_S2MM_DA_MSB >> 2] = 0xDEADBEEFu;
        }
        return p;
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) {
    for (int i = 0; i < n_mapped; i++) if (mapped_ptr[i] == addr) return 0;     /* fake memory: leave it */
    return (int)syscall(SYS_munmap, addr, len);
}

static uint32_t reg(unsigned long phys_off, unsigned off) {
    for (int i = 0; i < n_mapped; i++)
        if (mapped_off[i] == phys_off && mapped_len[i] == KECCAK_MAP_SIZE) return ((volatile uint32_t *)mapped_ptr[i])[off >> 2];
    return 0xBAD0BAD0u;
}
static int mapped(unsigned long phys_off) { for (int i = 0; i < n_mapped; i++) if (mapped_off[i] == phys_off) return 1; return 0; }

/* ---------------------------------------------------------------- scenario helpers */
static void reset_world(const char *board) {
    keccak_hw_close();
    n_devmem_open = n_mmap = n_mapped = 0; fake_status = 0; g_expect_ip = 0;
    unsetenv("PQ_BOARD"); unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_UDMABUF");
    unsetenv("KECCAK_SAFE");
    if (board) setenv("PQ_BOARD", board, 1);
    pq_board_reset();
    setenv("KECCAK_TIMEOUT_MS", "20", 1);
    setenv("KECCAK_LOCKFILE", "/tmp/test_keccak_board.lock", 1);
    setenv("KECCAK_PHYS_BASE", "0x10000000", 1);       /* DMA buffer through the fake /dev/mem, below 2 GB */
    setenv("KECCAK_PHYS_SIZE", "0x10000", 1);
}

/* A board whose Keccak addresses are unset (0). No preset is like that any more (both combined presets carry all four
 * addresses), so the refusal path is tested with this test-only board, installed through the shared selection. */
static const pq_board_t UNSET_BOARD = { "unsetboard", 0x43C00000UL, 0x40400000UL, "udmabuf0", "udmabuf1", 32, 100, 0, 0, "aes_dma", "keccak_dma", 0, 0, NULL, NULL, 0, 0 };
static void reset_world_unset(void) { reset_world(NULL); atomic_store(&pq_board_selected, &UNSET_BOARD); }

#define TD 0x43C00000UL          /* arbitrary fake bases for a 32-bit-DMA board (test values only) */
#define TI 0x43C10000UL
#define SENT 0xDEADBEEFu

/* Run one job through the three paths and report which MSB registers the driver wrote. */
typedef struct { int open_rc; int drain_s2mm_msb; int safe_both_msb; int fast_both_msb; } msb_t;
static msb_t run_msb(const char *board, unsigned long dma, unsigned long ip) {
    msb_t r = {0};
    uint8_t in[8] = { 'a', 'b', 'c' }, out[64];

    /* (1) FIFO drain: STATUS says "not empty, 1 lane" so the driver drains it through S2MM before the job */
    reset_world(board); g_expect_ip = ip; fake_status = KECCAK_ST_NOT_EMPTY | (1u << 16);
    if (dma) { char b[32]; snprintf(b, sizeof b, "%#lx", dma); setenv("KECCAK_DMA_BASE", b, 1); snprintf(b, sizeof b, "%#lx", ip); setenv("KECCAK_IP_BASE", b, 1); }
    r.open_rc = keccak_hw_open();
    (void)keccak_hw_start(KECCAK_MODE_SHA3_256, in, 3, 4);                 /* drains, then E_STALE: the fake never completes */
    unsigned long d = dma ? dma : PQ_BOARD_KR260.keccak_dma_base;
    r.drain_s2mm_msb = reg(d, DMA_S2MM_DA_MSB) != SENT;
    keccak_hw_close();

    /* (2) safe path (KECCAK_SAFE=1): keccak_hw_run writes both MSB registers, then times out */
    reset_world(board); g_expect_ip = ip;
    if (dma) { char b[32]; snprintf(b, sizeof b, "%#lx", dma); setenv("KECCAK_DMA_BASE", b, 1); snprintf(b, sizeof b, "%#lx", ip); setenv("KECCAK_IP_BASE", b, 1); }
    setenv("KECCAK_SAFE", "1", 1);
    keccak_hw_open();
    (void)keccak_hw_run(KECCAK_MODE_SHA3_256, in, 3, out, 4);
    r.safe_both_msb = reg(d, DMA_S2MM_DA_MSB) != SENT && reg(d, DMA_MM2S_SA_MSB) != SENT;
    keccak_hw_close();

    /* (3) fast path: start_core writes both once after a reset */
    reset_world(board); g_expect_ip = ip;
    if (dma) { char b[32]; snprintf(b, sizeof b, "%#lx", dma); setenv("KECCAK_DMA_BASE", b, 1); snprintf(b, sizeof b, "%#lx", ip); setenv("KECCAK_IP_BASE", b, 1); }
    keccak_hw_open();
    int rc = keccak_hw_start(KECCAK_MODE_SHA3_256, in, 3, 4);
    (void)rc;
    r.fast_both_msb = reg(d, DMA_S2MM_DA_MSB) != SENT && reg(d, DMA_MM2S_SA_MSB) != SENT;
    (void)keccak_hw_finish(out);
    keccak_hw_close();
    return r;
}

int main(void) {
    printf("=== test_keccak_board ===\n");

    printf("\n[a] KR260 default: the old addresses, 64-bit DMA\n");
    CHECK("KR260 preset == keccak_regs.h KECCAK_*_BASE_DEFAULT",
          PQ_BOARD_KR260.keccak_dma_base == KECCAK_DMA_BASE_DEFAULT && PQ_BOARD_KR260.keccak_ip_base == KECCAK_IP_BASE_DEFAULT);
    CHECK("KR260 Keccak buffer is udmabuf0 (the old default)", strcmp(PQ_BOARD_KR260.keccak_udmabuf, "udmabuf0") == 0);
    reset_world(NULL); g_expect_ip = KECCAK_IP_BASE_DEFAULT;
    int rc = keccak_hw_open();
    CHECK("open succeeds with PQ_BOARD unset (fake /dev/mem + fake buffer)", rc == KECCAK_OK);
    CHECK("  /dev/mem opened once", n_devmem_open == 1);
    CHECK("  DMA window mapped at 0xA0000000", mapped(0xA0000000UL));
    CHECK("  IP window mapped at 0xA0010000", mapped(0xA0010000UL));
    {   /* the open writes NO register (another process may hold the engine); the DMA reset is done under the engine's lock: by the first job,
         * or here by keccak_hw_dma_reset(), which takes the lock first */
        keccak_counts_t kc; keccak_hw_counts_get(&kc);
        CHECK("  open wrote no register (no DMA reset before the engine's lock is held)",
              kc.reg_wr == 0 && !(reg(0xA0000000UL, DMA_MM2S_DMACR) & DMACR_RESET) && !(reg(0xA0000000UL, DMA_S2MM_DMACR) & DMACR_RESET));
        keccak_hw_dma_reset();
        CHECK("  keccak_hw_dma_reset() under the lock: RESET bit written in MM2S and S2MM control",
              (reg(0xA0000000UL, DMA_MM2S_DMACR) & DMACR_RESET) && (reg(0xA0000000UL, DMA_S2MM_DMACR) & DMACR_RESET));
    }
    keccak_hw_close();
    reset_world("kr260");
    CHECK("PQ_BOARD=kr260 gives the same open", keccak_hw_open() == KECCAK_OK && mapped(0xA0000000UL) && mapped(0xA0010000UL));
    keccak_hw_close();

    printf("\n[a2] the combined presets open the Keccak hardware at their own preset addresses\n");
    reset_world("pynqz2"); g_expect_ip = 0x43C10000UL;
    CHECK("PQ_BOARD=pynqz2: open maps DMA 0x40410000 and IP 0x43C10000, nothing at the KR260 addresses",
          keccak_hw_open() == KECCAK_OK && mapped(0x40410000UL) && mapped(0x43C10000UL) && !mapped(0xA0000000UL) && !mapped(0xA0010000UL));
    keccak_hw_close();
    reset_world("kr260_combined"); g_expect_ip = 0xA0030000UL;
    CHECK("PQ_BOARD=kr260_combined: open maps DMA 0xA0020000 and IP 0xA0030000 (not the single-design 0xA0000000/0xA0010000)",
          keccak_hw_open() == KECCAK_OK && mapped(0xA0020000UL) && mapped(0xA0030000UL) && !mapped(0xA0000000UL) && !mapped(0xA0010000UL));
    keccak_hw_close();

    printf("\n[b] a board without Keccak addresses (test-only board): refused, no hardware access, no KR260 fallback\n");
    reset_world_unset();
    rc = keccak_hw_open();
    CHECK("open fails (KECCAK_E_NODEV)", rc == KECCAK_E_NODEV);
    CHECK("  message: \"no Keccak addresses for unsetboard\"", strstr(keccak_hw_last_error(), "no Keccak addresses for unsetboard") != NULL);
    CHECK("  one line", strchr(keccak_hw_last_error(), '\n') == NULL);
    CHECK("  /dev/mem never opened, nothing mapped", n_devmem_open == 0 && n_mmap == 0);
    CHECK("  the KR260 addresses were never mapped", !mapped(0xA0000000UL) && !mapped(0xA0010000UL));
    CHECK("  start/run report no device, still no access", keccak_hw_start(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, 4) == KECCAK_E_NODEV && n_mmap == 0);
    CHECK("  not open afterwards", keccak_hw_is_open() == 0);
    reset_world("zybo");
    CHECK("unknown PQ_BOARD: refused too (message names the board variable)", keccak_hw_open() == KECCAK_E_NODEV && strstr(keccak_hw_last_error(), "PQ_BOARD") && n_devmem_open == 0 && n_mmap == 0);
    reset_world_unset(); setenv("KECCAK_DMA_BASE", "0x43C00000", 1);
    CHECK("unset board with only KECCAK_DMA_BASE: refused", keccak_hw_open() == KECCAK_E_NODEV && n_devmem_open == 0 && n_mmap == 0);

    printf("\n[c] *_MSB writes: 64-bit KR260 yes, 32-bit DMA no (sentinels in the MSB registers)\n");
    msb_t k = run_msb("kr260", 0, KECCAK_IP_BASE_DEFAULT);
    CHECK("kr260 open ok", k.open_rc == KECCAK_OK);
    CHECK("kr260: FIFO drain writes S2MM_DA_MSB", k.drain_s2mm_msb);
    CHECK("kr260: safe path writes S2MM_DA_MSB and MM2S_SA_MSB", k.safe_both_msb);
    CHECK("kr260: fast path writes S2MM_DA_MSB and MM2S_SA_MSB", k.fast_both_msb);
    msb_t p = run_msb("pynqz2", TD, TI);
    CHECK("pynqz2 (32-bit DMA, fake bases) open ok", p.open_rc == KECCAK_OK);
    CHECK("pynqz2: FIFO drain writes NO MSB register", !p.drain_s2mm_msb);
    CHECK("pynqz2: safe path writes NO MSB register", !p.safe_both_msb);
    CHECK("pynqz2: fast path writes NO MSB register", !p.fast_both_msb);

    printf("\n[d] env overrides\n");
    reset_world("kr260"); setenv("KECCAK_DMA_BASE", "0x44000000", 1); setenv("KECCAK_IP_BASE", "0x44010000", 1);
    CHECK("valid overrides are used (kr260)", keccak_hw_open() == KECCAK_OK && mapped(0x44000000UL) && mapped(0x44010000UL) && !mapped(0xA0000000UL));
    keccak_hw_close();
    reset_world("pynqz2"); setenv("KECCAK_DMA_BASE", "0x43C00000", 1); setenv("KECCAK_IP_BASE", "0x43C10000", 1);
    CHECK("both overrides make an unset board usable (pynqz2, fake)", keccak_hw_open() == KECCAK_OK && mapped(TD) && mapped(TI) && !mapped(0xA0000000UL));
    keccak_hw_close();
    static const char *bad[] = { "garbage", "0", "0x43C00123", "-4096", "0x" };
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        char lbl[120]; snprintf(lbl, sizeof lbl, "bad KECCAK_DMA_BASE=\"%s\": refused, message, no access", bad[i]);
        reset_world("kr260"); setenv("KECCAK_DMA_BASE", bad[i], 1);
        CHECK(lbl, keccak_hw_open() == KECCAK_E_NODEV && strstr(keccak_hw_last_error(), "KECCAK_DMA_BASE") && n_devmem_open == 0 && n_mmap == 0);
    }
    reset_world("kr260"); setenv("KECCAK_IP_BASE", "nonsense", 1);
    CHECK("bad KECCAK_IP_BASE: refused, no access", keccak_hw_open() == KECCAK_E_NODEV && strstr(keccak_hw_last_error(), "KECCAK_IP_BASE") && n_mmap == 0);
    reset_world("kr260"); setenv("KECCAK_DMA_BASE", "0xA0000000", 1); setenv("KECCAK_IP_BASE", "0xA0008000", 1);
    CHECK("overlapping windows: refused, no access", keccak_hw_open() == KECCAK_E_NODEV && strstr(keccak_hw_last_error(), "overlap") && n_mmap == 0);

    printf("\n[e] DMA buffer name from the board config\n");
    reset_world("kr260"); unsetenv("KECCAK_PHYS_BASE"); unsetenv("KECCAK_PHYS_SIZE");
    keccak_hw_open();          /* no such u-dma-buf on this PC: the error names the device it looked for */
    CHECK("kr260 looks for udmabuf0", strstr(keccak_hw_last_error(), "u-dma-buf/udmabuf0") != NULL);
    keccak_hw_close();
    reset_world("pynqz2"); unsetenv("KECCAK_PHYS_BASE"); unsetenv("KECCAK_PHYS_SIZE");
    setenv("KECCAK_DMA_BASE", "0x43C00000", 1); setenv("KECCAK_IP_BASE", "0x43C10000", 1);
    keccak_hw_open();
    CHECK("pynqz2 looks for udmabuf1 (the board config's keccak_udmabuf)", strstr(keccak_hw_last_error(), "u-dma-buf/udmabuf1") != NULL);
    keccak_hw_close();
    setenv("KECCAK_UDMABUF", "udmabuf9", 1);
    keccak_hw_open();
    CHECK("KECCAK_UDMABUF overrides the board's name", strstr(keccak_hw_last_error(), "u-dma-buf/udmabuf9") != NULL);
    keccak_hw_close();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
