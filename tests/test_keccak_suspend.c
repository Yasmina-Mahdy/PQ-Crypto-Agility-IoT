/**
 * test_keccak_suspend.c - hal_keccak_hw_suspend / hal_keccak_hw_resume / maybe_reenable never unmap the Keccak
 * registers under a job in flight. The REAL driver (hal_keccak/keccak_hw.c, no -DKECCAK_SIM) runs against a fake
 * register window: open("/dev/mem") and mmap/munmap are replaced here, the "registers" are plain memory, munmap calls
 * are counted. hal_keccak.c is #included so the test can read and set its static state (g_suspended, g_hw_ok ...).
 *
 *   (a) async job in flight: suspend refuses (KECCAK_E_BUSY), nothing is unmapped, keccak_hw_finish still completes
 *   (b) job finished: suspend unmaps (3 munmap calls) and reports KECCAK_OK
 *   (c) the same busy case for hal_keccak_hw_resume and maybe_reenable: nothing unmapped, job completes
 *   (d) a refused suspend leaves g_suspended, g_hw_ok and the backend as they were
 * The suspend wait is shortened with KECCAK_SUSPEND_WAIT_MS so the test takes milliseconds, not a second.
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
#include "board_config.h"
#include "../hal_keccak/hal_keccak.c"          /* static state visible to the test; keccak_hw.c / keccak_sw.c are linked */

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake /dev/mem ---- */
#define FAKE_FD 777
static int n_devmem_open, n_mmap, n_munmap;
static unsigned long mapped_off[16]; static size_t mapped_len[16]; static void *mapped_ptr[16]; static int n_mapped;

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
        return p;
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) {
    for (int i = 0; i < n_mapped; i++) if (mapped_ptr[i] == addr) { n_munmap++; return 0; }    /* fake memory: count, keep */
    return (int)syscall(SYS_munmap, addr, len);
}
static void set_reg(unsigned long phys, unsigned off, uint32_t v) {
    for (int i = n_mapped - 1; i >= 0; i--)
        if (mapped_off[i] == phys && mapped_len[i] == KECCAK_MAP_SIZE) { ((volatile uint32_t *)mapped_ptr[i])[off >> 2] = v; return; }
}

static void world(void) {
    keccak_hw_close();
    n_devmem_open = n_mmap = n_munmap = n_mapped = 0;
    setenv("KECCAK_TIMEOUT_MS", "20", 1);
    setenv("KECCAK_LOCKFILE", "/tmp/test_keccak_suspend.lock", 1);
    setenv("KECCAK_PHYS_BASE", "0x10000000", 1);
    setenv("KECCAK_PHYS_SIZE", "0x10000", 1);
    setenv("KECCAK_SUSPEND_WAIT_MS", "30", 1);
    unsetenv("PQ_BOARD"); unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_SAFE");
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);       /* no loader: fpga_state_is() == -1 */
    pq_board_reset();
}
static int start_job(void) { static const uint8_t m[3] = { 'a', 'b', 'c' }; return keccak_hw_start(KECCAK_MODE_SHA3_256, m, 3, 4); }
static int finish_job(void) {
    uint8_t out[64];
    set_reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR, DMASR_IOC_IRQ);     /* the fake DMA reports completion */
    set_reg(KECCAK_IP_BASE_DEFAULT, KECCAK_REG_STATUS, 0);               /* the driver's write-1-to-clear landed as a 1 in plain memory */
    return keccak_hw_finish(out);
}

int main(void) {
    printf("=== test_keccak_suspend ===\n");

    printf("\n[a] suspend with a job in flight: refused, mapping intact, the job completes\n");
    world();
    g_want_hw = 1; ST(g_hw_ok, 1); ST(g_suspended, 0); ST(g_backend, KECCAK_BACKEND_HW);
    CHECK("driver open on the fake window", keccak_hw_open() == KECCAK_OK && n_mmap == 3);
    CHECK("async job started (busy)", start_job() == KECCAK_OK && keccak_hw_busy() == 1);
    int rc = hal_keccak_hw_suspend();
    CHECK("suspend returns KECCAK_E_BUSY", rc == KECCAK_E_BUSY);
    CHECK("  nothing was unmapped", n_munmap == 0);
    CHECK("  the driver is still open and still busy", keccak_hw_is_open() == 1 && keccak_hw_busy() == 1);
    CHECK("  keccak_hw_close_if_idle refuses too", keccak_hw_close_if_idle() == KECCAK_E_BUSY && n_munmap == 0);
    CHECK("  keccak_hw_finish still completes the job", finish_job() == KECCAK_OK);
    CHECK("  ...and the driver is still open afterwards", keccak_hw_is_open() == 1 && n_munmap == 0);

    printf("\n[d] the refusal leaves the state as it was\n");
    world();
    g_want_hw = 1; ST(g_hw_ok, 1); ST(g_suspended, 0); ST(g_backend, KECCAK_BACKEND_HW);
    keccak_hw_open(); start_job();
    CHECK("suspend refused", hal_keccak_hw_suspend() == KECCAK_E_BUSY);
    CHECK("  g_suspended still 0, g_hw_ok still 1, backend still HW", LD(g_suspended) == 0 && HW_OK() == 1 && LD(g_backend) == KECCAK_BACKEND_HW);
    finish_job();
    world();
    g_want_hw = 1; ST(g_hw_ok, 0); ST(g_suspended, 1); ST(g_backend, KECCAK_BACKEND_SW);
    keccak_hw_open(); start_job();
    CHECK("refused again from an already-suspended state", hal_keccak_hw_suspend() == KECCAK_E_BUSY);
    CHECK("  g_suspended still 1, g_hw_ok still 0, backend still SW", LD(g_suspended) == 1 && HW_OK() == 0 && LD(g_backend) == KECCAK_BACKEND_SW);
    finish_job();

    printf("\n[b] idle engine: suspend unmaps\n");
    world();
    g_want_hw = 1; ST(g_hw_ok, 1); ST(g_suspended, 0); ST(g_backend, KECCAK_BACKEND_HW);
    keccak_hw_open(); start_job(); finish_job();
    CHECK("no job in flight", keccak_hw_busy() == 0 && keccak_hw_is_open() == 1);
    CHECK("suspend returns KECCAK_OK", hal_keccak_hw_suspend() == KECCAK_OK);
    CHECK("  DMA, IP and buffer windows unmapped (3 munmap calls)", n_munmap == 3);
    CHECK("  driver closed; suspended, hardware off, backend SW", keccak_hw_is_open() == 0 && LD(g_suspended) == 1 && HW_OK() == 0 && LD(g_backend) == KECCAK_BACKEND_SW);
    CHECK("  suspending an already closed driver is fine", hal_keccak_hw_suspend() == KECCAK_OK && n_munmap == 3);

    printf("\n[c] resume and maybe_reenable with a job in flight\n");
    world();
    g_want_hw = 1; ST(g_hw_ok, 0); ST(g_suspended, 1); ST(g_backend, KECCAK_BACKEND_SW);
    keccak_hw_open(); start_job();
    CHECK("resume returns KECCAK_E_BUSY", hal_keccak_hw_resume() == KECCAK_E_BUSY);
    CHECK("  nothing unmapped, driver open and busy", n_munmap == 0 && keccak_hw_is_open() == 1 && keccak_hw_busy() == 1);
    CHECK("  state unchanged (still suspended, hardware off)", LD(g_suspended) == 1 && HW_OK() == 0);
    CHECK("  the job completes", finish_job() == KECCAK_OK);

    world();
    g_want_hw = 1; g_retry_s = 1; ST(g_hw_ok, 0); ST(g_suspended, 0); ST(g_last_probe, 0);
    keccak_hw_open(); start_job();
    maybe_reenable();
    CHECK("maybe_reenable with a job in flight: nothing unmapped, driver open", n_munmap == 0 && keccak_hw_is_open() == 1 && keccak_hw_busy() == 1);
    CHECK("  hardware still off, the probe time was taken (asks again after the retry interval)", HW_OK() == 0 && LD(g_last_probe) != 0);
    CHECK("  the job completes", finish_job() == KECCAK_OK);
    ST(g_last_probe, 0);
    maybe_reenable();                                  /* idle now: it closes and re-probes (the fake fails the self-test) */
    CHECK("maybe_reenable when idle does close and re-probe", n_munmap >= 3);

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
