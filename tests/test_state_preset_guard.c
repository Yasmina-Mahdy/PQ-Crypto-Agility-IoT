/*
 * test_state_preset_guard.c - state file "combined" on a NON-combined board preset: neither HAL touches the hardware.
 *
 * A combined bitstream puts the AES core and AES DMA at 0xA000_0000 / 0xA001_0000 on the KR260, which are the
 * addresses the single-design kr260 preset gives the KECCAK design. With the state file saying "combined" and
 * PQ_BOARD=kr260 (or unset, which means kr260), the Keccak HAL's start-up self-test would program the AES DMA's
 * DMACR. The shared gate (fpga_state_is() in hal/fpga_state.h) must answer "not loaded" for AES and Keccak there,
 * with one log line naming PQ_BOARD, before either HAL opens /dev/mem.
 *
 * The REAL drivers are linked (hal.c, aes_gcm_hw.c, aes_gcm_dma.c, hal_keccak.c, keccak_hw.c). open() of /dev/mem,
 * /dev/udmabuf* and /dev/uio* is counted and refused (EACCES), and every file-backed mmap() is counted, so "no hardware
 * access" is a count of zero. Each case runs in its own child process (fresh HAL state); its stderr goes to a file
 * that the parent reads.
 *
 *   (a) combined + PQ_BOARD=kr260, in the gateway's start-up order: Keccak init at start-up (oqs_sha3_hw_install),
 *       then the gateway's FPGA plan (keeps its own mismatch message), then the AES probe, records on BACKEND_HW and
 *       a SHA3-256: all served in software, correct results, zero /dev/mem opens and zero mmaps, one gate line
 *   (b) combined + PQ_BOARD unset (= kr260): the same
 *   (c) combined + unknown PQ_BOARD: the same (no preset at all)
 *   (d) combined + PQ_BOARD=kr260, a BACKEND_HW record with NO probe first: software, no hardware access
 *   (e) combined + kr260_combined / pynqz2: the gate lets both HALs through as before (they try /dev/mem), the plan
 *       says "both on the hardware", and AES attaches with stand-in backends
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"
#include "fpga_state.h"
#include "fpga_setup.h"
#include "board_config.h"
#include "hal_keccak.h"
#include "keccak_regs.h"

/* ---------------------------------------------------------------- counted, refused hardware access */
static int n_dev_open, n_mmap;

static int is_hw_path(const char *p) {
    return p && (strcmp(p, "/dev/mem") == 0 || strncmp(p, "/dev/udmabuf", 12) == 0 || strncmp(p, "/dev/uio", 8) == 0);
}
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (is_hw_path(path)) { n_dev_open++; errno = EACCES; return -1; }
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
/* No separate open64/mmap64: with -D_FILE_OFFSET_BITS=64 the headers already give these two definitions the 64-bit
 * symbol names, and the HAL sources are compiled with the same flags, so their calls land here either way. */
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd >= 0 && !(flags & MAP_ANONYMOUS)) { n_mmap++; errno = EACCES; return MAP_FAILED; }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}

/* ---------------------------------------------------------------- checks (in the child) */
static int fails;
#define CHECK(c, ...) do { if (c) { printf("  ok:   "); } else { printf("  FAIL: "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static int sw_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ return hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol); }
static int sw_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_init_ok(void) { return CRYPTO_OK; }

static const char SHA3_ABC[] = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

static int sha3_abc_ok(void) {
    uint8_t d[32]; char hex[65];
    if (hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, d, 32) != 0) return 0;
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", d[i]);
    return strcmp(hex, SHA3_ABC) == 0;
}

/* One BACKEND_HW record each way; it must round-trip and equal the software result. */
static int records_ok(void) {
    session_ctx_t h, s, d;
    memset(&h, 0, sizeof h);
    for (int k = 0; k < 32; k++) h.aes_key_enc[k] = h.aes_key_dec[k] = (uint8_t)(k * 7 + 1);
    for (int k = 0; k < 12; k++) h.iv_seed_enc[k] = h.iv_seed_dec[k] = (uint8_t)(0x30 + k);
    s = h; d = h;
    h.backend = BACKEND_HW; s.backend = BACKEND_SW; d.backend = BACKEND_HW;
    uint8_t pt[300], ct[316], ref[316], out[300]; size_t cl = 0, rl = 0, ol = 0;
    for (int k = 0; k < 300; k++) pt[k] = (uint8_t)k;
    if (hal_aes_gcm_encrypt(&h, pt, sizeof pt, NULL, 0, ct, &cl) != CRYPTO_OK) return 0;
    if (hal_aes_gcm_encrypt(&s, pt, sizeof pt, NULL, 0, ref, &rl) != CRYPTO_OK) return 0;
    if (cl != rl || memcmp(ct, ref, cl)) return 0;
    if (hal_aes_gcm_decrypt(&d, ct, cl, NULL, 0, out, &ol) != CRYPTO_OK) return 0;
    return ol == sizeof pt && !memcmp(out, pt, ol);
}

/* The gateway's order: Keccak at start-up, then its FPGA plan, then the AES set-up (--aes-hw), then traffic. */
static void case_mismatch_gateway_order(void) {
    keccak_backend_t kb = hal_keccak_init(KECCAK_BACKEND_AUTO);             /* main(): oqs_sha3_hw_install */
    CHECK(kb == KECCAK_BACKEND_SW, "Keccak start-up: software backend (got %d)", (int)kb);
    CHECK(n_dev_open == 0 && n_mmap == 0, "  ...Keccak start-up touched no hardware (/dev opens %d, mmaps %d)", n_dev_open, n_mmap);

    fpga_setup_in_t in = { fpga_state_is("aes"), fpga_state_is("keccak"), fpga_state_is_combined(), pq_board_get(), 0, 1, NULL };
    CHECK(in.st_aes == 0 && in.st_kec == 0 && in.st_comb == 1, "gate: aes %d, keccak %d (both 0 = not loaded), file still reads combined (%d)", in.st_aes, in.st_kec, in.st_comb);
    fpga_setup_plan_t pl; fpga_setup_plan(&in, &pl);
    CHECK(pl.mismatch && !pl.combined && strstr(pl.msg, "not a combined one") && strstr(pl.msg, "SOFTWARE"),
          "gateway plan: board mismatch with its own message (\"%.60s...\")", pl.msg);

    CHECK(hal_aes_gcm_hw_probe() == CRYPTO_ERR_BACKEND && !hal_aes_gcm_hw_attached(), "AES probe refused, not attached");
    CHECK(records_ok(), "BACKEND_HW records: served in software, round trip equals the software backend");
    CHECK(sha3_abc_ok(), "SHA3-256(\"abc\") correct (software)");
    CHECK(n_dev_open == 0 && n_mmap == 0, "no hardware access at all: /dev opens %d, mmaps %d", n_dev_open, n_mmap);
}

static void case_mismatch_record_no_probe(void) {
    CHECK(records_ok(), "BACKEND_HW record with no probe first: served in software, correct");
    CHECK(n_dev_open == 0 && n_mmap == 0, "  ...no hardware access: /dev opens %d, mmaps %d", n_dev_open, n_mmap);
    CHECK(!hal_aes_gcm_hw_attached(), "  ...and AES reports not attached afterwards");
}

static void case_combined_preset(const char *board) {
    CHECK(fpga_state_is("aes") == 1 && fpga_state_is("keccak") == 1, "%s: gate says both designs loaded (as before)", board);
    fpga_setup_in_t in = { fpga_state_is("aes"), fpga_state_is("keccak"), fpga_state_is_combined(), pq_board_get(), 0, 1, NULL };
    fpga_setup_plan_t pl; fpga_setup_plan(&in, &pl);
    CHECK(pl.combined && !pl.mismatch && strstr(pl.msg, "both on the hardware"), "  ...gateway plan: \"%.70s\"", pl.msg);
    hal_keccak_init(KECCAK_BACKEND_AUTO);
    int k_open = n_dev_open;
    CHECK(k_open > 0, "  ...Keccak HAL tries its hardware as before (/dev opens %d; refused here, so software)", k_open);
    hal_aes_gcm_hw_probe();
    CHECK(n_dev_open > k_open, "  ...AES probe tries its hardware as before (/dev opens %d)", n_dev_open - k_open);
    hal_set_hw_backends_for_test(sw_enc, sw_dec, sw_enc, sw_dec, dma_init_ok);
    CHECK(hal_aes_gcm_hw_probe() == CRYPTO_OK && hal_aes_gcm_hw_attached(), "  ...AES attaches (stand-in backends pass the probe)");
}

static void case_kr260_combined(void) { case_combined_preset("kr260_combined"); }
static void case_pynqz2(void)         { case_combined_preset("pynqz2"); }

/* ---------------------------------------------------------------- parent: one child per case */
static char g_state[256];

static int run_case(const char *title, const char *board, void (*fn)(void), int want_gate_lines, const char *board_in_line) {
    char log[300]; snprintf(log, sizeof log, "%s.stderr", g_state);
    printf("\n[%s] PQ_BOARD=%s\n", title, board ? board : "(unset)");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int fd = (int)syscall(SYS_openat, AT_FDCWD, log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        dup2(fd, 2); close(fd);
        if (board) setenv("PQ_BOARD", board, 1); else unsetenv("PQ_BOARD");
        setenv("PQ_FPGA_STATE_FILE", g_state, 1);
        setenv("KECCAK_RETRY_SEC", "0", 1);
        char lk[300];                              /* writable lock files: a refused lock would stop the HALs early */
        snprintf(lk, sizeof lk, "%s.aes.lock", g_state);    setenv("AES_GCM_LOCKFILE", lk, 1);
        snprintf(lk, sizeof lk, "%s.keccak.lock", g_state); setenv("KECCAK_LOCKFILE", lk, 1);
        if (sodium_init() < 0) _exit(99);
        fn();
        fflush(stdout);
        _exit(fails > 99 ? 99 : fails);
    }
    int st = 0; waitpid(pid, &st, 0);
    int child_fails = WIFEXITED(st) ? WEXITSTATUS(st) : 100;
    if (!WIFEXITED(st)) printf("  FAIL: child died (signal %d)\n", WIFSIGNALED(st) ? WTERMSIG(st) : 0);

    FILE *f = fopen(log, "r"); char line[1024]; int gate = 0, named = 0;
    while (f && fgets(line, sizeof line, f))
        if (strstr(line, "fpga_state:") && strstr(line, "combined")) {
            gate++;
            if (board_in_line && strstr(line, board_in_line)) named++;
            printf("  log:  %s", line);
        }
    if (f) fclose(f);
    unlink(log);
    int bad = child_fails;
    if (gate != want_gate_lines) { printf("  FAIL: %d gate log line(s), expected %d\n", gate, want_gate_lines); bad++; }
    else printf("  ok:   %d gate log line(s), as expected\n", gate);
    if (want_gate_lines && named != want_gate_lines) { printf("  FAIL: the gate line does not name %s\n", board_in_line); bad++; }
    return bad;
}

int main(void) {
    snprintf(g_state, sizeof g_state, "/tmp/pq_state_guard_%d", (int)getpid());
    FILE *f = fopen(g_state, "w"); if (!f) { perror(g_state); return 2; }
    fputs("combined\n", f); fclose(f);

    int bad = 0;
    bad += run_case("a: combined, single-design preset, gateway order", "kr260", case_mismatch_gateway_order, 1, "PQ_BOARD=kr260");
    bad += run_case("b: combined, preset unset (= kr260)", NULL, case_mismatch_gateway_order, 1, "PQ_BOARD unset");
    bad += run_case("c: combined, unknown preset", "zybo", case_mismatch_gateway_order, 1, "PQ_BOARD=zybo");
    bad += run_case("d: combined, kr260, record with no probe", "kr260", case_mismatch_record_no_probe, 1, "PQ_BOARD=kr260");
    bad += run_case("e: combined, combined preset", "kr260_combined", case_kr260_combined, 0, NULL);
    bad += run_case("e: combined, combined preset", "pynqz2", case_pynqz2, 0, NULL);
    char lk[300];
    snprintf(lk, sizeof lk, "%s.aes.lock", g_state);    unlink(lk);
    snprintf(lk, sizeof lk, "%s.keccak.lock", g_state); unlink(lk);
    unlink(g_state);
    printf("\n%s\n", bad ? "FAILED" : "ALL PASSED");
    return bad ? 1 : 0;
}
