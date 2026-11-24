/*
 * test_exit_stats.c - hal/hal_stats_print.h: the gateway's crypto-path statistics at exit (no gateway, no board).
 *   A child process runs a fake workload through the REAL HAL (stand-in hardware via the test hooks): 3 AXI-Lite and 2 DMA
 *   encrypts, 1 HW-session call the stand-in refuses (UNSUPPORTED -> software), 4 BACKEND_SW encrypts. Keccak numbers are
 *   fake (the Keccak HAL is not linked). It prints the box once as /stats would, installs the exit hook, then:
 *   (a) SIGTERM: "stopping (signal 15)", the box once more with the same numbers, exit status 0
 *   (b) SIGINT: the same
 *   (c) normal exit (exit(0), no signal): the box, no "stopping" line
 *   (d) the counters in the box are the workload's; the "why software" line and the queue / owner / mp_fallbacks lines are there
 *   (e) gateway.c: rt_stats uses this formatter, both modes install the exit hook
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "hal.h"
#include "pq_percall.h"
#include "fpga_state.h"
#include "hal_stats_print.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static int g_refuse;
static int fake_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) {
    if (g_refuse) return CRYPTO_ERR_UNSUPPORTED;
    return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol);
}
static int fake_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) {
    if (g_refuse) return CRYPTO_ERR_UNSUPPORTED;
    return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol);
}
static int dma_ok(void) { return CRYPTO_OK; }

static void enc(int backend, size_t n) {
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = backend;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)i;
    uint8_t pt[128] = {1}, out[160]; size_t ol = 0;
    if (hal_aes_gcm_encrypt(&c, pt, n, NULL, 0, out, &ol) != CRYPTO_OK) { fprintf(stderr, "encrypt failed\n"); _exit(3); }
}

/* what the gateway's rt_stats does, with the Keccak half faked */
static void snap(hal_stats_snap_t *sn) {
    memset(sn, 0, sizeof *sn);
    hal_stats_t h; hal_get_stats(&h);
    sn->axi_enc = h.axi_enc; sn->axi_dec = h.axi_dec; sn->dma_enc = h.dma_enc; sn->dma_dec = h.dma_dec;
    sn->sw_fallback_enc = h.sw_fallback_enc; sn->sw_fallback_dec = h.sw_fallback_dec; sn->sw_enc = h.sw_enc; sn->sw_dec = h.sw_dec;
    sn->hw_busy_fallbacks = h.hw_busy_fallbacks; sn->xproc_busy_fallbacks = h.xproc_busy_fallbacks;
    hal_hwq_get_stats(&sn->aes_q);
    sn->sw_aes_backend = hal_sw_aes_backend_name();
    sn->state_path = fpga_state_path(); sn->state_combined = fpga_state_is_combined();
    sn->have_keccak = 1;
    sn->k_hw_calls = 70; sn->k_hw_bytes = 7000; sn->k_hw_fail = 1; sn->k_sw_calls = 9; sn->k_hw_busy = 3; sn->k_mp_fallbacks = 2;
    sn->keccak_q.hw_calls = 70; sn->keccak_q.waited_calls = 4; sn->keccak_q.wait_ns_total = 8000; sn->keccak_q.wait_ns_max = 5000;
    sn->keccak_q.fallbacks = 3; sn->keccak_q.small_sw = 2;
    pq_owner_format(sn->owner_line, sizeof sn->owner_line);
}
static void print_stats(void) { hal_stats_snap_t s; snap(&s); hal_stats_print(stdout, &s); }

/* how: 0 = wait for a signal, 1 = exit(0) after "ready" */
static int child(int out_fd, int how) {
    dup2(out_fd, STDOUT_FILENO);
    setvbuf(stdout, NULL, _IOLBF, 0);
    setenv("AES_GCM_DMA_MIN_BYTES", "17", 1);
    hal_set_hw_backends_for_test(fake_enc, fake_dec, fake_enc, fake_dec, dma_ok);
    for (int i = 0; i < 3; i++) enc(BACKEND_HW, 16);     /* AXI-Lite */
    for (int i = 0; i < 2; i++) enc(BACKEND_HW, 64);     /* DMA */
    g_refuse = 1; enc(BACKEND_HW, 16); g_refuse = 0;     /* refused by the "hardware": software, counted as failed/unsupported */
    for (int i = 0; i < 4; i++) enc(BACKEND_SW, 32);     /* SW sessions */
    print_stats();                                       /* what /stats prints */
    if (hal_exit_stats_install(print_stats) != 0) return 4;
    printf("ready\n");
    if (how == 1) exit(0);
    for (;;) pause();
}

static char *run(int how, int sig, int *status) {
    int p[2]; if (pipe(p)) return NULL;
    fflush(stdout);                                       /* the child must not inherit (and re-print) our buffered output */
    pid_t pid = fork();
    if (pid == 0) { close(p[0]); _exit(child(p[1], how)); }
    close(p[1]);
    static char buf[1 << 16]; size_t n = 0; int signalled = 0;
    for (;;) {
        ssize_t r = read(p[0], buf + n, sizeof buf - 1 - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += (size_t)r; buf[n] = 0;
        if (!signalled && sig && strstr(buf, "ready\n")) { kill(pid, sig); signalled = 1; }
    }
    close(p[0]);
    waitpid(pid, status, 0);
    return buf;
}
static int count(const char *h, const char *needle) { int c = 0; for (const char *p = h; (p = strstr(p, needle)); p++) c++; return c; }
/* the text of the first / second box */
static void box(const char *out, int which, char *dst, size_t n) {
    const char *b = out;
    for (int i = 0; i <= which && b; i++) { b = strstr(b, "┌─ crypto paths"); if (i < which && b) b++; }
    dst[0] = 0; if (!b) return;
    const char *e = strstr(b, "└"); if (!e) return;
    size_t l = (size_t)(e - b); if (l >= n) l = n - 1; memcpy(dst, b, l); dst[l] = 0;
}

static int has_text(const char *path, const char *needle) {
    FILE *f = fopen(path, "r"); if (!f) return 0;
    static char buf[1 << 22]; size_t n = fread(buf, 1, sizeof buf - 1, f); buf[n] = 0; fclose(f);
    return strstr(buf, needle) != NULL;
}

int main(void) {
    printf("=== test_exit_stats ===\n");
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_exit_stats_state", 1);
    unsetenv("PQ_BOARD");
    static char b1[8192], b2[8192];
    int st;

    printf("\n[a] SIGTERM\n");
    char *o = run(0, SIGTERM, &st);
    printf("----- child output -----\n%s------------------------\n", o);
    CHECK("exit status 0 after SIGTERM", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK("\"stopping (signal 15): final statistics\" logged", strstr(o, "stopping (signal 15): final statistics") != NULL);
    CHECK("two boxes: /stats before, the exit print after (printed once at exit)", count(o, "┌─ crypto paths") == 2);
    box(o, 0, b1, sizeof b1); box(o, 1, b2, sizeof b2);
    CHECK("the exit box has the same numbers as /stats", b1[0] && !strcmp(b1, b2));
    printf("\n[d] counters of the fake run\n");
    CHECK("AES on the FPGA: AXI-Lite enc 3, DMA enc 2", strstr(b2, "AES-GCM  on the FPGA: AXI-Lite enc 3 dec 0, DMA enc 2 dec 0") != NULL);
    CHECK("AES in software: 1 HW-session call, 4 SW-session calls",
          strstr(b2, "in software: 1 enc 0 dec (HW sessions: 1, 0 of them accelerator busy in this process, 0 elsewhere); SW sessions 4 enc 0 dec") != NULL);
    CHECK("why software: the refused call is 'failed/detached/unsupported 1'",
          strstr(b2, "below cut-off 0, busy 0, lock held elsewhere 0, failed/detached/unsupported 1") != NULL);
    CHECK("software AES backend and state file line", strstr(b2, "software AES-GCM backend: ") && strstr(b2, "says \"(no file)\""));
    CHECK("AES queue line", strstr(b2, "AES queue: hw ") != NULL);
    CHECK("SHA-3 line (fake Keccak numbers)", strstr(b2, "SHA-3    on the FPGA: 70 calls (7000 bytes), 1 failed; in software 9 (3 accelerator busy)") != NULL);
    CHECK("Keccak why software: below cut-off 2, busy 3, failed 1, other 3",
          strstr(b2, "below cut-off 2, busy or lock held elsewhere 3, failed 1, other (not attached / suspended / below the driver minimum) 3") != NULL);
    CHECK("Keccak queue line", strstr(b2, "Keccak queue: hw 70 (waited 4, avg wait 2.0 us, max 5.0 us), busy->sw 3, small->sw 2") != NULL);
    CHECK("mp_fallbacks line", strstr(b2, "(mp_fallbacks) 2") != NULL);
    CHECK("lifetime-lock owner line", strstr(b2, "lifetime_lock") != NULL);

    printf("\n[b] SIGINT\n");
    o = run(0, SIGINT, &st);
    CHECK("exit status 0, \"stopping (signal 2)\", box printed at exit", WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
          strstr(o, "stopping (signal 2): final statistics") && count(o, "┌─ crypto paths") == 2);

    printf("\n[c] normal exit\n");
    o = run(1, 0, &st);
    CHECK("exit(0) without a signal: the box is printed at exit, once, and no \"stopping\" line",
          WIFEXITED(st) && WEXITSTATUS(st) == 0 && count(o, "┌─ crypto paths") == 2 && !strstr(o, "stopping"));

#ifdef SRC_DIR
    printf("\n[e] the gateway uses it\n");
    CHECK("rt_stats prints with hal_stats_print_body / hal_stats_print_end", has_text(SRC_DIR "/gateway.c", "hal_stats_print_body(stdout, &sn);") &&
          has_text(SRC_DIR "/gateway.c", "hal_stats_print_end(stdout);"));
    CHECK("the console's /stats still calls rt_stats", has_text(SRC_DIR "/gateway.c", "if (!strncmp(line, \"/stats\", 6)) { rt_stats(); return; }"));
    {
        FILE *f = fopen(SRC_DIR "/gateway.c", "r"); static char g[1 << 22]; size_t n = f ? fread(g, 1, sizeof g - 1, f) : 0; if (f) fclose(f); g[n] = 0;
        CHECK("both modes (router and single peer) install the exit hook", count(g, "hal_exit_stats_install(rt_stats);") == 2);
    }
#endif
    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
