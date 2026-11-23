/*
 * tools/pqbench/pqbench.c -- measurement engine of the W10 benchmark (driven by tools/pq_benchmark.py).
 *
 *   pqbench list --board pc|kr260|kr260_combined|pynqz2
 *   pqbench run  --board B --op aes|keccak|kem|sig --backend NAME [options]
 *
 * Output (stdout): "INFO,..." / "BACKEND,..." lines for `list`; "ROW,..." (one measurement) and "SKIP,..."
 * (a cell that could not be measured) for `run`. Everything else (HAL log lines) goes to stderr.
 *
 * One measurement is identical for every backend: key and buffers are set up once, a few uncounted warm-up calls,
 * then a timed loop of fixed length. Every call uses a fresh unique IV, encrypts (or decrypts) and produces the
 * 16-byte tag. N sessions = N threads, each with its own key, running at the same time. The output is compared with
 * an OpenSSL reference ONCE PER CELL, outside the timed loop; a wrong result is never benchmarked.
 *
 * PYNQ rule: nothing here starts or imports PYNQ. Hardware is touched only through the HAL (probe + state file),
 * and never when --board pc, or when this host is not an ARM SoC board (so /dev/mem is never opened on a PC).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/utsname.h>
#include <sodium.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#ifdef HAVE_WOLFSSL
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef HAVE_OQS
#include <oqs/oqs.h>
#endif
#include "hal.h"
#include "hw_queue.h"
#include "sw_baseline.h"
#include "aes_gcm_dma.h"
#include "board_config.h"
#include "fpga_state.h"
#include "hal_keccak.h"
#include "keccak_hw.h"
#include "keccak_sw.h"
#ifdef HAVE_OQS_SHA3_CB
#include "oqs_sha3_hw.h"
#endif

/* The interrupt-driven DMA path (hal/dma_irq.h, hal_aes_gcm_dma_irq_*) is in the HAL now; the references stay weak so an older
 * HAL without it still links and the row is skipped with a reason. */
extern int hal_aes_gcm_dma_irq_encrypt(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *) __attribute__((weak));
extern int hal_aes_gcm_dma_irq_decrypt(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *) __attribute__((weak));

/* ------------------------------------------------------------------ globals / helpers */
static struct { const char *board; double seconds; int repeats; int queue; } G = { "pc", 0.3, 5, 0 };
static pthread_mutex_t g_hw_mu = PTHREAD_MUTEX_INITIALIZER;   /* in front of the HAL's non-blocking lock, see hw_enter() */

static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
static double cpu_s(void) { struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void clean(char *s) { for (; *s; s++) if (*s == ',' || *s == '\n' || *s == '\r') *s = ';'; }

#ifdef PQBENCH_SIM_HOST          /* test build only, with -DKECCAK_SIM (that driver never opens /dev/mem): pretend to be a board */
static int soc_host(void) { return 1; }
#else
static int soc_host(void) {          /* an ARM board; an x86 PC is never allowed near /dev/mem */
    struct utsname u; if (uname(&u) != 0) return 0;
    return strncmp(u.machine, "aarch64", 7) == 0 || strncmp(u.machine, "arm", 3) == 0;
}
#endif
static int is_arm(void) { return soc_host(); }

/* 1 = the hardware may be touched. */
static int hw_gate(char *why, size_t n) {
    if (!strcmp(G.board, "pc")) { snprintf(why, n, "board=pc: dry run, hardware backends are skipped and /dev/mem is never opened"); return 0; }
    if (!soc_host()) {
        struct utsname u; uname(&u);
        snprintf(why, n, "this host is %s, not an ARM SoC board: hardware probe not attempted, /dev/mem never opened", u.machine);
        return 0;
    }
    if (pq_board_select(G.board) != 0) { snprintf(why, n, "unknown board %s", G.board); return 0; }
    return 1;
}

/* ------------------------------------------------------------------ --queue (bounded-wait hardware queue ON)
 * Normal runs force PQ_HW_QUEUE=0 so the rows are the raw hardware. `--queue` is the explicit opt-in: the HAL's own queue
 * (hal/hw_queue.h) decides with the BOARD CONFIG's calibrated thresholds, and the backends hw_queue (AES) / keccak_hw_queue call the
 * HAL entry points directly, WITHOUT the harness mutex that would hide the contention from the queue. Every ROW then carries the
 * queue counters of its timed window and the thresholds in use. Board pc: AES only, with a stand-in engine (a fixed hold time, then
 * software) and made-up thresholds, so the dry run exercises the queue code and the CSV. Not a result. */
static const pq_hwq_cfg_t *g_qc;            /* thresholds of the cell's engine, set by the backend's avail() */
static pq_hwq_cfg_t g_qcfg_aes, g_qcfg_kec;
static pq_hwq_stats_t g_qst;                /* counters of the last timed window */
static int g_q_standin;

/* stand-in engine of the pc dry run */
static void standin_hold(void) { struct timespec ts = { 0, 300000 }; nanosleep(&ts, NULL); }
static int standin_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { standin_hold(); return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol); }
static int standin_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { standin_hold(); return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol); }

/* ------------------------------------------------------------------ AES backends */
typedef struct {
    session_ctx_t ctx;           /* HAL hardware backends read key / seed / counter from here */
    uint8_t key[32], seed[12];
    uint64_t ctr;
    void *impl;
} Sess;

typedef struct {
    const char *name;
    int hw;
    int (*avail)(char *why, size_t n, char *detail, size_t dn);
    int (*open)(Sess *s, int dec);
    void (*close)(Sess *s);
    int (*op)(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out);
} AesBackend;

static void build_iv(const uint8_t seed[12], uint64_t ctr, uint8_t iv[12]) {   /* same as hal/aes_gcm_sw.c */
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(ctr >> (8 * i));
}

/* ---- libsodium: key schedule done once (beforenm), then afternm per call */
static int sod_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "ACCELERATED (secondary): libsodium %s beforenm/afternm, uses the CPU AES/PMULL instructions where present", sodium_version_string());
    if (sodium_init() < 0) { snprintf(why, n, "sodium_init() failed"); return 0; }
    if (!crypto_aead_aes256gcm_is_available()) { snprintf(why, n, "crypto_aead_aes256gcm_is_available()==0: this CPU has no AES/PCLMUL instructions"); return 0; }
    return 1;
}
static int sod_open(Sess *s, int dec) {
    (void)dec; void *p = NULL;
    if (posix_memalign(&p, 16, sizeof(crypto_aead_aes256gcm_state))) return -1;
    crypto_aead_aes256gcm_beforenm(p, s->key); s->impl = p; return 0;
}
static void sod_close(Sess *s) { free(s->impl); }
static int sod_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    unsigned long long l;
    if (!dec) return crypto_aead_aes256gcm_encrypt_afternm(out, &l, in, n, aad, aadn, NULL, iv, s->impl);
    return crypto_aead_aes256gcm_decrypt_afternm(out, &l, NULL, in, n + 16, aad, aadn, iv, s->impl);
}

/* ---- wolfCrypt */
#ifdef HAVE_WOLFSSL
static int wc_avail(char *why, size_t n, char *d, size_t dn) { (void)why; (void)n; snprintf(d, dn, "wolfCrypt %s wc_AesGcmEncrypt", LIBWOLFSSL_VERSION_STRING); return 1; }
static int wc_open(Sess *s, int dec) {
    (void)dec; void *p = NULL;
    if (posix_memalign(&p, 64, sizeof(Aes))) return -1;
    if (wc_AesInit(p, NULL, INVALID_DEVID) != 0 || wc_AesGcmSetKey(p, s->key, 32) != 0) { free(p); return -1; }
    s->impl = p; return 0;
}
static void wc_close(Sess *s) { wc_AesFree(s->impl); free(s->impl); }
static int wc_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    if (!dec) return wc_AesGcmEncrypt(s->impl, out, in, (word32)n, iv, 12, out + n, 16, aad, (word32)aadn);
    return wc_AesGcmDecrypt(s->impl, out, in, (word32)n, iv, 12, in + n, 16, aad, (word32)aadn);
}
#else
static int wc_avail(char *why, size_t n, char *d, size_t dn) { snprintf(d, dn, "wolfCrypt"); snprintf(why, n, "wolfSSL not found at build time (no libwolfssl.a / headers)"); return 0; }
static int wc_open(Sess *s, int dec) { (void)s; (void)dec; return -1; }
static void wc_close(Sess *s) { (void)s; }
static int wc_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) { (void)s;(void)dec;(void)iv;(void)aad;(void)aadn;(void)in;(void)n;(void)out; return -1; }
#endif

/* ---- OpenSSL EVP in the harness: context and key set once, only the IV changes per call */
/* "openssl" = the unaccelerated BASELINE row (CPU AES/PMULL/SHA instructions masked by hal/sw_baseline.c, NEON on);
 * "openssl_accel" = the same code with OpenSSL's default CPU detection (the process runs with PQ_ACCEL=1): secondary row. */
static int ossl_avail(char *why, size_t n, char *d, size_t dn) {
    (void)why; (void)n;
    snprintf(d, dn, "BASELINE (%s EVP context reused; %s)", OpenSSL_version(OPENSSL_VERSION), pq_sw_baseline_describe());
    return 1;
}
static int ossl_accel_avail(char *why, size_t n, char *d, size_t dn) {
    (void)why; (void)n;
    snprintf(d, dn, "ACCELERATED (secondary): %s EVP, default CPU detection (PQ_ACCEL=1)", OpenSSL_version(OPENSSL_VERSION));
    return 1;
}
static int ossl_open(Sess *s, int dec) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); if (!c) return -1;
    int ok = dec ? EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, s->key, NULL)
                 : EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, s->key, NULL);
    if (ok != 1) { EVP_CIPHER_CTX_free(c); return -1; }
    s->impl = c; return 0;
}
static void ossl_close(Sess *s) { EVP_CIPHER_CTX_free(s->impl); }
static int ossl_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *c = s->impl; int l;
    if (!dec) {
        if (EVP_EncryptInit_ex(c, NULL, NULL, NULL, iv) != 1) return -1;
        if (aadn && EVP_EncryptUpdate(c, NULL, &l, aad, (int)aadn) != 1) return -1;
        if (EVP_EncryptUpdate(c, out, &l, in, (int)n) != 1) return -1;
        if (EVP_EncryptFinal_ex(c, out + n, &l) != 1) return -1;
        return EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + n) == 1 ? 0 : -1;
    }
    if (EVP_DecryptInit_ex(c, NULL, NULL, NULL, iv) != 1) return -1;
    if (aadn && EVP_DecryptUpdate(c, NULL, &l, aad, (int)aadn) != 1) return -1;
    if (EVP_DecryptUpdate(c, out, &l, in, (int)n) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + n)) != 1) return -1;
    return EVP_DecryptFinal_ex(c, out + n, &l) > 0 ? 0 : -1;
}
static int ossl_scalar_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "%s EVP, OPENSSL_armcap=0 (ALL ARM CPU features off, NEON too; not the baseline)", OpenSSL_version(OPENSSL_VERSION));
    if (!is_arm()) { struct utsname u; uname(&u); snprintf(why, n, "not an ARM CPU (%s): OPENSSL_armcap only applies to ARM", u.machine); return 0; }
    return 1;
}

/* ---- HAL hardware paths. The HAL's lock is non-blocking (hal_hw_lock_try), so a blocking mutex goes in front of
 * it: threads queue on the mutex (no spinning), then take the HAL's own lock (cross-process flock) for the call. */
static int hw_enter(void) {
    pthread_mutex_lock(&g_hw_mu);
    for (int i = 0;; i++) {
        int lk = hal_hw_lock_try();
        if (lk == 0) return 0;
        if (lk == HAL_LOCK_UNAVAIL || i > 20000) { pthread_mutex_unlock(&g_hw_mu); return -1; }
        usleep(50);
    }
}
static void hw_leave(void) { hal_hw_unlock(); pthread_mutex_unlock(&g_hw_mu); }

static int g_aes_probed, g_aes_axi, g_aes_dma;
static char g_aes_why[300], g_aes_dma_why[300];
static void aes_hw_probe_once(void) {
    if (g_aes_probed) return;
    g_aes_probed = 1;
    if (!hw_gate(g_aes_why, sizeof g_aes_why)) { snprintf(g_aes_dma_why, sizeof g_aes_dma_why, "%s", g_aes_why); return; }
    if (fpga_state_is("aes") == 0) {
        snprintf(g_aes_why, sizeof g_aes_why, "state file %s says the AES design is not loaded", fpga_state_path());
        snprintf(g_aes_dma_why, sizeof g_aes_dma_why, "%s", g_aes_why); return;
    }
    if (hal_aes_gcm_hw_probe() != CRYPTO_OK) {
        snprintf(g_aes_why, sizeof g_aes_why, "hal_aes_gcm_hw_probe() failed: AES-GCM hardware did not pass the known-answer test (bitstream not loaded? details in run.log)");
        snprintf(g_aes_dma_why, sizeof g_aes_dma_why, "%s", g_aes_why); return;
    }
    g_aes_axi = 1;
    if (hal_aes_gcm_dma_init() == CRYPTO_OK) g_aes_dma = 1;
    else snprintf(g_aes_dma_why, sizeof g_aes_dma_why, "hal_aes_gcm_dma_init() failed: no usable DMA buffer (/dev/%s missing or sync_mode not 2?)", pq_aes_udmabuf(pq_board_get()));
}
static int axi_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "HAL hal_aes_gcm_hw_* AXI-Lite, board %s", G.board);
    aes_hw_probe_once(); if (!g_aes_axi) snprintf(why, n, "%s", g_aes_why); return g_aes_axi;
}
static int dmap_avail(char *why, size_t n, char *d, size_t dn) {
    aes_hw_probe_once();
    snprintf(d, dn, "HAL hal_aes_gcm_dma_* polling, board %s, buffer %s%s", G.board,
             g_aes_dma ? pq_aes_udmabuf(pq_board_get()) : "n/a", getenv("AES_GCM_DMA_CACHED") ? " AES_GCM_DMA_CACHED set" : "");
    if (!g_aes_dma) snprintf(why, n, "%s", g_aes_dma_why[0] ? g_aes_dma_why : g_aes_why);
    return g_aes_dma;
}
static int uio_count(char *names, size_t nn) {
    DIR *d = opendir("/sys/class/uio"); int c = 0; if (names) names[0] = 0;
    if (!d) return 0;
    struct dirent *e;
    while ((e = readdir(d))) if (!strncmp(e->d_name, "uio", 3)) {
        c++; char p[300], nm[64] = "?"; snprintf(p, sizeof p, "/sys/class/uio/%s/name", e->d_name);
        FILE *f = fopen(p, "r"); if (f) { if (fgets(nm, sizeof nm, f)) nm[strcspn(nm, "\n")] = 0; fclose(f); }
        if (names && strlen(names) + strlen(nm) + 8 < nn) { strcat(names, " "); strcat(names, e->d_name); strcat(names, "="); strcat(names, nm); }
    }
    closedir(d); return c;
}
static int dmai_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "HAL DMA with UIO interrupt wait (hal_aes_gcm_dma_irq_*), board %s, poll mode %s", G.board, getenv("PQ_POLL_MODE") && *getenv("PQ_POLL_MODE") ? getenv("PQ_POLL_MODE") : "fixed");
    if (!strcmp(G.board, "pc")) {
        snprintf(why, n, "board=pc: dry run, hardware and /dev/uio* are never opened (the interrupt path itself runs against a fake UIO device in ctest: test_dma_irq, test_aes_dma_irq, test_keccak_irq)");
        return 0;
    }
    aes_hw_probe_once();
    if (!g_aes_dma) { snprintf(why, n, "DMA path not usable: %s", g_aes_dma_why[0] ? g_aes_dma_why : g_aes_why); return 0; }
    if (!hal_aes_gcm_dma_irq_encrypt || !hal_aes_gcm_dma_irq_decrypt) {
        snprintf(why, n, "this HAL has no interrupt-wait path (hal_aes_gcm_dma_irq_* missing)"); return 0;
    }
    if (!hal_aes_gcm_dma_irq_available()) {            /* looks the UIO device up BY NAME (board config aes_uio, env AES_GCM_UIO) */
        char nm[300]; int c = uio_count(nm, sizeof nm);
        snprintf(why, n, "%s; /sys/class/uio has %d node(s)%s%s (the .dtbo must give the AES DMA interrupt node linux,uio-name = \"%s\", or set AES_GCM_UIO)",
                 hal_aes_gcm_dma_irq_why()[0] ? hal_aes_gcm_dma_irq_why() : "interrupt path unavailable", c, c ? ":" : "", nm,
                 pq_aes_uio(pq_board_get()) ? pq_aes_uio(pq_board_get()) : "?");
        return 0;
    }
    return 1;
}
static int hw_open(Sess *s, int dec) {
    (void)dec; s->ctx.backend = BACKEND_HW;
    memcpy(s->ctx.aes_key_enc, s->key, 32); memcpy(s->ctx.aes_key_dec, s->key, 32);
    memcpy(s->ctx.iv_seed_enc, s->seed, 12); memcpy(s->ctx.iv_seed_dec, s->seed, 12);
    return 0;
}
static void hw_close(Sess *s) { (void)s; }
typedef int (*hw_enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
typedef int (*hw_dec_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
static int hw_op_with(hw_enc_fn ef, hw_dec_fn df, Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    (void)iv; size_t ol = 0; int r;
    if (hw_enter() != 0) return -1;
    if (!dec) { s->ctx.seq_num_enc = s->ctr; r = ef(&s->ctx, in, n, aad, aadn, out, &ol); }
    else      { s->ctx.seq_num_dec = s->ctr; r = df(&s->ctx, in, n + 16, aad, aadn, out, &ol); }
    hw_leave();
    return r == CRYPTO_OK ? 0 : r;
}
static int axi_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) { return hw_op_with(hal_aes_gcm_hw_encrypt, hal_aes_gcm_hw_decrypt, s, dec, iv, aad, aadn, in, n, out); }
static int dmap_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) { return hw_op_with(hal_aes_gcm_dma_encrypt, hal_aes_gcm_dma_decrypt, s, dec, iv, aad, aadn, in, n, out); }
/* One line in run.log per session: what the interrupt path did so far (cumulative): jobs, finished while polling (fast),
 * slept, woken by the interrupt (irq), done-but-no-interrupt at the timeout (missed), nothing completed (timeouts). */
static void dmai_close(Sess *s) {
    static unsigned long last_jobs; dma_irq_stats_t st;
    (void)s;
    hal_aes_gcm_dma_irq_get_stats(&st);
    if (st.jobs == last_jobs) return;
    last_jobs = st.jobs;
    fprintf(stderr, "dma_irq stats (cumulative): jobs=%lu fast=%lu slept=%lu irq=%lu missed_irq=%lu timeouts=%lu spurious=%lu rearms=%lu presleep=%lu poll_us=%lu\n",
            st.jobs, st.fast, st.slept, st.irq, st.missed, st.timeouts, st.spurious, st.rearms, st.presleep, st.poll_us);
}
static int dmai_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    if (!hal_aes_gcm_dma_irq_encrypt || !hal_aes_gcm_dma_irq_decrypt) return -1;
    return hw_op_with(hal_aes_gcm_dma_irq_encrypt, hal_aes_gcm_dma_irq_decrypt, s, dec, iv, aad, aadn, in, n, out);
}

/* hw_queue: the HAL's public entry points on a BACKEND_HW session, no harness mutex, so the HAL queue sees the contention */
static int hwq_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "HAL hal_aes_gcm_encrypt/decrypt BACKEND_HW with the bounded-wait queue ON (board-config thresholds), board %s", G.board);
    if (!G.queue) { snprintf(why, n, "only runs with --queue (the default benchmark keeps the queue off)"); return 0; }
    if (!strcmp(G.board, "pc")) {
        static const pq_hwq_cfg_t standin = { 64, 300000, 0, 2000000, 0, 3000 };
        g_qcfg_aes = standin; g_q_standin = 1;
        hal_set_hw_backend_for_test(standin_enc, standin_dec);
        hal_hwq_set_cfg_for_test(&g_qcfg_aes);
        g_qc = &g_qcfg_aes;
        snprintf(d, dn, "STAND-IN (pc dry run): engine held 300 us per call then software, made-up thresholds; HAL queue ON. NOT hardware");
        return 1;
    }
    aes_hw_probe_once();
    if (!g_aes_axi) { snprintf(why, n, "%s", g_aes_why); return 0; }
    const pq_board_t *bd = pq_board_get();
    if (!bd || !hwq_calibrated(&bd->aes_q)) {
        snprintf(why, n, "board %s has no calibrated AES queue settings (PQ_HWQ_*_AES_HW_* are zero in hal/board_config.h): the queue would stay off and these would not be queue rows; run tools/calibrate_thresholds.py --apply first", G.board);
        return 0;
    }
    g_qcfg_aes = bd->aes_q; g_qc = &g_qcfg_aes;
    return 1;
}
static int hwq_op(Sess *s, int dec, const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *in, size_t n, uint8_t *out) {
    (void)iv; size_t ol = 0; int r;
    if (!dec) { s->ctx.seq_num_enc = s->ctr; r = hal_aes_gcm_encrypt(&s->ctx, in, n, aad, aadn, out, &ol); }
    else      { s->ctx.seq_num_dec = s->ctr; r = hal_aes_gcm_decrypt(&s->ctx, in, n + 16, aad, aadn, out, &ol); }
    return r == CRYPTO_OK ? 0 : r;
}

static const AesBackend AES_BACKENDS[] = {
    { "libsodium",       0, sod_avail,  sod_open,  sod_close,  sod_op },
    { "wolfcrypt",       0, wc_avail,   wc_open,   wc_close,   wc_op },
    { "openssl",         0, ossl_avail, ossl_open, ossl_close, ossl_op },
    { "openssl_accel",   0, ossl_accel_avail, ossl_open, ossl_close, ossl_op },
    { "openssl_scalar",  0, ossl_scalar_avail, ossl_open, ossl_close, ossl_op },
    { "axi_lite",        1, axi_avail,  hw_open,   hw_close,   axi_op },
    { "dma_poll",        1, dmap_avail, hw_open,   hw_close,   dmap_op },
    { "dma_irq",         1, dmai_avail, hw_open,   dmai_close, dmai_op },
    { "hw_queue",        1, hwq_avail,  hw_open,   hw_close,   hwq_op },
};
#define N_AES (sizeof AES_BACKENDS / sizeof *AES_BACKENDS)

/* ------------------------------------------------------------------ Keccak backends */
typedef struct { const char *name; int hw; int (*avail)(char *, size_t, char *, size_t); } KecBackend;

static int g_kec_probed, g_kec_ok; static char g_kec_why[400];
static int kec_precheck(char *why, size_t n) {
    if (!hw_gate(why, n)) return 0;
    int st = fpga_state_is("keccak");
    if (st == 0) { snprintf(why, n, "state file %s says the Keccak design is not loaded", fpga_state_path()); return 0; }
    /* Same decision the Keccak driver makes (hal/board_config.h): the board's addresses, or both env overrides
     * (--keccak-dma-base / --keccak-ip-base set them). A board with no Keccak addresses (none of the presets today) is refused here with the reason. */
    const pq_board_t *b = pq_board_get();
    unsigned long kd = 0, ki = 0;
    if (pq_keccak_bases(b, &kd, &ki, why, n) != 0) return 0;
    return 1;
}
static int kec_hw_probe_once(void) {
    if (g_kec_probed) return g_kec_ok;
    g_kec_probed = 1;
    if (!kec_precheck(g_kec_why, sizeof g_kec_why)) return 0;
    if (hal_keccak_init(KECCAK_BACKEND_HW) != KECCAK_BACKEND_HW) {
        snprintf(g_kec_why, sizeof g_kec_why, "Keccak hardware did not come up (open or self-test failed): %s", keccak_hw_last_error());
        clean(g_kec_why); return 0;
    }
    g_kec_ok = 1; return 1;
}
static int kec_sw_avail(char *why, size_t n, char *d, size_t dn) { (void)why; (void)n; snprintf(d, dn, "hal_keccak/keccak_sw.c portable sponge"); return 1; }
static int kec_ossl_avail(char *why, size_t n, char *d, size_t dn) { (void)why; (void)n; snprintf(d, dn, "%s EVP SHA3 (extra software reference)", OpenSSL_version(OPENSSL_VERSION)); return 1; }
static int kec_hw_avail(char *why, size_t n, char *d, size_t dn) {
    const pq_board_t *bd = pq_board_get();
    unsigned long kd = 0, ki = 0; char w[300];
    if (pq_keccak_bases(bd, &kd, &ki, w, sizeof w) == 0)
        snprintf(d, dn, "Keccak HAL hal_keccak_hash on FPGA, board %s, DMA=%#lx IP=%#lx buffer=%s", G.board, kd, ki, pq_keccak_udmabuf(bd));
    else
        snprintf(d, dn, "Keccak HAL hal_keccak_hash on FPGA, board %s, no Keccak addresses (%s)", G.board, bd ? bd->name : "unknown board");
    clean(d);
    if (!kec_hw_probe_once()) { snprintf(why, n, "%s", g_kec_why); return 0; }
    return 1;
}
static int kec_hwa_avail(char *why, size_t n, char *d, size_t dn) {
    int r = kec_hw_avail(why, n, d, dn);
    if (r) snprintf(d + strlen(d), dn - strlen(d), " (async submit+wait)");
    return r;
}
static int kec_hwq_avail(char *why, size_t n, char *d, size_t dn) {
    snprintf(d, dn, "Keccak HAL hal_keccak_hash on FPGA with the bounded-wait queue ON (board-config thresholds), board %s", G.board);
    if (!G.queue) { snprintf(why, n, "only runs with --queue (the default benchmark keeps the queue off)"); return 0; }
    if (!strcmp(G.board, "pc")) { snprintf(why, n, "board=pc: the Keccak HAL has no stand-in engine (the Keccak queue itself runs against one in ctest: test_hw_queue_keccak); AES has a stand-in"); return 0; }
    char dd[400]; if (!kec_hw_avail(why, n, dd, sizeof dd)) return 0;
    const pq_board_t *bd = pq_board_get();
    if (!bd || !hwq_calibrated(&bd->keccak_q)) {
        snprintf(why, n, "board %s has no calibrated Keccak queue settings (PQ_HWQ_*_KECCAK_HW_* are zero in hal/board_config.h): the queue would stay off; run tools/calibrate_thresholds.py --apply first", G.board);
        return 0;
    }
    g_qcfg_kec = bd->keccak_q; g_qc = &g_qcfg_kec;
    return 1;
}
static const KecBackend KEC_BACKENDS[] = {
    { "keccak_sw", 0, kec_sw_avail }, { "keccak_openssl", 0, kec_ossl_avail },
    { "keccak_hw", 1, kec_hw_avail }, { "keccak_hw_async", 1, kec_hwa_avail },
    { "keccak_hw_queue", 0, kec_hwq_avail },       /* hw = 0: the "every call ran on the FPGA" check does not apply, fallbacks are the point */
};
#define N_KEC (sizeof KEC_BACKENDS / sizeof *KEC_BACKENDS)

/* ------------------------------------------------------------------ PQ (liboqs) availability */
static int pq_avail(const char *name, char *why, size_t n, char *d, size_t dn) {
#ifdef HAVE_OQS
    snprintf(d, dn, "liboqs %s", OQS_VERSION_TEXT);
    if (!strcmp(name, "liboqs_sw") || !strcmp(name, "liboqs_sw_accel")) return 1;   /* _accel: run from the second binary built with the default liboqs */
    /* hardware on: liboqs SHA-3 callbacks routed to the Keccak HAL (hal_keccak/oqs_sha3_hw.c) */
    snprintf(d, dn, "liboqs %s + Keccak HAL SHA-3 callbacks", OQS_VERSION_TEXT);
#ifdef HAVE_OQS_SHA3_CB
    if (!kec_hw_probe_once()) { snprintf(why, n, "hardware-on needs the Keccak hardware: %s", g_kec_why); return 0; }
    return 1;
#else
    snprintf(why, n, "this liboqs has no SHA-3 callback API (oqs/sha3_ops.h), cannot route SHA-3 to the FPGA"); return 0;
#endif
#else
    (void)name; snprintf(d, dn, "liboqs"); snprintf(why, n, "liboqs not found at build time"); return 0;
#endif
}

/* ------------------------------------------------------------------ the measurement loop */
typedef struct Thr Thr;
typedef int (*StepFn)(Thr *);
struct Thr {
    StepFn step;
    void *u;                     /* per-thread state of the step */
    size_t bytes_per_op;
    uint64_t ops, bytes, t_end_ns;
    int err;
    uint32_t *lat; size_t nlat, cap, stride, sc;
};
static pthread_barrier_t g_bar;
static uint64_t g_t0_ns, g_window_ns;

static void lat_add(Thr *t, uint32_t v) {
    if (++t->sc < t->stride) return;
    t->sc = 0;
    if (t->nlat == t->cap) { for (size_t i = 0; i < t->cap / 2; i++) t->lat[i] = t->lat[2 * i]; t->nlat = t->cap / 2; t->stride *= 2; }
    t->lat[t->nlat++] = v;
}
static void *worker(void *p) {
    Thr *t = p;
    uint64_t w0 = now_ns();
    for (int i = 0; i < 16 && now_ns() - w0 < 20000000ull; i++) if (t->step(t) != 0) { t->err = 1; break; }   /* warm-up, uncounted */
    pthread_barrier_wait(&g_bar);
    uint64_t end = g_t0_ns + g_window_ns, prev = now_ns(), now;
    t->ops = t->bytes = 0; t->nlat = 0; t->stride = 1; t->sc = 0;
    if (!t->err) do {
        if (t->step(t) != 0) { t->err = 1; break; }
        now = now_ns();
        lat_add(t, (uint32_t)((now - prev) > 0xFFFFFFFFull ? 0xFFFFFFFFull : now - prev));   /* one clock read per call */
        prev = now; t->ops++; t->bytes += t->bytes_per_op;
    } while (now < end);
    t->t_end_ns = now_ns();
    return NULL;
}
static int cmp_u32(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }

typedef struct { double value_wall, wall, cpu_frac, p50_us, p99_us; uint64_t ops, bytes; int err; } RunRes;
/* One timed run of nt threads. */
static RunRes run_threads(Thr *thr, int nt) {
    RunRes r = {0};
    pthread_t *ids = calloc((size_t)nt, sizeof *ids);
    pthread_barrier_init(&g_bar, NULL, (unsigned)nt + 1);
    g_window_ns = (uint64_t)(G.seconds * 1e9);
    for (int i = 0; i < nt; i++) { thr[i].err = 0; pthread_create(&ids[i], NULL, worker, &thr[i]); }
    double c0 = cpu_s();
    g_t0_ns = now_ns();
    pthread_barrier_wait(&g_bar);
    for (int i = 0; i < nt; i++) pthread_join(ids[i], NULL);
    double c1 = cpu_s();
    pthread_barrier_destroy(&g_bar); free(ids);
    uint64_t tend = 0; size_t tot = 0;
    for (int i = 0; i < nt; i++) { if (thr[i].t_end_ns > tend) tend = thr[i].t_end_ns; r.ops += thr[i].ops; r.bytes += thr[i].bytes; tot += thr[i].nlat; r.err |= thr[i].err; }
    r.wall = (double)(tend - g_t0_ns) / 1e9;
    r.cpu_frac = r.wall > 0 ? (c1 - c0) / r.wall : 0;
    uint32_t *all = malloc((tot ? tot : 1) * sizeof *all); size_t k = 0;
    for (int i = 0; i < nt; i++) { memcpy(all + k, thr[i].lat, thr[i].nlat * sizeof *all); k += thr[i].nlat; }
    if (k) { qsort(all, k, sizeof *all, cmp_u32); r.p50_us = all[k / 2] / 1e3; r.p99_us = all[(size_t)((double)(k - 1) * 0.99)] / 1e3; }
    free(all);
    return r;
}
static void thr_init(Thr *t, StepFn f, void *u, size_t bpo, size_t cap) {
    memset(t, 0, sizeof *t); t->step = f; t->u = u; t->bytes_per_op = bpo; t->cap = cap; t->stride = 1;
    t->lat = malloc(cap * sizeof *t->lat);
}

/* ------------------------------------------------------------------ row output */
static char g_sw_name[32] = "?";
static void emit_row(const char *op, const char *backend, const char *detail, const char *alg, const char *dir, size_t size, size_t aad,
                     int sessions, const char *align, int rep, double value, const char *unit, const RunRes *r, const char *check, const char *note) {
    char d[400]; snprintf(d, sizeof d, "%s", detail); clean(d);
    printf("ROW,%s,%s,%s,%s,%s,%zu,%zu,%d,%s,%.3f,%d,%.6g,%s,%.3f,%.3f,%.3f,%llu,%.4f,%s,%s,%s", op, backend, d, alg, dir, size, aad, sessions, align,
           G.seconds, rep, value, unit, r->p50_us, r->p99_us, r->cpu_frac, (unsigned long long)r->ops, r->wall, check, g_sw_name, note);
    if (G.queue && g_qc) {      /* queue columns, same order as Q_COLS in tools/pq_benchmark.py */
        const pq_hwq_stats_t *q = &g_qst;
        uint64_t total = q->hw_calls + q->fallbacks + q->small_sw;
        printf(",queue,%.4f,%llu,%llu,%llu,%llu,%.2f,%.2f,%.1f,%lu,%lu,%lu,%lu,%lu,%lu",
               total ? (double)q->hw_calls / (double)total : 0.0, (unsigned long long)q->hw_calls, (unsigned long long)q->waited_calls,
               (unsigned long long)q->fallbacks, (unsigned long long)q->small_sw,
               q->waited_calls ? (double)q->wait_ns_total / 1000.0 / (double)q->waited_calls : 0.0, (double)q->wait_ns_max / 1000.0,
               r->wall > 0 ? (double)r->ops / r->wall : 0.0, g_qc->min_bytes, g_qc->hw_fixed_ns, g_qc->hw_ns_per_kib,
               g_qc->sw_fixed_ns, g_qc->sw_ns_per_kib, g_qc->max_wait_us);
    }
    printf("\n");
    fflush(stdout);
}
static void emit_skip(const char *op, const char *backend, const char *alg, long size, int sessions, const char *why) {
    char w[500]; snprintf(w, sizeof w, "%s", why); clean(w);
    printf("SKIP,%s,%s,%s,%ld,%d,%s\n", op, backend, alg, size, sessions, w); fflush(stdout);
}

/* ------------------------------------------------------------------ AES cell */
typedef struct { Sess s; const AesBackend *b; int dec; size_t n, aadn; uint8_t *aad, *in, *out, *raw_in, *raw_out; } AesThr;

static void fill(uint8_t *p, size_t n, uint32_t seed) { uint32_t x = seed * 2654435761u + 1; for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; p[i] = (uint8_t)x; } }

static int aes_step(Thr *t) {
    AesThr *a = t->u; uint8_t iv[12];
    a->s.ctr++;                                     /* fresh unique IV per call (decrypt: one fixed valid packet) */
    uint64_t c = a->dec ? 0 : a->s.ctr;
    build_iv(a->s.seed, c, iv);
    uint64_t save = a->s.ctr; a->s.ctr = c;
    int r = a->b->op(&a->s, a->dec, iv, a->aad, a->aadn, a->in, a->n, a->out);
    a->s.ctr = save;
    return r;
}

/* reference: fresh OpenSSL context, one call */
static int ossl_ref(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadn, const uint8_t *pt, size_t n, uint8_t *ct_tag) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l, ok;
    ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) == 1 &&
         (!aadn || EVP_EncryptUpdate(c, NULL, &l, aad, (int)aadn) == 1) &&
         EVP_EncryptUpdate(c, ct_tag, &l, pt, (int)n) == 1 && EVP_EncryptFinal_ex(c, ct_tag + n, &l) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, ct_tag + n) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

static void aes_cell(const AesBackend *b, const char *detail, int dec, size_t n, size_t aadn, int offset, int sessions, const char *label) {
    char align[16]; snprintf(align, sizeof align, "%s", offset ? "offset+1" : "aligned64");
    const char *dir = dec ? "dec" : "enc";
    AesThr *at = calloc((size_t)sessions, sizeof *at); Thr *th = calloc((size_t)sessions, sizeof *th);
    size_t cap = 2000000 / (size_t)sessions; if (cap < 1024) cap = 1024;
    char why[300] = ""; int bad = 0, opened = 0;
    if (!strncmp(b->name, "dma_", 4) && hal_aes_gcm_dma_profile_enabled()) hal_aes_gcm_dma_profile_reset();
    for (int i = 0; i < sessions; i++) {
        AesThr *a = &at[i]; a->b = b; a->dec = dec; a->n = n; a->aadn = aadn;
        for (int j = 0; j < 32; j++) a->s.key[j] = (uint8_t)(i * 37 + j * 11 + 1);
        for (int j = 0; j < 12; j++) a->s.seed[j] = (uint8_t)(0xA0 + i * 5 + j);
        if (posix_memalign((void **)&a->raw_in, 64, n + 16 + 192) || posix_memalign((void **)&a->raw_out, 64, n + 16 + 192)) { bad = 1; snprintf(why, sizeof why, "out of memory"); break; }
        a->in = a->raw_in + (offset ? 1 : 0); a->out = a->raw_out + (offset ? 1 : 0);
        a->aad = malloc(aadn ? aadn : 1); fill(a->aad, aadn, 7);
        if (b->open(&a->s, dec) != 0) { bad = 1; snprintf(why, sizeof why, "backend session setup failed"); break; }
        opened = i + 1;
        /* reference check, outside the timed loop: session 0's input and every session's own key */
        uint8_t *pt = malloc(n ? n : 1), *ref = malloc(n + 16), iv[12];
        fill(pt, n, 100 + (uint32_t)i);
        build_iv(a->s.seed, 0, iv);
        if (ossl_ref(a->s.key, iv, a->aad, aadn, pt, n, ref) != 0) { bad = 1; snprintf(why, sizeof why, "reference (OpenSSL) failed"); }
        else if (!dec) {
            memcpy(a->in, pt, n); memset(a->out, 0, n + 16);
            a->s.ctr = 0; int r = b->op(&a->s, 0, iv, a->aad, aadn, a->in, n, a->out);
            if (r != 0) { bad = 1; snprintf(why, sizeof why, "backend returned error %d on the check call (%s)", r, r == CRYPTO_ERR_UNSUPPORTED ? "UNSUPPORTED: request not served by this path" : "see log"); }
            else if (memcmp(a->out, ref, n + 16) != 0) { bad = 1; snprintf(why, sizeof why, "WRONG RESULT: output differs from the OpenSSL reference (ciphertext or tag)"); }
        } else {
            memcpy(a->in, ref, n + 16); memset(a->out, 0, n + 1);
            a->s.ctr = 0; int r = b->op(&a->s, 1, iv, a->aad, aadn, a->in, n, a->out);
            if (r != 0) { bad = 1; snprintf(why, sizeof why, "backend returned error %d on the decrypt check call", r); }
            else if (n && memcmp(a->out, pt, n) != 0) { bad = 1; snprintf(why, sizeof why, "WRONG RESULT: decrypted data differs from the plaintext"); }
        }
        free(pt); free(ref);
        if (bad) break;
        a->s.ctr = 0;
        thr_init(&th[i], aes_step, a, n, cap);
        if (!dec) fill(a->in, n, 5 + (uint32_t)i);
    }
    if (bad) {
        emit_skip("aes", label, "AES-256-GCM", (long)n, sessions, why);
    } else {
        for (int rep = 1; rep <= G.repeats; rep++) {
            if (G.queue) hal_hwq_reset_stats();
            RunRes r = run_threads(th, sessions);
            if (G.queue) hal_hwq_get_stats(&g_qst);
            if (r.err) { emit_skip("aes", label, "AES-256-GCM", (long)n, sessions, "a call failed during the timed run (hardware error?); cell discarded"); break; }
            emit_row("aes", label, detail, "AES-256-GCM", dir, n, aadn, sessions, align, rep, (double)r.bytes / r.wall / 1e6, "MB/s", &r, "pass", "");
        }
    }
    if (!bad && !strncmp(b->name, "dma_", 4) && hal_aes_gcm_dma_profile_enabled()) {   /* PQ_DMA_PROFILE=1: where one call's time goes in this cell */
        pq_dma_prof_t pr; char tag[96];
        hal_aes_gcm_dma_profile_get(&pr);
        snprintf(tag, sizeof tag, "%s %s %zu B x%d", label, dir, n, sessions);
        pq_prof_print(stderr, tag, &pr);
    }
    for (int i = 0; i < sessions; i++) {
        if (i < opened) b->close(&at[i].s);
        free(at[i].raw_in); free(at[i].raw_out); free(at[i].aad); free(th[i].lat);
    }
    free(at); free(th);
}

/* ------------------------------------------------------------------ Keccak cell */
typedef struct { int kb; int mode; size_t n, outlen; uint8_t *in, *out; EVP_MD_CTX *mc; hal_keccak_job job; } KecThr;
static const EVP_MD *kec_md(int mode) { return mode == KECCAK_MODE_SHA3_256 ? EVP_sha3_256() : EVP_shake128(); }
static int kec_do(int kb, KecThr *k, const uint8_t *in, uint8_t *out) {
    switch (kb) {
    case 0: return keccak_sw_hash(k->mode, in, k->n, out, k->outlen);
    case 1: {
        if (EVP_DigestInit_ex(k->mc, kec_md(k->mode), NULL) != 1 || EVP_DigestUpdate(k->mc, in, k->n) != 1) return -1;
        if (k->mode == KECCAK_MODE_SHA3_256) { unsigned l; return EVP_DigestFinal_ex(k->mc, out, &l) == 1 ? 0 : -1; }
        return EVP_DigestFinalXOF(k->mc, out, k->outlen) == 1 ? 0 : -1;
    }
    case 4: return hal_keccak_hash(k->mode, in, k->n, out, k->outlen);     /* keccak_hw_queue: no harness mutex, the HAL queue serialises */
    case 2: { pthread_mutex_lock(&g_hw_mu); int r = hal_keccak_hash(k->mode, in, k->n, out, k->outlen); pthread_mutex_unlock(&g_hw_mu); return r; }
    default: {
        pthread_mutex_lock(&g_hw_mu);      /* the Keccak HAL has its own lock file; only the in-process queue is needed */
        int r = hal_keccak_submit(&k->job, k->mode, in, k->n, out, k->outlen);
        if (r == 0) r = hal_keccak_wait(&k->job);
        pthread_mutex_unlock(&g_hw_mu); return r;
    }
    }
}
static int kec_step(Thr *t) { KecThr *k = t->u; return kec_do(k->kb, k, k->in, k->out); }

static void kec_cell(int kb, const char *name, const char *detail, int mode, size_t n, int sessions) {
    const char *alg = mode == KECCAK_MODE_SHA3_256 ? "SHA3-256" : "SHAKE128";
    KecThr *kt = calloc((size_t)sessions, sizeof *kt); Thr *th = calloc((size_t)sessions, sizeof *th);
    size_t cap = 2000000 / (size_t)sessions; char why[300] = ""; int bad = 0;
    hal_keccak_stats s0 = {0}, s1 = {0}; if (KEC_BACKENDS[kb].hw) hal_keccak_get_stats(&s0);
    for (int i = 0; i < sessions; i++) {
        KecThr *k = &kt[i]; k->kb = kb; k->mode = mode; k->n = n; k->outlen = 32;
        if (posix_memalign((void **)&k->in, 64, n + 64) || posix_memalign((void **)&k->out, 64, 1024)) abort();
        fill(k->in, n, 900 + (uint32_t)i); k->mc = EVP_MD_CTX_new();
        uint8_t ref[64], got[64];
        memset(got, 0, sizeof got);
        if (keccak_sw_hash(mode, k->in, n, ref, 32) != 0) { bad = 1; snprintf(why, sizeof why, "software reference failed"); break; }
        if (kec_do(kb, k, k->in, got) != 0) { bad = 1; snprintf(why, sizeof why, "backend returned an error on the check call"); break; }
        if (memcmp(ref, got, 32) != 0) { bad = 1; snprintf(why, sizeof why, "WRONG RESULT: digest differs from the software sponge"); break; }
        uint8_t o3[64]; unsigned l = 0; if (EVP_Digest(k->in, n, o3, &l, EVP_sha3_256(), NULL) == 1 && mode == KECCAK_MODE_SHA3_256 && memcmp(o3, ref, 32) != 0) { bad = 1; snprintf(why, sizeof why, "software sponge differs from OpenSSL SHA3-256 (reference itself wrong)"); break; }
        thr_init(&th[i], kec_step, k, n, cap);
    }
    if (bad) emit_skip("keccak", name, alg, (long)n, sessions, why);
    else for (int rep = 1; rep <= G.repeats; rep++) {
        if (G.queue) hal_keccak_hwq_reset_stats();
        RunRes r = run_threads(th, sessions);
        if (G.queue) hal_keccak_hwq_get_stats(&g_qst);
        char note[160] = "";
        if (r.err) { emit_skip("keccak", name, alg, (long)n, sessions, "a call failed during the timed run; cell discarded"); break; }
        if (KEC_BACKENDS[kb].hw) {
            hal_keccak_get_stats(&s1);
            snprintf(note, sizeof note, "hw_calls=%lu sw_calls=%lu hw_fail=%lu hw_busy=%lu", s1.hw_calls - s0.hw_calls, s1.sw_calls - s0.sw_calls, s1.hw_fail - s0.hw_fail, s1.hw_busy - s0.hw_busy);
            if (s1.hw_fail != s0.hw_fail || s1.sw_calls != s0.sw_calls || s1.hw_busy != s0.hw_busy || s1.hw_calls - s0.hw_calls < r.ops) {
                char w[300]; snprintf(w, sizeof w, "not all calls ran on the FPGA (%s); numbers would not be hardware numbers, cell discarded", note);
                emit_skip("keccak", name, alg, (long)n, sessions, w); break;
            }
        }
        emit_row("keccak", name, detail, alg, "hash", n, 0, sessions, "aligned64", rep, (double)r.bytes / r.wall / 1e6, "MB/s", &r, "pass", note);
    }
    for (int i = 0; i < sessions; i++) { free(kt[i].in); free(kt[i].out); EVP_MD_CTX_free(kt[i].mc); free(th[i].lat); }
    free(kt); free(th);
}

/* ------------------------------------------------------------------ PQ cell (liboqs) */
#ifdef HAVE_OQS
typedef struct { int op; OQS_KEM *kem; OQS_SIG *sig; uint8_t *pk, *sk, *ct, *ss, *ss2, *sg, *msg; size_t siglen; } PqThr;
static int pq_step(Thr *t) {
    PqThr *p = t->u; size_t l;
    switch (p->op) {
    case 0: return OQS_KEM_keypair(p->kem, p->pk, p->sk) == OQS_SUCCESS ? 0 : -1;
    case 1: return OQS_KEM_encaps(p->kem, p->ct, p->ss, p->pk) == OQS_SUCCESS ? 0 : -1;
    case 2: return OQS_KEM_decaps(p->kem, p->ss2, p->ct, p->sk) == OQS_SUCCESS ? 0 : -1;
    case 3: return OQS_SIG_keypair(p->sig, p->pk, p->sk) == OQS_SUCCESS ? 0 : -1;
    case 4: return OQS_SIG_sign(p->sig, p->sg, &l, p->msg, 64, p->sk) == OQS_SUCCESS ? 0 : -1;
    default: return OQS_SIG_verify(p->sig, p->msg, 64, p->sg, p->siglen, p->pk) == OQS_SUCCESS ? 0 : -1;
    }
}
static void pq_cells(const char *op, const char *backend, const char *detail) {
    int is_kem = !strcmp(op, "kem"); const char *alg = is_kem ? "ML-KEM-768" : "ML-DSA-65";
    PqThr p; memset(&p, 0, sizeof p);
    if (is_kem) { p.kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); if (!p.kem) { emit_skip(op, backend, alg, 0, 1, "ML-KEM-768 not enabled in this liboqs build"); return; } }
    else        { p.sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);  if (!p.sig) { emit_skip(op, backend, alg, 0, 1, "ML-DSA-65 not enabled in this liboqs build"); return; } }
    size_t pkl = is_kem ? p.kem->length_public_key : p.sig->length_public_key, skl = is_kem ? p.kem->length_secret_key : p.sig->length_secret_key;
    size_t ctl = is_kem ? p.kem->length_ciphertext : 0, ssl = is_kem ? p.kem->length_shared_secret : 0, sgl = is_kem ? 0 : p.sig->length_signature;
    p.pk = malloc(pkl); p.sk = malloc(skl); p.ct = malloc(ctl + 1); p.ss = malloc(ssl + 1); p.ss2 = malloc(ssl + 1); p.sg = malloc(sgl + 1); p.msg = malloc(64); fill(p.msg, 64, 3);
    int ok;
    if (is_kem) ok = OQS_KEM_keypair(p.kem, p.pk, p.sk) == OQS_SUCCESS && OQS_KEM_encaps(p.kem, p.ct, p.ss, p.pk) == OQS_SUCCESS &&
                     OQS_KEM_decaps(p.kem, p.ss2, p.ct, p.sk) == OQS_SUCCESS && memcmp(p.ss, p.ss2, ssl) == 0;
    else {
        size_t l = 0; ok = OQS_SIG_keypair(p.sig, p.pk, p.sk) == OQS_SUCCESS && OQS_SIG_sign(p.sig, p.sg, &l, p.msg, 64, p.sk) == OQS_SUCCESS &&
                           OQS_SIG_verify(p.sig, p.msg, 64, p.sg, l, p.pk) == OQS_SUCCESS;
        p.siglen = l;
        if (ok) { p.msg[0] ^= 1; ok = OQS_SIG_verify(p.sig, p.msg, 64, p.sg, l, p.pk) != OQS_SUCCESS; p.msg[0] ^= 1; }   /* tampered message must fail */
    }
    const char *names[2][3] = { { "keygen", "encaps", "decaps" }, { "keygen", "sign", "verify" } };
    if (!ok) { for (int o = 0; o < 3; o++) emit_skip(op, backend, alg, 0, 1, "WRONG RESULT: round trip check failed"); }
    else for (int o = 0; o < 3; o++) {
        p.op = (is_kem ? 0 : 3) + o;
        Thr t; thr_init(&t, pq_step, &p, 1, 1 << 20);
        hal_keccak_stats s0 = {0}, s1 = {0}; int hwon = !strcmp(backend, "liboqs_keccak_hw");
        if (hwon) hal_keccak_get_stats(&s0);
        for (int rep = 1; rep <= G.repeats; rep++) {
            RunRes r = run_threads(&t, 1);
            if (r.err) { emit_skip(op, backend, alg, 0, 1, "a call failed during the timed run"); break; }
            char note[160] = "";
            if (hwon) { hal_keccak_get_stats(&s1); snprintf(note, sizeof note, "hw_calls=%lu sw_calls=%lu hw_fail=%lu hw_busy=%lu", s1.hw_calls - s0.hw_calls, s1.sw_calls - s0.sw_calls, s1.hw_fail - s0.hw_fail, s1.hw_busy - s0.hw_busy); }
            emit_row(op, backend, detail, alg, names[is_kem ? 0 : 1][o], 0, 0, 1, "n/a", rep, (double)r.ops / r.wall, "ops/s", &r, "pass", note);
        }
        free(t.lat);
    }
    free(p.pk); free(p.sk); free(p.ct); free(p.ss); free(p.ss2); free(p.sg); free(p.msg);
    if (p.kem) { OQS_KEM_free(p.kem); }
    if (p.sig) { OQS_SIG_free(p.sig); }
}
#endif

/* ------------------------------------------------------------------ CLI */
static int csv_sizes(const char *s, size_t *out, int max) { int n = 0; char *c = strdup(s), *sv, *t; for (t = strtok_r(c, ",", &sv); t && n < max; t = strtok_r(NULL, ",", &sv)) out[n++] = (size_t)strtoull(t, NULL, 10); free(c); return n; }

/* liboqs build flags as compiled into the oqsconfig.h this binary saw (the liboqs that is linked) */
#ifdef HAVE_OQS
#define BF(m) (OQS_IS_SET_##m ? "ON" : "off")
#ifdef OQS_DIST_BUILD
#define OQS_IS_SET_OQS_DIST_BUILD 1
#else
#define OQS_IS_SET_OQS_DIST_BUILD 0
#endif
#ifdef OQS_USE_OPENSSL
#define OQS_IS_SET_OQS_USE_OPENSSL 1
#else
#define OQS_IS_SET_OQS_USE_OPENSSL 0
#endif
#ifdef OQS_USE_ARM_NEON_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_ARM_NEON_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_ARM_NEON_INSTRUCTIONS 0
#endif
#ifdef OQS_USE_ARM_AES_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_ARM_AES_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_ARM_AES_INSTRUCTIONS 0
#endif
#ifdef OQS_USE_ARM_SHA2_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_ARM_SHA2_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_ARM_SHA2_INSTRUCTIONS 0
#endif
#ifdef OQS_USE_ARM_SHA3_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_ARM_SHA3_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_ARM_SHA3_INSTRUCTIONS 0
#endif
#ifdef OQS_USE_AES_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_AES_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_AES_INSTRUCTIONS 0
#endif
#ifdef OQS_USE_SHA2_INSTRUCTIONS
#define OQS_IS_SET_OQS_USE_SHA2_INSTRUCTIONS 1
#else
#define OQS_IS_SET_OQS_USE_SHA2_INSTRUCTIONS 0
#endif
/* the unaccelerated liboqs of tools/build_liboqs.sh: a native (not dist) build, no OpenSSL, none of the dedicated AES/SHA-2/SHA-3 instruction paths compiled in */
#define OQS_BASELINE_BUILD (!OQS_IS_SET_OQS_DIST_BUILD && !OQS_IS_SET_OQS_USE_OPENSSL && !OQS_IS_SET_OQS_USE_ARM_AES_INSTRUCTIONS && !OQS_IS_SET_OQS_USE_ARM_SHA2_INSTRUCTIONS && \
                            !OQS_IS_SET_OQS_USE_ARM_SHA3_INSTRUCTIONS && !OQS_IS_SET_OQS_USE_AES_INSTRUCTIONS && !OQS_IS_SET_OQS_USE_SHA2_INSTRUCTIONS)
#endif

static void do_list(void) {
    char why[500], det[400]; struct utsname u; uname(&u);
    int ok = sodium_init() >= 0; (void)ok;
    snprintf(g_sw_name, sizeof g_sw_name, "%s", hal_sw_aes_backend_name());
    printf("INFO,board,%s\nINFO,machine,%s\nINFO,soc_host,%d\nINFO,hal_sw_aes_backend,%s\n", G.board, u.machine, soc_host(), g_sw_name);
    printf("INFO,libsodium,%s\nINFO,openssl_runtime,%s\nINFO,openssl_headers,%s\n", sodium_version_string(), OpenSSL_version(OPENSSL_VERSION), OPENSSL_VERSION_TEXT);
#ifdef HAVE_WOLFSSL
    printf("INFO,wolfssl,%s\n", LIBWOLFSSL_VERSION_STRING);
#else
    printf("INFO,wolfssl,not built in\n");
#endif
    printf("INFO,baseline,%s\n", pq_sw_baseline_describe());
#ifdef HAVE_OQS
    printf("INFO,liboqs,%s\n", OQS_VERSION_TEXT);
    printf("INFO,liboqs_build,DIST_BUILD=%s OPENSSL=%s ARM_NEON=%s ARM_AES=%s ARM_SHA2=%s ARM_SHA3=%s X86_AES=%s X86_SHA2=%s\n",
           BF(OQS_DIST_BUILD), BF(OQS_USE_OPENSSL), BF(OQS_USE_ARM_NEON_INSTRUCTIONS), BF(OQS_USE_ARM_AES_INSTRUCTIONS),
           BF(OQS_USE_ARM_SHA2_INSTRUCTIONS), BF(OQS_USE_ARM_SHA3_INSTRUCTIONS), BF(OQS_USE_AES_INSTRUCTIONS), BF(OQS_USE_SHA2_INSTRUCTIONS));
    printf("INFO,liboqs_baseline,%s\n", OQS_BASELINE_BUILD ? "yes" : "no");
#else
    printf("INFO,liboqs,not built in\n");
#endif
    printf("INFO,compiler,%s\n", __VERSION__);
    for (size_t i = 0; i < N_AES; i++) {
        why[0] = 0; det[0] = 0; int a = AES_BACKENDS[i].avail(why, sizeof why, det, sizeof det); clean(why); clean(det);
        printf("BACKEND,aes,%s,%d,%s,%s\n", AES_BACKENDS[i].name, a, why, det);
    }
    for (size_t i = 0; i < N_KEC; i++) {
        why[0] = 0; det[0] = 0; int a = KEC_BACKENDS[i].avail(why, sizeof why, det, sizeof det); clean(why); clean(det);
        printf("BACKEND,keccak,%s,%d,%s,%s\n", KEC_BACKENDS[i].name, a, why, det);
    }
    const char *pqb[] = { "liboqs_sw", "liboqs_keccak_hw", "liboqs_sw_accel" };
    for (int i = 0; i < 3; i++) for (int o = 0; o < 2; o++) {
        why[0] = 0; det[0] = 0; int a = pq_avail(pqb[i], why, sizeof why, det, sizeof det); clean(why); clean(det);
        printf("BACKEND,%s,%s,%d,%s,%s\n", o ? "sig" : "kem", pqb[i], a, why, det);
    }
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: pqbench list|run --board pc|kr260|kr260_combined|pynqz2 ...\n"); return 2; }
    const char *cmd = argv[1], *op = "aes", *backend = "", *sizes_s = "16,64,256,1024,4096,16384,65536", *sess_s = "1", *variants = "enc:0:a", *algos = "SHA3-256,SHAKE128";
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
        if (!strcmp(a, "--board")) { G.board = v; i++; }
        else if (!strcmp(a, "--op")) { op = v; i++; }
        else if (!strcmp(a, "--backend")) { backend = v; i++; }
        else if (!strcmp(a, "--sizes")) { sizes_s = v; i++; }
        else if (!strcmp(a, "--sessions")) { sess_s = v; i++; }
        else if (!strcmp(a, "--variants")) { variants = v; i++; }
        else if (!strcmp(a, "--algos")) { algos = v; i++; }
        else if (!strcmp(a, "--seconds")) { G.seconds = atof(v); i++; }
        else if (!strcmp(a, "--repeats")) { G.repeats = atoi(v); i++; }
        else if (!strcmp(a, "--queue")) { G.queue = 1; }
        else { fprintf(stderr, "pqbench: unknown option %s\n", a); return 2; }
    }
    if (strcmp(G.board, "pc") && !pq_board_find(G.board)) { fprintf(stderr, "pqbench: --board must be pc|kr260|kr260_combined|pynqz2\n"); return 2; }
    /* The benchmark measures the hardware itself: a calibrated board preset must not send small calls to software (hal/hw_queue.h)
     * or change who waits, or the next calibration would be fed its own policy. Old behaviour, whatever the environment says. */
    if (G.queue) unsetenv("PQ_HW_QUEUE");        /* --queue: explicit opt-in, the board config's thresholds apply (also against an inherited PQ_HW_QUEUE=0) */
    else setenv("PQ_HW_QUEUE", "0", 1);
    if (sodium_init() < 0) { fprintf(stderr, "pqbench: sodium_init failed\n"); return 3; }
    snprintf(g_sw_name, sizeof g_sw_name, "%s", hal_sw_aes_backend_name());
    if (!strcmp(cmd, "list")) { do_list(); return 0; }
    if (strcmp(cmd, "run")) { fprintf(stderr, "pqbench: unknown command %s\n", cmd); return 2; }
    if (G.queue && ((strcmp(op, "aes") || strcmp(backend, "hw_queue")) && (strcmp(op, "keccak") || strcmp(backend, "keccak_hw_queue")))) {
        fprintf(stderr, "pqbench: --queue only runs --op aes --backend hw_queue or --op keccak --backend keccak_hw_queue\n"); return 2;
    }
    fprintf(stderr, "[pqbench] queue=%s board=%s op=%s backend=%s HAL software AES backend: %s\n", G.queue ? "ON" : "off", G.board, op, backend, g_sw_name);

    size_t sizes[16], sess[16]; int ns = csv_sizes(sizes_s, sizes, 16), nss = csv_sizes(sess_s, sess, 16);
    char why[500] = "", det[400] = "";

    if (!strcmp(op, "aes")) {
        const AesBackend *b = NULL; for (size_t i = 0; i < N_AES; i++) if (!strcmp(AES_BACKENDS[i].name, backend)) b = &AES_BACKENDS[i];
        if (!b) { fprintf(stderr, "pqbench: unknown aes backend %s\n", backend); return 2; }
        if (!b->avail(why, sizeof why, det, sizeof det)) { emit_skip("aes", backend, "AES-256-GCM", -1, 0, why); return 0; }
        if (!strcmp(backend, "openssl") && !pq_sw_baseline_mode()) { fprintf(stderr, "pqbench: the baseline row \"openssl\" must not run with PQ_ACCEL=1\n"); return 2; }
        if ((!strcmp(backend, "openssl_accel") || !strcmp(backend, "openssl_scalar")) && pq_sw_baseline_mode()) { fprintf(stderr, "pqbench: %s needs PQ_ACCEL=1 in the environment (otherwise the baseline mask applies)\n", backend); return 2; }
        if (!strcmp(backend, "openssl_scalar")) { const char *e = getenv("OPENSSL_armcap"); if (!e || strcmp(e, "0")) { fprintf(stderr, "pqbench: openssl_scalar needs OPENSSL_armcap=0 in the environment\n"); return 2; } }
        char *vs = strdup(variants), *sv, *tok;
        for (tok = strtok_r(vs, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
            char d[8]; unsigned aad; char al; if (sscanf(tok, "%7[a-z]:%u:%c", d, &aad, &al) != 3) { fprintf(stderr, "bad variant %s\n", tok); return 2; }
            for (int s = 0; s < ns; s++) for (int k = 0; k < nss; k++) aes_cell(b, det, !strcmp(d, "dec"), sizes[s], aad, al == 'u', (int)sess[k], backend);
        }
        free(vs);
    } else if (!strcmp(op, "keccak")) {
        int kb = -1; for (size_t i = 0; i < N_KEC; i++) if (!strcmp(KEC_BACKENDS[i].name, backend)) kb = (int)i;
        if (kb < 0) { fprintf(stderr, "pqbench: unknown keccak backend %s\n", backend); return 2; }
        if (!KEC_BACKENDS[kb].avail(why, sizeof why, det, sizeof det)) { emit_skip("keccak", backend, "SHA3-256+SHAKE128", -1, 0, why); return 0; }
        char *as = strdup(algos), *sv, *tok;
        for (tok = strtok_r(as, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
            int mode = !strcmp(tok, "SHA3-256") ? KECCAK_MODE_SHA3_256 : KECCAK_MODE_SHAKE128;
            for (int s = 0; s < ns; s++) for (int k = 0; k < nss; k++) kec_cell(kb, backend, det, mode, sizes[s], (int)sess[k]);
        }
        free(as);
        if (KEC_BACKENDS[kb].hw || KEC_BACKENDS[kb].avail == kec_hwq_avail) hal_keccak_shutdown();
    } else if (!strcmp(op, "kem") || !strcmp(op, "sig")) {
#ifdef HAVE_OQS
        if (!pq_avail(backend, why, sizeof why, det, sizeof det)) { emit_skip(op, backend, !strcmp(op, "kem") ? "ML-KEM-768" : "ML-DSA-65", 0, 1, why); return 0; }
#ifdef HAVE_OQS_SHA3_CB
        if (!strcmp(backend, "liboqs_keccak_hw")) { if (oqs_sha3_hw_install(KECCAK_BACKEND_HW) != KECCAK_BACKEND_HW) { emit_skip(op, backend, "-", 0, 1, "Keccak HAL fell back to software at install"); return 0; } }
#endif
        OQS_init();
        pq_cells(op, backend, det);
        if (!strcmp(backend, "liboqs_keccak_hw")) hal_keccak_shutdown();
#else
        pq_avail(backend, why, sizeof why, det, sizeof det); emit_skip(op, backend, "-", 0, 1, why);
#endif
    } else { fprintf(stderr, "pqbench: unknown op %s\n", op); return 2; }
    return 0;
}
