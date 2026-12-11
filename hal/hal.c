/*
 * hal/hal.c
 * Routes AES-GCM operations to the SW or the HW (FPGA) backend. SW (aes_gcm_sw.c) is OpenSSL EVP in the baseline builds
 * (OpenSSL compiled in, -DHAL_SW_AES_OPENSSL: every Makefile build where <openssl/evp.h> exists), libsodium only without OpenSSL.
 * Team C calls hal_aes_gcm_encrypt/decrypt and never knows which ran.
 *
 * BACKEND_HW has two hardware paths that drive the SAME accelerator register
 * file: AXI-Lite (per-block register I/O, lowest latency) and DMA (stream mode,
 * best for larger messages). hal.c picks one per call by message size:
 *
 *   pt_len + aad_len <  threshold  -> AXI-Lite
 *   pt_len + aad_len >= threshold  -> DMA
 *
 * (decrypt: the plaintext length ct_len - 16 is used.) The threshold is
 * HAL_DMA_MIN_BYTES_DEFAULT (17) with the uncached DMA buffer, and HAL_DMA_MIN_BYTES_CACHED (128) once the DMA
 * backend reports cached buffer mode (the kr260_combined default, AES_GCM_DMA_CACHED in aes_gcm_dma.c; applied right
 * after the first successful DMA probe). AES_GCM_DMA_MIN_BYTES overrides both at run time (read once, on the first
 * BACKEND_HW call; 0 = always DMA). If the DMA backend cannot initialise (no /dev/udmabuf0, sync_mode
 * not 2, mapping fails), or the request does not fit its buffer, the call is
 * served by AXI-Lite; if that cannot serve it either, by SW. The first DMA
 * initialisation failure is logged once to stderr and DMA is then not tried
 * again in this process.
 *
 * If a hardware path returns CRYPTO_ERR_BACKEND (timeout, STATUS.ERR, DMA error) the accelerator is considered
 * failed: that call and all later ones are served by SW (the failed call left seq_num untouched and its output
 * wiped, so the SW retry is safe). There is no accelerator reset sequence (F5), so the HAL RE-PROBES it with a
 * backoff instead of trusting it again at once: the first retry 1 s after the failure, then 2, 4, 8, 16 and 30 s
 * (cap) after each failed probe. A probe is the same known-answer test as hal_aes_gcm_hw_probe(); it runs only
 * inside a BACKEND_HW call that already holds the hardware lock, i.e. between jobs, never under one (a call that
 * finds the accelerator busy is served by SW without probing). A passing probe returns AES to the hardware and
 * resets the backoff. Only BACKEND_HW sessions ever reach this code, so a software-only build is unaffected.
 * AES_GCM_REPROBE=0 restores the old "SW for the rest of the process" behaviour.
 *
 * Bounded-wait queue (hal/hw_queue.h, settings in hal/board_config.h PQ_HWQ_*_AES_*, calibrated by tools/calibrate_thresholds.py): a
 * BACKEND_HW call below the size threshold is served by SW; one that finds the accelerator busy waits for it only when
 * (expected queue wait + hardware time) < the SW time for its size, never longer than the hard cap; otherwise SW. PQ_HW_QUEUE=0, or a
 * preset that is not calibrated, keeps the old rule below. Counters: hal_hwq_get_stats().
 *
 * Because both paths share one register file, ONE mutex (pthread_mutex_trylock)
 * covers both: a call that finds the accelerator busy and is not queued (see above) is served by the SW backend
 * instead of waiting. The register file and the DMA buffer are also shared between PROCESSES, so the mutex is
 * followed by a non-blocking flock() on /run/aes_gcm_hw.lock (env AES_GCM_LOCKFILE overrides): both are held for
 * the whole hardware call and released in reverse order. A lock held by another process, or a lock file that
 * cannot be opened, also sends the call to the SW backend (see hal_hw_lock_try below). SW and HW produce identical output (tests/test_hal_equiv).
 * This protects the accelerator, not the session: a session_ctx_t must still be
 * used by one thread at a time (seq_num is not atomic).
 */

#define _GNU_SOURCE
#include <pthread.h>
#include "hal.h"
#include "pq_percall.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <time.h>
#include <sodium.h>
#include "aes_gcm_dma.h"
#include "fpga_state.h"
#include "board_config.h"
#include "hw_queue.h"
#include "hal_timing.h"

/* PQ_STATS=1 (demo UI): call-to-result time per path that served the call (hal_timing.h). Off: one atomic load. */
enum { HT_AES_AXIL, HT_AES_DMA, HT_AES_SW, HT_AES_N };
static ht_slot g_ht_aes[HT_AES_N] = {
    [HT_AES_AXIL] = { .engine = "aes", .backend = "axil" },
    [HT_AES_DMA]  = { .engine = "aes", .backend = "dma" },
    [HT_AES_SW]   = { .engine = "aes", .backend = "software" },
};
#define SERVED(x) do { if (served) *served = (x); } while (0)

/* Measured on the board (stage 3b, docs/hw_runs/*_hd_part2/part3_threshold_*.txt, median of 200 interleaved calls):
 * AXI-Lite costs ~2 us per 16-byte block (5.2 us for 16 B, 7.2 us for 17..32 B, 9.2 us for 33..48 B), DMA stays at
 * ~5.75 us. AXI-Lite wins at 16 B (by 0.5 us; 1.0 us with 16 B of AAD), DMA wins from 17 B (by 1.45 us). */
#define HAL_DMA_MIN_BYTES_DEFAULT 17
/* Cached DMA buffer mode (KR260 combined, docs/hw_runs/20261121_kr260_combined/k12/k12_sweep.log, median of 1000 calls each,
 * AXI-Lite vs DMA called directly): 16 B 6.6 vs 19.1 us, 64 B 13.3 vs 19.2, 128 B 22.5 vs 19.4, 256 B 40.4 vs 20.0. The DMA's
 * fixed cost rises to ~19 us (three sysfs cache-maintenance writes per call), so the crossover moves to ~105 B; rounded up. */
#define HAL_DMA_MIN_BYTES_CACHED 128

static pthread_mutex_t   g_hw_lock = PTHREAD_MUTEX_INITIALIZER;
static hal_hw_encrypt_fn g_hw_enc  = hal_aes_gcm_hw_encrypt;    /* AXI-Lite */
static hal_hw_decrypt_fn g_hw_dec  = hal_aes_gcm_hw_decrypt;
/* NULL = the real DMA backend: polling, or interrupt-driven when AES_GCM_DMA_IRQ=1 and the engine's UIO device exists
 * (g_dma_irq_use, decided in load_config). The test hooks store stand-ins here. */
static hal_hw_encrypt_fn g_dma_enc;
static hal_hw_decrypt_fn g_dma_dec;
static hal_dma_init_fn   g_dma_init;
static int               g_dma_irq_use;
static hal_hw_encrypt_fn dma_enc_fn(void) { return g_dma_enc ? g_dma_enc : g_dma_irq_use ? hal_aes_gcm_dma_irq_encrypt : hal_aes_gcm_dma_encrypt; }
static hal_hw_decrypt_fn dma_dec_fn(void) { return g_dma_dec ? g_dma_dec : g_dma_irq_use ? hal_aes_gcm_dma_irq_decrypt : hal_aes_gcm_dma_decrypt; }
static int               dma_init_call(void) { return g_dma_init ? g_dma_init() : hal_aes_gcm_dma_init(); }

/* The state below is only touched while g_hw_lock is held (and by the test hooks). */
enum { DMA_UNPROBED, DMA_OK, DMA_UNAVAILABLE };
static int    g_dma_state = DMA_UNPROBED;
static int    g_hw_failed;     /* a hardware path timed out / reported an error: SW until a re-probe passes */
/* Re-probe backoff (all under g_hw_lock). Times are milliseconds on g_now_ms (CLOCK_MONOTONIC unless a test sets one). */
#define HAL_REPROBE_FIRST_MS 1000
#define HAL_REPROBE_CAP_MS   30000
static int      g_reprobe_on = 1;
static uint64_t g_reprobe_next_ms;
static uint64_t g_reprobe_interval_ms = HAL_REPROBE_FIRST_MS;
static unsigned g_reprobe_count;
static uint64_t real_now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u; }
static uint64_t (*g_now_ms)(void) = real_now_ms;
void hal_set_clock_for_test(uint64_t (*now_ms)(void)) { g_now_ms = now_ms ? now_ms : real_now_ms; }
unsigned hal_reprobe_count(void) { return g_reprobe_count; }
static _Atomic int g_hw_attached = 1;   /* 0 while the AES-GCM bitstream is not (known to be) loaded */
/* The loader state is consulted before the FIRST hardware call even when nothing probed first (a program that sets
 * BACKEND_HW and encrypts at once): fpga_state_is("aes") == 0 (another design, or "combined" on a non-combined board
 * preset) detaches before /dev/mem is opened. Once only, so records never read the file; a probe counts as the check. */
static _Atomic int g_state_checked;
static void state_check_locked(void) {
    if (atomic_exchange(&g_state_checked, 1)) return;
    if (fpga_state_is("aes") == 0) {
        atomic_store(&g_hw_attached, 0);
        fprintf(stderr, "hal: %s says the AES-GCM design is not loaded - using the software backend\n", fpga_state_path());
    }
}
static int    g_cfg_loaded;
static size_t g_dma_min = HAL_DMA_MIN_BYTES_DEFAULT;
static int    g_dma_min_env;     /* 1 = AES_GCM_DMA_MIN_BYTES gave the threshold (the cached-mode default does not apply) */

/* Bounded-wait queue in front of the accelerator (see hal_hwq_* in hal.h). */
static pq_hwq_t g_aes_q = PQ_HWQ_INIT;
static const pq_hwq_cfg_t *aes_q_board_cfg(void) { const pq_board_t *b = pq_board_get(); return b ? &b->aes_q : NULL; }
void hal_hwq_get_stats(pq_hwq_stats_t *out) { hwq_get_stats(&g_aes_q, out); }
void hal_hwq_reset_stats(void) { hwq_reset_stats(&g_aes_q); }
void hal_hwq_set_cfg_for_test(const pq_hwq_cfg_t *cfg) { hwq_set_cfg(&g_aes_q, cfg); }
void hal_hwq_unresolve_for_test(void) { hwq_unresolve(&g_aes_q); }

/* Per-process counters of which path served each call (hal_get_stats). A call is counted for the path
 * that handled it, including a CRYPTO_ERR_AUTH result; calls a path gave up on (UNSUPPORTED, BACKEND)
 * are counted for the path that finally served them. */
static _Atomic uint64_t g_stat[HAL_STAT_COUNT_];
#define STAT(i) atomic_fetch_add_explicit(&g_stat[i], 1, memory_order_relaxed)

void hal_get_stats(hal_stats_t *out) {
    out->axi_enc = atomic_load(&g_stat[0]);  out->axi_dec = atomic_load(&g_stat[1]);
    out->dma_enc = atomic_load(&g_stat[2]);  out->dma_dec = atomic_load(&g_stat[3]);
    out->sw_fallback_enc = atomic_load(&g_stat[4]); out->sw_fallback_dec = atomic_load(&g_stat[5]);
    out->sw_enc = atomic_load(&g_stat[6]);   out->sw_dec = atomic_load(&g_stat[7]);
    out->hw_busy_fallbacks = atomic_load(&g_stat[8]);
    out->xproc_busy_fallbacks = atomic_load(&g_stat[9]);
}
void hal_reset_stats(void) { for (int i = 0; i < HAL_STAT_COUNT_; i++) atomic_store(&g_stat[i], 0); }

/* ---- cross-process lock -------------------------------------------------------------------------------------
 * g_hw_lock only excludes threads of this process. flock() is taken second, on a descriptor opened lazily
 * (always under g_hw_lock, so thread-safe) and kept for the process lifetime. flock() locks belong to the open
 * file description, which a fork() child shares with its parent, so the child handler below closes the
 * descriptor and the child reopens its own. The kernel drops the lock when the holder dies (kill -9 included). */
#ifndef HAL_LOCKFILE_DEFAULT
#define HAL_LOCKFILE_DEFAULT "/run/aes_gcm_hw.lock"
#endif
enum { LK_UNOPENED, LK_OPEN, LK_FAILED };
static int g_lk_state = LK_UNOPENED;
static int g_lk_fd = -1;
static int g_lk_enabled = 1;
static int g_lk_flocked;            /* the flock is held (not in single-owner mode); under g_hw_lock */
static pthread_once_t g_atfork_once = PTHREAD_ONCE_INIT;

static void lk_reset(void) {
    if (g_lk_fd >= 0) close(g_lk_fd);
    g_lk_fd = -1;
    g_lk_state = LK_UNOPENED;
    g_lk_flocked = 0;
}
static void atfork_child(void) {
    /* only the forking thread survives: g_hw_lock may have been copied in a locked state */
    pthread_mutex_t fresh = PTHREAD_MUTEX_INITIALIZER;
    g_hw_lock = fresh;
    lk_reset();                 /* closing our copy does not release the parent's lock */
}
static void atfork_register(void) { pthread_atfork(NULL, NULL, atfork_child); }

/* Caller holds g_hw_lock. 0 = flock held, otherwise HAL_LOCK_BUSY_PROC / HAL_LOCK_UNAVAIL. */
static int xproc_lock(void) {
#ifdef HAL_NO_XPROC_LOCK
    return 0;                   /* test builds only: proves the cross-process test detects interleaving */
#else
    if (!g_lk_enabled) return 0;
    if (pq_single_owner_cfg())           /* lifetime lock (hal/pq_percall.h): taken once per process; the in-process mutex serialises threads, no per-call flock.
                                          * Held by another process (or a forked child): software, never the registers */
        return pq_owner_aes() ? 0 : HAL_LOCK_BUSY_PROC;
    if (g_lk_state == LK_UNOPENED) {
        pthread_once(&g_atfork_once, atfork_register);
        const char *path = getenv("AES_GCM_LOCKFILE");
        if (!path || !*path) path = HAL_LOCKFILE_DEFAULT;
        g_lk_fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (g_lk_fd < 0) {
            fprintf(stderr, "hal: cannot open lock file %s (%s); BACKEND_HW calls use the SW backend\n", path, strerror(errno));
            g_lk_state = LK_FAILED;
        } else g_lk_state = LK_OPEN;
    }
    if (g_lk_state != LK_OPEN) return HAL_LOCK_UNAVAIL;
    int r;
    do r = flock(g_lk_fd, LOCK_EX | LOCK_NB); while (r < 0 && errno == EINTR);
    if (r == 0) g_lk_flocked = 1;
    return r == 0 ? 0 : (errno == EWOULDBLOCK ? HAL_LOCK_BUSY_PROC : HAL_LOCK_UNAVAIL);
#endif
}
static void xproc_unlock(void) {
#ifndef HAL_NO_XPROC_LOCK
    if (g_lk_flocked) { g_lk_flocked = 0; flock(g_lk_fd, LOCK_UN); }
#endif
}

int hal_hw_lock_try(void) {
    if (pthread_mutex_trylock(&g_hw_lock) != 0) return HAL_LOCK_BUSY_THREAD;
    int r = xproc_lock();
    if (r != 0) pthread_mutex_unlock(&g_hw_lock);
    return r;
}
void hal_hw_unlock(void) {
    xproc_unlock();
    pthread_mutex_unlock(&g_hw_lock);
}
void hal_hw_lock_reset_for_test(int enable) { lk_reset(); g_lk_enabled = enable; }

static void load_config(void) {
    g_cfg_loaded = 1;
    g_dma_min = HAL_DMA_MIN_BYTES_DEFAULT;
    g_dma_min_env = 0;
    const char *ir = getenv("AES_GCM_DMA_IRQ");           /* opt-in: interrupt-driven DMA completion (hal/dma_irq.h) */
    g_dma_irq_use = 0;
    if (ir && !strcmp(ir, "1") && !g_dma_enc && !g_dma_dec && !g_dma_init) {
        if (hal_aes_gcm_dma_irq_available()) g_dma_irq_use = 1;
        else fprintf(stderr, "hal: AES_GCM_DMA_IRQ=1 but interrupt mode is unavailable (%s) - the DMA keeps polling\n", hal_aes_gcm_dma_irq_why());
    }
    const char *rp = getenv("AES_GCM_REPROBE");
    g_reprobe_on = !(rp && !strcmp(rp, "0"));
    const char *e = getenv("AES_GCM_DMA_MIN_BYTES");
    if (!e || !*e) return;
    char *end;
    unsigned long long v = strtoull(e, &end, 0);
    if (*end || e[0] == '-')
        fprintf(stderr, "hal: ignoring invalid AES_GCM_DMA_MIN_BYTES=\"%s\", using the default (%d, or %d in cached DMA mode)\n", e,
                HAL_DMA_MIN_BYTES_DEFAULT, HAL_DMA_MIN_BYTES_CACHED);
    else {
        g_dma_min = (size_t)v;
        g_dma_min_env = 1;
    }
}

/* Caller holds g_hw_lock. 1 = send this request to the DMA backend. */
static int want_dma(size_t msg_len, size_t ad_len) {
    if (!g_cfg_loaded) load_config();
    size_t total = (ad_len > SIZE_MAX - msg_len) ? SIZE_MAX : msg_len + ad_len;
    if (total < g_dma_min) return 0;
    if (g_dma_state == DMA_UNPROBED) {
        int r = dma_init_call();
        g_dma_state = (r == CRYPTO_OK) ? DMA_OK : DMA_UNAVAILABLE;
        if (r != CRYPTO_OK)
            fprintf(stderr, "hal: DMA backend unavailable (code %d), using AXI-Lite for all messages\n", r);
        /* the real DMA backend in cached buffer mode: its fixed cost is higher, so the threshold moves up (unless the
         * environment set it); this request is then checked against the new value */
        if (r == CRYPTO_OK && !g_dma_min_env && !g_dma_enc && !g_dma_init && hal_aes_gcm_dma_cached()) {
            g_dma_min = HAL_DMA_MIN_BYTES_CACHED;
            if (total < g_dma_min) return 0;
        }
    }
    return g_dma_state == DMA_OK;
}

void hal_set_hw_backends_for_test(hal_hw_encrypt_fn axi_enc, hal_hw_decrypt_fn axi_dec,
                                  hal_hw_encrypt_fn dma_enc, hal_hw_decrypt_fn dma_dec,
                                  hal_dma_init_fn dma_init) {
    g_hw_enc   = axi_enc  ? axi_enc  : hal_aes_gcm_hw_encrypt;
    g_hw_dec   = axi_dec  ? axi_dec  : hal_aes_gcm_hw_decrypt;
    g_dma_enc  = dma_enc;         /* NULL: the real backend */
    g_dma_dec  = dma_dec;
    g_dma_init = dma_init;
    g_dma_irq_use = 0;
    g_dma_state = DMA_UNPROBED;     /* re-probe and re-read the environment */
    g_cfg_loaded = 0;
    g_hw_failed = 0;
    g_reprobe_interval_ms = HAL_REPROBE_FIRST_MS; g_reprobe_next_ms = 0; g_reprobe_count = 0;
    atomic_store(&g_hw_attached, 1);
    atomic_store(&g_state_checked, 1);  /* stand-ins are attached on purpose */
    hal_hw_lock_reset_for_test(0);  /* stand-ins touch no hardware: no lock file unless a test re-enables it */
}

/* Caller holds g_hw_lock. A hardware path returned CRYPTO_ERR_BACKEND (timeout, STATUS.ERR, DMA error): the
 * accelerator may be wedged and there is no reset sequence, so stop using it in this process (F5, option 4). */
static void hw_mark_failed(int code) {
    g_hw_failed = 1;
    pq_aes_shadow_invalidate(); hal_aes_gcm_dma_shadow_invalidate();
    g_reprobe_interval_ms = HAL_REPROBE_FIRST_MS;
    g_reprobe_next_ms = g_now_ms() + g_reprobe_interval_ms;
    if (!g_cfg_loaded) load_config();
    if (g_reprobe_on)
        fprintf(stderr, "hal: hardware backend failed (code %d); using the SW backend, re-probing the hardware in %u s\n", code, HAL_REPROBE_FIRST_MS / 1000);
    else
        fprintf(stderr, "hal: hardware backend failed (code %d); using the SW backend for the rest of this process\n", code);
}

static int dma_unavailable_stub(void) { return CRYPTO_ERR_BACKEND; }

/* Legacy hook: replaces the AXI-Lite backend only; the DMA path is switched off
 * so such tests never touch /dev/udmabuf0. NULL, NULL restores everything real. */
void hal_set_hw_backend_for_test(hal_hw_encrypt_fn enc, hal_hw_decrypt_fn dec) {
    if (!enc && !dec) hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);
    else              hal_set_hw_backends_for_test(enc, dec, NULL, NULL, dma_unavailable_stub);
}

/* ---- bitstream switching: detach / known-answer probe (see hal.h) ---------------------------------------- */
int hal_aes_gcm_hw_attached(void) { return atomic_load(&g_hw_attached); }

void hal_aes_gcm_hw_detach_locked(void) {
    atomic_store(&g_hw_attached, 0);
    hal_aes_gcm_hw_unmap();
    hal_aes_gcm_dma_unmap();
    g_dma_state = DMA_UNPROBED;
}

static const char *probe_err_name(int rc) {
    switch (rc) {
    case CRYPTO_ERR_BACKEND:     return "backend error: timeout, STATUS.ERR or DMA error";
    case CRYPTO_ERR_UNSUPPORTED: return "unsupported request";
    case CRYPTO_ERR_INVALID:     return "invalid input";
    case CRYPTO_ERR_AUTH:        return "authentication failure";
    default:                     return "general error";
    }
}

/* One encrypt through a hardware path vs the software backend, same key / IV / AAD. 0 = identical.
 * This is the only vector the probe runs per path (encrypt only; decrypt and NIST vectors are not probed).
 * On failure it says on stderr which path, which operation and which vector (silent when it passes). */
static int probe_one(const char *path, hal_hw_encrypt_fn hw, size_t pt_len) {
    session_ctx_t a, b;
    memset(&a, 0, sizeof a);
    for (int i = 0; i < 32; i++) a.aes_key_enc[i] = (uint8_t)(0x11 * i + 3);
    for (int i = 0; i < 12; i++) a.iv_seed_enc[i] = (uint8_t)(0xA5 ^ (i * 7));
    a.seq_num_enc = 41;
    a.backend = BACKEND_HW;
    b = a;
    uint8_t pt[256], ad[13], c1[256 + 16], c2[256 + 16];
    for (size_t i = 0; i < pt_len; i++) pt[i] = (uint8_t)(i * 13 + 1);
    for (size_t i = 0; i < sizeof ad; i++) ad[i] = (uint8_t)(0xC0 + i);
    size_t l1 = 0, l2 = 0;
    char vec[80];
    snprintf(vec, sizeof vec, "probe vector (%zu-byte plaintext, %zu-byte AAD, seq 41)", pt_len, sizeof ad);
    memset(c1, 0, sizeof c1);
    int r1 = hw(&a, pt, pt_len, ad, sizeof ad, c1, &l1);
    if (r1 != CRYPTO_OK) {
        fprintf(stderr, "hal: AES-GCM probe failed: path=%s op=hardware encrypt returned %d (%s) vector=%s\n",
                path, r1, probe_err_name(r1), vec);
        return -1;
    }
    int r2 = hal_aes_gcm_sw_encrypt(&b, pt, pt_len, ad, sizeof ad, c2, &l2);
    if (r2 != CRYPTO_OK) {
        fprintf(stderr, "hal: AES-GCM probe failed: path=%s op=software reference (%s) encrypt returned %d (%s) vector=%s\n",
                path, hal_sw_aes_backend_name(), r2, probe_err_name(r2), vec);
        return -1;
    }
    int same = l1 == l2 && memcmp(c1, c2, l1) == 0;
    if (!same) {
        if (l1 != l2) {
            fprintf(stderr, "hal: AES-GCM probe failed: path=%s op=output length mismatch (hardware %zu, reference %zu bytes) vector=%s\n",
                    path, l1, l2, vec);
        } else {
            size_t i = 0;
            while (i < l1 && c1[i] == c2[i]) i++;
            if (i < pt_len)
                fprintf(stderr, "hal: AES-GCM probe failed: path=%s op=ciphertext mismatch (first difference at ciphertext byte %zu of %zu) vector=%s\n",
                        path, i, pt_len, vec);
            else
                fprintf(stderr, "hal: AES-GCM probe failed: path=%s op=tag mismatch (first difference at tag byte %zu of 16; ciphertext identical) vector=%s\n",
                        path, i - pt_len, vec);
        }
    }
    sodium_memzero(&a, sizeof a);
    sodium_memzero(&b, sizeof b);
    return same ? 0 : -1;
}

/* The known-answer test proper. The caller holds the hardware lock (g_hw_lock + flock). */
static int probe_locked(void) {
    if (!g_cfg_loaded) load_config();
    pq_aes_shadow_invalidate(); hal_aes_gcm_dma_shadow_invalidate();     /* a re-probe: believe nothing about the registers */
    g_dma_state = DMA_UNPROBED;
    int rc = probe_one("AXI-Lite", g_hw_enc, 16);                   /* AXI-Lite: one block */
    int dma = rc == 0 && dma_init_call() == CRYPTO_OK;
    g_dma_state = dma ? DMA_OK : DMA_UNAVAILABLE;
    if (rc == 0 && dma) rc = probe_one("DMA", dma_enc_fn(), 200);  /* DMA: several blocks plus a partial one */
    if (rc == 0) {
        g_hw_failed = 0;
        g_reprobe_interval_ms = HAL_REPROBE_FIRST_MS;       /* recovered: the next failure starts the backoff again */
        atomic_store(&g_hw_attached, 1);
    } else {
        atomic_store(&g_hw_attached, 0);
    }
    fprintf(stderr, "hal: AES-GCM hardware known-answer test %s%s\n", rc == 0 ? "passed" : "FAILED",
            rc == 0 ? (dma ? " (AXI-Lite and DMA)" : " (AXI-Lite; no DMA buffer)") : " - using the software backend");
    return rc == 0 ? CRYPTO_OK : CRYPTO_ERR_BACKEND;
}

int hal_aes_gcm_hw_probe(void) {
    atomic_store(&g_state_checked, 1);                   /* the probe consults the state itself */
    if (fpga_state_is("aes") == 0) {                     /* the loader says another design is loaded: do not touch it */
        atomic_store(&g_hw_attached, 0);
        fprintf(stderr, "hal: %s says the AES-GCM design is not loaded - using the software backend\n", fpga_state_path());
        return CRYPTO_ERR_BACKEND;
    }
    int lk = HAL_LOCK_BUSY_THREAD;
    for (int i = 0; i < 1000 && lk != 0; i++) {          /* wait for a call in progress (~1 s at most) */
        lk = hal_hw_lock_try();
        if (lk == HAL_LOCK_UNAVAIL) break;
        if (lk != 0) usleep(1000);
    }
    if (lk != 0) { fprintf(stderr, "hal: AES-GCM probe could not take the hardware lock (%d)\n", lk); return CRYPTO_ERR_BACKEND; }
    int rc = probe_locked();
    hal_hw_unlock();
    return rc;
}

/* After a hardware failure: look again when the backoff allows. Caller holds the hardware lock (so no job is in
 * flight) and g_hw_failed is set. A failed probe doubles the interval up to the cap; a passing one clears
 * g_hw_failed (and resets the interval) so the request that triggered it already runs on the hardware. */
static void reprobe_locked(void) {
    if (!g_cfg_loaded) load_config();
    if (!g_reprobe_on) return;
    uint64_t now = g_now_ms();
    if (now < g_reprobe_next_ms) return;
    g_reprobe_count++;
    int rc = CRYPTO_ERR_BACKEND;
    if (fpga_state_is("aes") != 0) {                     /* not while the loader says another design is loaded */
        int was_attached = atomic_load(&g_hw_attached);
        rc = probe_locked();
        if (rc != CRYPTO_OK) atomic_store(&g_hw_attached, was_attached);   /* a failed re-probe is not a bitstream switch */
        else fprintf(stderr, "hal: AES-GCM hardware is back - using it again\n");
    }
    if (rc != CRYPTO_OK) {
        g_reprobe_interval_ms = g_reprobe_interval_ms * 2 > HAL_REPROBE_CAP_MS ? HAL_REPROBE_CAP_MS : g_reprobe_interval_ms * 2;
        g_reprobe_next_ms = now + g_reprobe_interval_ms;
    }
}

/* *served (may be NULL): the path that produced the result (HT_AES_*), or -1 for an invalid call. */
static int aes_gcm_encrypt_body(session_ctx_t *ctx,
                                const uint8_t *pt,  size_t pt_len,
                                const uint8_t *ad,  size_t ad_len,
                                uint8_t *ct_out,   size_t *ct_len_out, int *served) {
    /* F7: validate every pointer before any backend touches it */
    if (!ctx || !ct_out || !ct_len_out || (pt_len && !pt) || (ad_len && !ad))
        return CRYPTO_ERR_INVALID;
    int lk = -1, gate = HWQ_SW_SMALL;
    size_t qsize = pt_len + ad_len;
    if (ctx->backend == BACKEND_HW) {
        gate = hwq_enter(&g_aes_q, aes_q_board_cfg(), qsize);
        lk = gate == HWQ_GO ? hal_hw_lock_try() : -2;    /* -2: the queue sent the call to SW (small, or busy and not worth waiting) */
    }
    if (lk == 0) {
        int ret = CRYPTO_ERR_UNSUPPORTED, path = -1;
        state_check_locked();
        if (g_hw_failed) reprobe_locked();
        if (!g_hw_failed && atomic_load(&g_hw_attached)) {
            if (want_dma(pt_len, ad_len)) {
                ret = dma_enc_fn()(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
                path = 2;
            }
            if (ret == CRYPTO_ERR_UNSUPPORTED) {    /* small message, no DMA, or too big for its buffer */
                ret = g_hw_enc(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
                path = 0;
            }
            if (ret == CRYPTO_ERR_BACKEND) hw_mark_failed(ret);
        }
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) STAT(path);
        hal_hw_unlock();
        hwq_leave(&g_aes_q, aes_q_board_cfg(), qsize, ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND);
        /* UNSUPPORTED: request neither HW path can serve; BACKEND: the HW just failed and left the
         * session untouched (seq_num not advanced, output wiped) - both are served by SW below */
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) { SERVED(path == 2 ? HT_AES_DMA : HT_AES_AXIL); return ret; }
        STAT(4);
        if (served) ht_fallback();
    } else if (lk > 0) {
        if (gate == HWQ_GO) hwq_leave(&g_aes_q, aes_q_board_cfg(), qsize, 0);
        STAT(4);
        STAT(lk == HAL_LOCK_BUSY_THREAD ? 8 : 9);   /* busy in another thread / other process or no lock file */
        if (served) ht_fallback();
    } else if (lk == -2) {
        STAT(4);
        if (gate == HWQ_SW_BUSY) STAT(8);           /* busy in another thread, not worth waiting for (or the wait cap ran out) */
        if (served && gate == HWQ_SW_BUSY) ht_fallback();
    } else {
        STAT(6);
    }
    SERVED(HT_AES_SW);
    /* BACKEND_SW, HW busy (lock held by another call) or unsupported request */
    return hal_aes_gcm_sw_encrypt(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
}

static int aes_gcm_decrypt_body(session_ctx_t *ctx,
                                const uint8_t *ct,  size_t ct_len,
                                const uint8_t *ad,  size_t ad_len,
                                uint8_t *pt_out,   size_t *pt_len_out, int *served) {
    /* F7: validate every pointer before any backend touches it.
     * pt_out is required: ct_len < 16 is rejected by the backend anyway. */
    if (!ctx || !ct || !pt_out || !pt_len_out || (ad_len && !ad))
        return CRYPTO_ERR_INVALID;
    int lk = -1, gate = HWQ_SW_SMALL;
    size_t qsize = (ct_len >= 16 ? ct_len - 16 : 0) + ad_len;
    if (ctx->backend == BACKEND_HW) {
        gate = hwq_enter(&g_aes_q, aes_q_board_cfg(), qsize);
        lk = gate == HWQ_GO ? hal_hw_lock_try() : -2;
    }
    if (lk == 0) {
        int ret = CRYPTO_ERR_UNSUPPORTED, path = -1;
        state_check_locked();
        if (g_hw_failed) reprobe_locked();
        if (!g_hw_failed && atomic_load(&g_hw_attached)) {
            if (want_dma(ct_len >= 16 ? ct_len - 16 : 0, ad_len)) {
                ret = dma_dec_fn()(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
                path = 3;
            }
            if (ret == CRYPTO_ERR_UNSUPPORTED) {
                ret = g_hw_dec(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
                path = 1;
            }
            if (ret == CRYPTO_ERR_BACKEND) hw_mark_failed(ret);
        }
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) STAT(path);
        hal_hw_unlock();
        hwq_leave(&g_aes_q, aes_q_board_cfg(), qsize, ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND);
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) { SERVED(path == 3 ? HT_AES_DMA : HT_AES_AXIL); return ret; }
        STAT(5);
        if (served) ht_fallback();
    } else if (lk > 0) {
        if (gate == HWQ_GO) hwq_leave(&g_aes_q, aes_q_board_cfg(), qsize, 0);
        STAT(5);
        STAT(lk == HAL_LOCK_BUSY_THREAD ? 8 : 9);
        if (served) ht_fallback();
    } else if (lk == -2) {
        STAT(5);
        if (gate == HWQ_SW_BUSY) STAT(8);
        if (served && gate == HWQ_SW_BUSY) ht_fallback();
    } else {
        STAT(7);
    }
    SERVED(HT_AES_SW);
    return hal_aes_gcm_sw_decrypt(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
}

int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out) {
    if (!ht_enabled()) return aes_gcm_encrypt_body(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out, NULL);
    ht_register(g_ht_aes, HT_AES_N);
    int served = -1;
    uint64_t t0 = ht_now_ns();
    int ret = aes_gcm_encrypt_body(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out, &served);
    if (served >= 0) ht_record(&g_ht_aes[served], ht_now_ns() - t0, pt_len);
    return ret;
}

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out) {
    if (!ht_enabled()) return aes_gcm_decrypt_body(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out, NULL);
    ht_register(g_ht_aes, HT_AES_N);
    int served = -1;
    uint64_t t0 = ht_now_ns();
    int ret = aes_gcm_decrypt_body(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out, &served);
    if (served >= 0) ht_record(&g_ht_aes[served], ht_now_ns() - t0, ct_len);
    return ret;
}
