/*
 * hal/hal.c
 * Routes AES-GCM operations to SW (libsodium) or HW (FPGA) backend.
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
 * HAL_DMA_MIN_BYTES_DEFAULT (17), overridable at run time with the environment
 * variable AES_GCM_DMA_MIN_BYTES (read once, on the first BACKEND_HW call; 0 =
 * always DMA). If the DMA backend cannot initialise (no /dev/udmabuf0, sync_mode
 * not 2, mapping fails), or the request does not fit its buffer, the call is
 * served by AXI-Lite; if that cannot serve it either, by SW. The first DMA
 * initialisation failure is logged once to stderr and DMA is then not tried
 * again in this process.
 *
 * If a hardware path returns CRYPTO_ERR_BACKEND (timeout, STATUS.ERR, DMA error) the accelerator is considered
 * failed for the rest of the process: that call and all later ones are served by SW (the failed call left seq_num
 * untouched and its output wiped, so the SW retry is safe). There is no accelerator reset sequence (F5).
 *
 * Because both paths share one register file, ONE mutex (pthread_mutex_trylock)
 * covers both: a call that finds the accelerator busy is served by the SW backend
 * instead of waiting. SW and HW produce identical output (tests/test_hal_equiv).
 * This protects the accelerator, not the session: a session_ctx_t must still be
 * used by one thread at a time (seq_num is not atomic).
 */

#include <pthread.h>
#include "hal.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include "aes_gcm_dma.h"

/* Measured on the board (stage 3b, docs/hw_runs/*_hd_part2/part3_threshold_*.txt, median of 200 interleaved calls):
 * AXI-Lite costs ~2 us per 16-byte block (5.2 us for 16 B, 7.2 us for 17..32 B, 9.2 us for 33..48 B), DMA stays at
 * ~5.75 us. AXI-Lite wins at 16 B (by 0.5 us; 1.0 us with 16 B of AAD), DMA wins from 17 B (by 1.45 us). */
#define HAL_DMA_MIN_BYTES_DEFAULT 17

static pthread_mutex_t   g_hw_lock = PTHREAD_MUTEX_INITIALIZER;
static hal_hw_encrypt_fn g_hw_enc  = hal_aes_gcm_hw_encrypt;    /* AXI-Lite */
static hal_hw_decrypt_fn g_hw_dec  = hal_aes_gcm_hw_decrypt;
static hal_hw_encrypt_fn g_dma_enc = hal_aes_gcm_dma_encrypt;
static hal_hw_decrypt_fn g_dma_dec = hal_aes_gcm_dma_decrypt;
static hal_dma_init_fn   g_dma_init = hal_aes_gcm_dma_init;

/* The state below is only touched while g_hw_lock is held (and by the test hooks). */
enum { DMA_UNPROBED, DMA_OK, DMA_UNAVAILABLE };
static int    g_dma_state = DMA_UNPROBED;
static int    g_hw_failed;     /* a hardware path timed out / reported an error: SW only from now on */
static int    g_cfg_loaded;
static size_t g_dma_min = HAL_DMA_MIN_BYTES_DEFAULT;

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
}
void hal_reset_stats(void) { for (int i = 0; i < HAL_STAT_COUNT_; i++) atomic_store(&g_stat[i], 0); }

static void load_config(void) {
    g_cfg_loaded = 1;
    g_dma_min = HAL_DMA_MIN_BYTES_DEFAULT;
    const char *e = getenv("AES_GCM_DMA_MIN_BYTES");
    if (!e || !*e) return;
    char *end;
    unsigned long long v = strtoull(e, &end, 0);
    if (*end || e[0] == '-')
        fprintf(stderr, "hal: ignoring invalid AES_GCM_DMA_MIN_BYTES=\"%s\", using %d\n", e, HAL_DMA_MIN_BYTES_DEFAULT);
    else
        g_dma_min = (size_t)v;
}

/* Caller holds g_hw_lock. 1 = send this request to the DMA backend. */
static int want_dma(size_t msg_len, size_t ad_len) {
    if (!g_cfg_loaded) load_config();
    size_t total = (ad_len > SIZE_MAX - msg_len) ? SIZE_MAX : msg_len + ad_len;
    if (total < g_dma_min) return 0;
    if (g_dma_state == DMA_UNPROBED) {
        int r = g_dma_init();
        g_dma_state = (r == CRYPTO_OK) ? DMA_OK : DMA_UNAVAILABLE;
        if (r != CRYPTO_OK)
            fprintf(stderr, "hal: DMA backend unavailable (code %d), using AXI-Lite for all messages\n", r);
    }
    return g_dma_state == DMA_OK;
}

void hal_set_hw_backends_for_test(hal_hw_encrypt_fn axi_enc, hal_hw_decrypt_fn axi_dec,
                                  hal_hw_encrypt_fn dma_enc, hal_hw_decrypt_fn dma_dec,
                                  hal_dma_init_fn dma_init) {
    g_hw_enc   = axi_enc  ? axi_enc  : hal_aes_gcm_hw_encrypt;
    g_hw_dec   = axi_dec  ? axi_dec  : hal_aes_gcm_hw_decrypt;
    g_dma_enc  = dma_enc  ? dma_enc  : hal_aes_gcm_dma_encrypt;
    g_dma_dec  = dma_dec  ? dma_dec  : hal_aes_gcm_dma_decrypt;
    g_dma_init = dma_init ? dma_init : hal_aes_gcm_dma_init;
    g_dma_state = DMA_UNPROBED;     /* re-probe and re-read the environment */
    g_cfg_loaded = 0;
    g_hw_failed = 0;
}

/* Caller holds g_hw_lock. A hardware path returned CRYPTO_ERR_BACKEND (timeout, STATUS.ERR, DMA error): the
 * accelerator may be wedged and there is no reset sequence, so stop using it in this process (F5, option 4). */
static void hw_mark_failed(int code) {
    g_hw_failed = 1;
    fprintf(stderr, "hal: hardware backend failed (code %d); using the SW backend for the rest of this process\n", code);
}

static int dma_unavailable_stub(void) { return CRYPTO_ERR_BACKEND; }

/* Legacy hook: replaces the AXI-Lite backend only; the DMA path is switched off
 * so such tests never touch /dev/udmabuf0. NULL, NULL restores everything real. */
void hal_set_hw_backend_for_test(hal_hw_encrypt_fn enc, hal_hw_decrypt_fn dec) {
    if (!enc && !dec) hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);
    else              hal_set_hw_backends_for_test(enc, dec, NULL, NULL, dma_unavailable_stub);
}

int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out) {
    if (ctx->backend == BACKEND_HW && pthread_mutex_trylock(&g_hw_lock) == 0) {
        int ret = CRYPTO_ERR_UNSUPPORTED, path = -1;
        if (!g_hw_failed) {
            if (want_dma(pt_len, ad_len)) {
                ret = g_dma_enc(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
                path = 2;
            }
            if (ret == CRYPTO_ERR_UNSUPPORTED) {    /* small message, no DMA, or too big for its buffer */
                ret = g_hw_enc(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
                path = 0;
            }
            if (ret == CRYPTO_ERR_BACKEND) hw_mark_failed(ret);
        }
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) STAT(path);
        pthread_mutex_unlock(&g_hw_lock);
        /* UNSUPPORTED: request neither HW path can serve; BACKEND: the HW just failed and left the
         * session untouched (seq_num not advanced, output wiped) - both are served by SW below */
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) return ret;
        STAT(4);
    } else if (ctx->backend == BACKEND_HW) {
        STAT(4); STAT(8);                       /* accelerator busy in another thread */
    } else {
        STAT(6);
    }
    /* BACKEND_SW, HW busy (lock held by another call) or unsupported request */
    return hal_aes_gcm_sw_encrypt(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out);
}

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out) {
    if (ctx->backend == BACKEND_HW && pthread_mutex_trylock(&g_hw_lock) == 0) {
        int ret = CRYPTO_ERR_UNSUPPORTED, path = -1;
        if (!g_hw_failed) {
            if (want_dma(ct_len >= 16 ? ct_len - 16 : 0, ad_len)) {
                ret = g_dma_dec(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
                path = 3;
            }
            if (ret == CRYPTO_ERR_UNSUPPORTED) {
                ret = g_hw_dec(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
                path = 1;
            }
            if (ret == CRYPTO_ERR_BACKEND) hw_mark_failed(ret);
        }
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) STAT(path);
        pthread_mutex_unlock(&g_hw_lock);
        if (ret != CRYPTO_ERR_UNSUPPORTED && ret != CRYPTO_ERR_BACKEND) return ret;
        STAT(5);
    } else if (ctx->backend == BACKEND_HW) {
        STAT(5); STAT(8);
    } else {
        STAT(7);
    }
    return hal_aes_gcm_sw_decrypt(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out);
}
