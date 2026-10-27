/*
 * pq_bench.c -- see pq_bench.h.
 *
 * Every operation runs in its own FreeRTOS task of BENCH_STACK bytes at the IDLE priority, so that
 *  - the stack high-water mark read at the end is that operation's own peak stack, and
 *  - the idle task still gets time slices during a multi-second operation (the task watchdog watches
 *    both idle tasks; see docs/esp32_pq_bringup.md for what happens in the real handshake, which runs in
 *    the main task at a higher priority).
 * Timings are esp_timer microseconds, shown in milliseconds.
 */
#include "sdkconfig.h"
#ifdef CONFIG_PQ_BENCH

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"

#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"
#include "trust/include/trust_anchor.h"
#include "pq_bench.h"

#define BENCH_STACK 28672
#define MAX_ROWS    16

static const char *TAG = "pq_bench";

typedef struct {
    const char *name;
    int         reps, ok;
    int64_t     us_min, us_max, us_sum;
    uint32_t    stack_used;     /* bytes, peak over the reps */
    uint32_t    heap_peak;      /* bytes, peak over the reps */
} row_t;

static row_t s_rows[MAX_ROWS];
static int   s_nrows;

/* handshake */
static int64_t  s_hs_t0, s_hs_us;
static uint32_t s_hs_free_before, s_hs_free_after, s_hs_min_during, s_hs_stack_hwm_free;
static int      s_hs_rc = -9999;

/* ---- the operations (through the same crypto_api.h entry points the handshake uses) ---- */
static session_ctx_t s_ctx;
static uint8_t s_pk[DILITHIUM_PK_SIZE > KYBER768_PK_SIZE ? DILITHIUM_PK_SIZE : KYBER768_PK_SIZE];
static uint8_t s_sk[DILITHIUM_SK_SIZE];
static uint8_t s_ct[KYBER768_CT_SIZE];
static uint8_t s_ss[32];
static uint8_t s_msg[96];
static uint8_t s_sig[DILITHIUM_SIG_SIZE];
static size_t  s_siglen;
static int     s_op_rc;

typedef void (*op_fn)(void);

static void op_x25519_keypair(void)   { s_op_rc = kem_keypair(&s_ctx, s_pk, s_sk); }
static void op_x25519_decaps(void)    { s_op_rc = kem_decapsulate(&s_ctx, s_ct, s_sk, s_ss); }
static void op_mlkem_keypair(void)    { s_op_rc = kem_keypair(&s_ctx, s_pk, s_sk); }
static void op_mlkem_decaps(void)     { s_op_rc = kem_decapsulate(&s_ctx, s_ct, s_sk, s_ss); }
static void op_sig_keygen(void)       { s_op_rc = sig_keygen(&s_ctx, s_pk, s_sk); }
static void op_sign(void)             { s_siglen = sizeof s_sig; s_op_rc = sign(&s_ctx, s_msg, sizeof s_msg, s_sk, s_sig, &s_siglen); }
static void op_verify(void)           { s_op_rc = verify(&s_ctx, s_msg, sizeof s_msg, s_pk, s_sig, s_siglen); }

typedef struct { op_fn fn; SemaphoreHandle_t done; uint32_t stack_hwm_free; } job_t;

static void job_task(void *arg)
{
    job_t *j = arg;
    j->fn();
    j->stack_hwm_free = uxTaskGetStackHighWaterMark(NULL);       /* bytes in ESP-IDF */
    xSemaphoreGive(j->done);
    vTaskDelete(NULL);
}

static row_t *measure(const char *name, int reps, op_fn setup, op_fn fn)
{
    if (s_nrows >= MAX_ROWS) return NULL;
    row_t *r = &s_rows[s_nrows++];
    memset(r, 0, sizeof *r);
    r->name = name; r->reps = reps; r->us_min = INT64_MAX;
    for (int i = 0; i < reps; i++) {
        if (setup) setup();
        job_t j = { .fn = fn, .done = xSemaphoreCreateBinary() };
        size_t free0 = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        heap_caps_monitor_local_minimum_free_size_start();
        int64_t t0 = esp_timer_get_time();
        xTaskCreate(job_task, "bench", BENCH_STACK, &j, tskIDLE_PRIORITY, NULL);
        xSemaphoreTake(j.done, portMAX_DELAY);
        int64_t dt = esp_timer_get_time() - t0;
        size_t minfree = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
        heap_caps_monitor_local_minimum_free_size_stop();
        vSemaphoreDelete(j.done);
        r->ok += (s_op_rc == 0);
        if (dt < r->us_min) r->us_min = dt;
        if (dt > r->us_max) r->us_max = dt;
        r->us_sum += dt;
        uint32_t st = BENCH_STACK - j.stack_hwm_free;
        if (st > r->stack_used) r->stack_used = st;
        /* the task's own stack (BENCH_STACK) is allocated from the heap, so it is part of the drop: subtract it */
        uint32_t hp = free0 > minfree ? (uint32_t)(free0 - minfree) : 0;
        hp = hp > BENCH_STACK ? hp - BENCH_STACK : 0;
        if (hp > r->heap_peak) r->heap_peak = hp;
        ESP_LOGI(TAG, "%-28s run %d/%d: %lld ms, rc %d", name, i + 1, reps, (long long)(dt / 1000), s_op_rc);
    }
    return r;
}

static void ctx_for(kem_mode_t k, sig_mode_t s)
{
    uint8_t sid[16] = { 1 };
    memset(&s_ctx, 0, sizeof s_ctx);
    session_init(&s_ctx, k, s, sid);
}
static void setup_x25519(void) { ctx_for(KEM_CLASSICAL, SIG_CLASSICAL); }
static void setup_mlkem(void)  { ctx_for(KEM_PQ, SIG_CLASSICAL); }
static void setup_ed(void)     { ctx_for(KEM_CLASSICAL, SIG_CLASSICAL); }
static void setup_mldsa(void)  { ctx_for(KEM_CLASSICAL, SIG_PQ); }

void pq_bench_crypto(void)
{
    ESP_LOGI(TAG, "measuring on-device crypto (each operation in its own %d B task) ...", BENCH_STACK);
    memset(s_msg, 0x42, sizeof s_msg);             /* a CertVerify-sized message */
    memset(s_ct, 0x17, sizeof s_ct);               /* decapsulate takes any ciphertext: ML-KEM returns a pseudo-random secret
                                                      for an invalid one, after exactly the same work as for a valid one */

    setup_x25519();
    measure("X25519 keypair", 5, setup_x25519, op_x25519_keypair);
    measure("X25519 decapsulate", 5, setup_x25519, op_x25519_decaps);
    setup_ed();
    measure("Ed25519 keygen", 3, setup_ed, op_sig_keygen);
    measure("Ed25519 sign (96 B)", 5, setup_ed, op_sign);
    measure("Ed25519 verify (96 B)", 5, setup_ed, op_verify);
#if defined(CONFIG_DEVICE_PQ_KEM)
    setup_mlkem();
    measure("ML-KEM-768 keypair", 3, setup_mlkem, op_mlkem_keypair);
    measure("ML-KEM-768 decapsulate", 3, setup_mlkem, op_mlkem_decaps);
#endif
    setup_mldsa();
    measure("ML-DSA-65 keygen", 2, setup_mldsa, op_sig_keygen);
    measure("ML-DSA-65 sign (96 B)", 2, setup_mldsa, op_sign);
    measure("ML-DSA-65 verify (96 B)", 3, setup_mldsa, op_verify);
    pq_bench_report();
}

void pq_bench_hs_begin(void)
{
    s_hs_free_before = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_8BIT);
    heap_caps_monitor_local_minimum_free_size_start();
    s_hs_t0 = esp_timer_get_time();
}

void pq_bench_hs_end(int rc)
{
    s_hs_us = esp_timer_get_time() - s_hs_t0;
    s_hs_min_during = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    heap_caps_monitor_local_minimum_free_size_stop();
    s_hs_free_after = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_8BIT);
    s_hs_stack_hwm_free = uxTaskGetStackHighWaterMark(NULL);
    s_hs_rc = rc;
}

void pq_bench_report(void)
{
    printf("\n=========================== PQ-IoT on-device results ===========================\n");
    printf("%-28s %5s %9s %9s %9s %10s %10s\n", "operation", "ok/n", "min ms", "avg ms", "max ms", "stack B", "heap B*");
    for (int i = 0; i < s_nrows; i++) {
        row_t *r = &s_rows[i];
        printf("%-28s %2d/%-2d %9lld %9lld %9lld %10u %10u\n", r->name, r->ok, r->reps,
               (long long)(r->us_min / 1000), (long long)(r->us_sum / r->reps / 1000), (long long)(r->us_max / 1000),
               (unsigned)r->stack_used, (unsigned)r->heap_peak);
    }
    if (s_hs_rc != -9999) {
        printf("%s\n", "-------------------------------------------------------------------------------");
        printf("full handshake with the PC gateway over L2: %s (rc %d), %lld ms\n",
               s_hs_rc == 0 ? "OK" : "FAILED", s_hs_rc, (long long)(s_hs_us / 1000));
        printf("  free heap before %u B, after %u B, lowest during %u B (peak use %u B)\n",
               (unsigned)s_hs_free_before, (unsigned)s_hs_free_after, (unsigned)s_hs_min_during,
               (unsigned)(s_hs_free_before > s_hs_min_during ? s_hs_free_before - s_hs_min_during : 0));
        printf("  handshake task stack: %u B still free at its lowest (the main task stack is %d B)\n",
               (unsigned)s_hs_stack_hwm_free, CONFIG_ESP_MAIN_TASK_STACK_SIZE);
    }
    printf("* heap B = peak heap taken by the operation itself, without the %d B stack of its measuring task\n", BENCH_STACK);
    printf("free heap now %u B, lowest since boot %u B, largest free block %u B\n",
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT), (unsigned)esp_get_minimum_free_heap_size(),
           (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    printf("================================================================================\n\n");
}

#endif /* CONFIG_PQ_BENCH */
