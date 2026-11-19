/*
 * test_fpga_personality.c -- hal/fpga_personality.c against a fake FPGA (no board).
 *
 * Fake hardware: `loaded` is the design in the fake FPGA, aes_attached / keccak_attached say whether each
 * HAL would use its accelerator, and two "user" threads keep calling as the HALs would. Safety, checked on
 * every call for the whole run:
 *   - the AES-GCM accelerator is used only while the AES design is loaded (likewise Keccak)
 *   - nothing is attached and the AES lock is held while a bitstream loads
 * Policy:
 *   start unknown -> AES; PQ pending -> Keccak; none pending for grace -> AES; at least dwell between
 *   switches under thrashing traffic; a failed load / failed self-test -> software (none), retried later;
 *   a busy AES accelerator -> switch abandoned, nothing changed; a busy Keccak accelerator (suspend refused) ->
 *   switch abandoned, nothing loaded, AES put back; manual requests; wait_ms joins the batch.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include "hal/fpga_personality.h"

static int failures;
#define CHECK(c, msg) do { if (c) printf("  ok:   %s\n", msg); else { printf("  FAIL: %s\n", msg); failures++; } } while (0)

static atomic_int loaded = FPGA_NONE, aes_attached, keccak_attached, aes_lock, loading;
static atomic_int violations, aes_uses, keccak_uses;
static atomic_int fail_load, fail_selftest, aes_busy, keccak_busy, load_ms = 80, loads;

static int  q_aes(void)       { if (atomic_load(&aes_busy)) return -1; atomic_store(&aes_lock, 1); atomic_store(&aes_attached, 0); return 0; }
static void r_aes(void)       { atomic_store(&aes_lock, 0); }
static int  a_aes(void)       { if (atomic_load(&loaded) != FPGA_AES || atomic_load(&fail_selftest)) return -1; atomic_store(&aes_attached, 1); return 0; }
static int  s_keccak(void)    { if (atomic_load(&keccak_busy)) return -1; atomic_store(&keccak_attached, 0); return 0; }
static int  a_keccak(void)    { if (atomic_load(&loaded) != FPGA_KECCAK || atomic_load(&fail_selftest)) return -1; atomic_store(&keccak_attached, 1); return 0; }
static int  load(fpga_design_t d)
{
    atomic_store(&loading, 1);
    atomic_fetch_add(&loads, 1);
    if (atomic_load(&aes_attached) || atomic_load(&keccak_attached) || !atomic_load(&aes_lock)) atomic_fetch_add(&violations, 1);
    atomic_store(&loaded, FPGA_NONE);                 /* mid-load: nothing valid in the fabric */
    usleep((useconds_t)atomic_load(&load_ms) * 1000);
    if (atomic_load(&aes_attached) || atomic_load(&keccak_attached)) atomic_fetch_add(&violations, 1);
    atomic_store(&loading, 0);
    if (atomic_load(&fail_load)) return -1;
    atomic_store(&loaded, d);
    return 0;
}

static atomic_int run_users = 1;
static void *user(void *arg)
{
    int keccak = arg != NULL;
    while (atomic_load(&run_users)) {
        if (!keccak && atomic_load(&aes_attached)) {
            atomic_fetch_add(&aes_uses, 1);
            if (atomic_load(&loaded) != FPGA_AES || atomic_load(&loading)) atomic_fetch_add(&violations, 1);
        }
        if (keccak && atomic_load(&keccak_attached)) {
            atomic_fetch_add(&keccak_uses, 1);
            if (atomic_load(&loaded) != FPGA_KECCAK || atomic_load(&loading)) atomic_fetch_add(&violations, 1);
        }
        usleep(200);
    }
    return NULL;
}

static fpga_design_t cur(void) { fpga_stats_t s; fpga_get_stats(&s); return s.switching ? (fpga_design_t)-1 : s.current; }
static int wait_cur(fpga_design_t d, int ms) { while (ms-- > 0) { if (cur() == d) return 1; usleep(1000); } return cur() == d; }
static unsigned long swaps(void) { fpga_stats_t s; fpga_get_stats(&s); return s.swaps; }
static unsigned long fails(void) { fpga_stats_t s; fpga_get_stats(&s); return s.swap_failures; }

int main(void)
{
    printf("test_fpga_personality\n");
    pthread_t ua, uk;
    pthread_create(&ua, NULL, user, NULL);
    pthread_create(&uk, NULL, user, (void *)1);

    fpga_ops_t ops = { q_aes, r_aes, a_aes, s_keccak, a_keccak, load };
    fpga_policy_t pol = { .dwell_ms = 300, .grace_ms = 150 };
    CHECK(fpga_personality_start(&ops, &pol, FPGA_NONE) == 0, "start (nothing known to be loaded)");
    CHECK(wait_cur(FPGA_AES, 1000), "unknown at start -> AES-GCM loaded and attached");
    CHECK(atomic_load(&aes_attached) && !atomic_load(&keccak_attached), "only AES attached");

    fpga_pq_begin();
    CHECK(wait_cur(FPGA_KECCAK, 1500), "a PQ handshake pending -> Keccak");
    usleep(400 * 1000);
    CHECK(cur() == FPGA_KECCAK, "stays on Keccak while it is pending");
    fpga_pq_end();
    usleep(100 * 1000);
    CHECK(cur() == FPGA_KECCAK, "not back before the grace period");
    CHECK(wait_cur(FPGA_AES, 1500), "none pending for the grace period -> back to AES-GCM");

    /* thrashing: a PQ handshake starts and ends every 40 ms for 2 s */
    usleep(400 * 1000);
    unsigned long s0 = swaps();
    for (int i = 0; i < 50; i++) { fpga_pq_begin(); usleep(20 * 1000); fpga_pq_end(); usleep(20 * 1000); }
    unsigned long n = swaps() - s0;
    char msg[128];
    snprintf(msg, sizeof msg, "mixed traffic for 2 s: %lu switches (dwell 300 ms allows at most 7)", n);
    CHECK(n >= 1 && n <= 7, msg);
    CHECK(wait_cur(FPGA_AES, 2000), "settles back on AES-GCM");

    /* a load that fails: software (none), then retried once it works */
    usleep(400 * 1000);
    atomic_store(&fail_load, 1);
    unsigned long f0 = fails();
    fpga_pq_begin();
    usleep(300 * 1000);
    CHECK(cur() == FPGA_NONE && fails() > f0, "failed load -> nothing attached (software)");
    CHECK(!atomic_load(&aes_attached) && !atomic_load(&keccak_attached), "  ...neither accelerator used");
    atomic_store(&fail_load, 0);
    CHECK(wait_cur(FPGA_KECCAK, 1500), "  ...retried after the dwell time, Keccak loaded");
    fpga_pq_end();
    CHECK(wait_cur(FPGA_AES, 1500), "  ...and back to AES-GCM");

    /* a self-test that fails after loading */
    usleep(400 * 1000);
    atomic_store(&fail_selftest, 1);
    fpga_pq_begin();
    usleep(300 * 1000);
    CHECK(cur() == FPGA_NONE && !atomic_load(&keccak_attached), "failed self-test -> not attached (software)");
    atomic_store(&fail_selftest, 0);
    fpga_pq_end();
    CHECK(wait_cur(FPGA_AES, 1500), "  ...recovers to AES-GCM");

    /* the AES accelerator stays busy: the switch is abandoned and nothing changes */
    usleep(400 * 1000);
    atomic_store(&aes_busy, 1);
    f0 = fails();
    unsigned long s1 = swaps();
    fpga_pq_begin();
    usleep(250 * 1000);
    CHECK(fails() > f0 && swaps() == s1 && cur() == FPGA_AES && atomic_load(&aes_attached),
          "AES accelerator busy -> switch abandoned, AES still loaded and attached");
    atomic_store(&aes_busy, 0);
    CHECK(wait_cur(FPGA_KECCAK, 1500), "  ...switches once it is free");
    fpga_pq_end();
    CHECK(wait_cur(FPGA_AES, 1500), "  ...and back");

    /* the Keccak accelerator stays busy (suspend refused): nothing is loaded, the current design stays in use */
    usleep(400 * 1000);
    atomic_store(&keccak_busy, 1);
    f0 = fails(); s1 = swaps();
    int l0 = atomic_load(&loads);
    fpga_pq_begin();                                   /* AES -> Keccak while the Keccak engine reports a job in flight */
    usleep(250 * 1000);
    CHECK(fails() > f0 && swaps() == s1 && atomic_load(&loads) == l0, "Keccak busy (AES -> Keccak): switch abandoned, no bitstream loaded");
    CHECK(cur() == FPGA_AES && atomic_load(&aes_attached) && atomic_load(&aes_lock) == 0, "  ...AES still loaded, re-attached, lock released");
    atomic_store(&keccak_busy, 0);
    CHECK(wait_cur(FPGA_KECCAK, 1500), "  ...switches once Keccak is idle");
    atomic_store(&keccak_busy, 1);                     /* now Keccak -> AES with the Keccak engine busy */
    fpga_pq_end();
    f0 = fails(); s1 = swaps(); l0 = atomic_load(&loads);
    usleep(1200 * 1000);
    CHECK(fails() > f0 && swaps() == s1 && atomic_load(&loads) == l0, "Keccak busy (Keccak -> AES): abandoned, nothing loaded");
    CHECK(cur() == FPGA_KECCAK && atomic_load(&keccak_attached) && !atomic_load(&aes_attached) && atomic_load(&aes_lock) == 0,
          "  ...Keccak design still loaded and attached (not suspended), AES lock released");
    atomic_store(&keccak_busy, 0);
    CHECK(wait_cur(FPGA_AES, 3000), "  ...back to AES-GCM once Keccak is idle");

    /* manual mode */
    fpga_request(FPGA_KECCAK);
    CHECK(wait_cur(FPGA_KECCAK, 1500), "manual: Keccak on request");
    usleep(500 * 1000);
    CHECK(cur() == FPGA_KECCAK, "manual: stays, nothing pending does not switch back");
    fpga_request(FPGA_NONE);
    CHECK(wait_cur(FPGA_AES, 1500), "back to automatic -> AES-GCM");

    /* wait_ms: a handshake may wait to join the Keccak batch */
    fpga_personality_stop();
    pol.wait_ms = 2000;
    fpga_personality_start(&ops, &pol, FPGA_AES);
    atomic_store(&aes_attached, 1);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    fpga_pq_begin();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double waited = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    snprintf(msg, sizeof msg, "wait_ms: begin returned with Keccak loaded (waited %.0f ms)", waited);
    CHECK(cur() == FPGA_KECCAK && waited < 1500, msg);
    fpga_pq_end();
    fpga_personality_stop();

    fpga_stats_t st;
    fpga_get_stats(&st);
    printf("     %lu switches, %lu failures, last %.0f ms, max %.0f ms; AES calls %d, Keccak calls %d\n",
           st.swaps, st.swap_failures, st.last_swap_ms, st.max_swap_ms, atomic_load(&aes_uses), atomic_load(&keccak_uses));
    atomic_store(&run_users, 0);
    pthread_join(ua, NULL);
    pthread_join(uk, NULL);
    CHECK(atomic_load(&aes_uses) > 0 && atomic_load(&keccak_uses) > 0, "both accelerators were used during the run");
    CHECK(atomic_load(&violations) == 0, "safety: no accelerator used without its design loaded, nothing attached during a load");
    printf(failures ? "FPGA PERSONALITY: %d FAILURE(S)\n" : "FPGA PERSONALITY: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}
