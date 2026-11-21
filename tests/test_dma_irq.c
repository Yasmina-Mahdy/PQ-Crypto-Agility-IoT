/**
 * test_dma_irq.c - hal/dma_irq.h (interrupt-driven DMA completion) against a fake UIO device and a fake status register.
 * No board, no hardware. See fake_uio.h for the fake kernel (interrupt delivered only while enabled, 4-byte re-arm).
 *   (a) normal: job longer than the poll window -> sleeps, wakes on the interrupt, re-arms with the 4-byte write
 *   (b) fast: job done inside the poll window -> never sleeps
 *   (c) lost wakeup: the job completes between the status check and the sleep -> no hang, no missed result
 *   (d) missed interrupt: done but no interrupt -> timeout, status says done, counted, result still correct
 *   (e) stuck hardware: nothing completes -> DMA_IRQ_TIMEOUT within the scaled timeout
 *   (f) re-arm: back-to-back waits; the second works only because the first re-armed; a stale event is drained by arm
 *   (g) two engines at once, separate UIO devices, separate threads
 *   (h) LEVEL interrupt: the source (DMASR bit 12) is cleared BEFORE the fd is re-enabled, in the wait and in the pre-job
 *       drain (a swapped order re-fires at once and is counted in rearm_high); the fake itself flags a missing clear
 *   plus: UIO lookup by name (never by number), timeout scaling, error bits
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "dma_irq.h"
#include "fake_uio.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

typedef struct { atomic_uint sr; } fake_dma_t;
static int lvl_fn(void *c) { return (atomic_load(&((fake_dma_t *)c)->sr) & DMA_DMASR_IOC) != 0; }
static void clr_fn(void *c) { atomic_fetch_and(&((fake_dma_t *)c)->sr, ~DMA_DMASR_IOC); }   /* W1C of bit 12 */
static uint32_t rd_sr(void *c) { return atomic_load(&((fake_dma_t *)c)->sr); }

typedef struct { fake_dma_t *dma; fake_uio_t *uio; unsigned delay_us; int complete, fire; } job_t;
static void *job_thread(void *a) {
    job_t *j = a;
    usleep(j->delay_us);
    if (j->complete) atomic_store(&j->dma->sr, DMA_DMASR_IOC);
    if (j->fire) fake_uio_fire(j->uio);
    return NULL;
}
static pthread_t start_job(job_t *j) { pthread_t t; pthread_create(&t, NULL, job_thread, j); return t; }

static void setup(dma_irq_t *q, fake_uio_t *u, unsigned poll_us, unsigned floor_ms) {
    fake_uio_open(u);
    dma_irq_init(q);
    q->fd = dup(u->dev);
    q->poll_us = poll_us; q->floor_ms = floor_ms;
}
static void teardown(dma_irq_t *q, fake_uio_t *u) { dma_irq_detach(q); fake_uio_close(u); }

/* The job finishes exactly at one hook point inside dma_irq_wait (and its interrupt is raised at once). */
static void complete_now(job_t *j) { atomic_store(&j->dma->sr, DMA_DMASR_IOC); if (j->fire) fake_uio_fire(j->uio); }
static void hook_before_check(void *a, int point) { if (point == DMA_IRQ_PT_BEFORE_CHECK) complete_now(a); }
static void hook_after_check(void *a, int point)  { if (point == DMA_IRQ_PT_AFTER_CHECK) complete_now(a); }

struct wa { dma_irq_t *q; fake_dma_t *d; int *r; };
static void *wait_thread(void *a) { struct wa *w = a; *w->r = dma_irq_wait(w->q, rd_sr, w->d, 64); return NULL; }

int main(void) {
    printf("=== test_dma_irq ===\n");
    unsetenv("PQ_IRQ_POLL_US"); unsetenv("PQ_IRQ_TIMEOUT_FLOOR_MS");
    dma_irq_t q; fake_uio_t u; fake_dma_t dma; job_t j; pthread_t th;
    int rc;

    printf("\n[a] normal path: the job outlasts the poll window\n");
    setup(&q, &u, 50, 500); atomic_store(&dma.sr, 0);
    CHECK("arm: the 4-byte re-enable write arrives", dma_irq_arm(&q) == 0);
    usleep(10000);
    CHECK("  ...the fake kernel saw it (interrupt enabled)", atomic_load(&u.enabled) == 1 && atomic_load(&u.rearms) == 1);
    j = (job_t){ &dma, &u, 5000, 1, 1 }; th = start_job(&j);
    int64_t t0 = dma_irq_now_us();
    rc = dma_irq_wait(&q, rd_sr, &dma, 4096);
    int64_t took = dma_irq_now_us() - t0;
    pthread_join(th, NULL);
    CHECK("wait returns DMA_IRQ_DONE_IRQ", rc == DMA_IRQ_DONE_IRQ);
    CHECK("  ...it slept (not a busy poll): stats slept 1, irq 1, fast 0", q.st.slept == 1 && q.st.irq == 1 && q.st.fast == 0);
    CHECK("  ...woke on the interrupt, long before the 500 ms timeout", took > 3000 && took < 200000);
    usleep(10000);
    CHECK("  ...and re-armed with a 4-byte write after the interrupt (2 writes in total)", atomic_load(&u.rearms) == 2 && atomic_load(&u.enabled) == 1);
    teardown(&q, &u);

    printf("\n[b] fast path: done inside the poll window\n");
    setup(&q, &u, 2000, 500); atomic_store(&dma.sr, DMA_DMASR_IOC);
    dma_irq_arm(&q);
    rc = dma_irq_wait(&q, rd_sr, &dma, 64);
    CHECK("wait returns DMA_IRQ_DONE_POLL", rc == DMA_IRQ_DONE_POLL);
    CHECK("  ...never slept", q.st.slept == 0 && q.st.fast == 1 && q.st.irq == 0);
    teardown(&q, &u);

    printf("\n[c] lost wakeup: the job completes between enabling the interrupt and sleeping\n");
    for (int pt = DMA_IRQ_PT_BEFORE_CHECK; pt <= DMA_IRQ_PT_AFTER_CHECK; pt++) {
        setup(&q, &u, 50, 400); atomic_store(&dma.sr, 0);
        dma_irq_arm(&q);
        j = (job_t){ &dma, &u, 0, 1, 1 };
        q.hook = pt == DMA_IRQ_PT_BEFORE_CHECK ? hook_before_check : hook_after_check; q.hook_arg = &j;
        t0 = dma_irq_now_us();
        rc = dma_irq_wait(&q, rd_sr, &dma, 64);
        took = dma_irq_now_us() - t0;
        char lbl[160];
        snprintf(lbl, sizeof lbl, "%s: no hang, right result (rc=%d, %lld us)",
                 pt == DMA_IRQ_PT_BEFORE_CHECK ? "done before the status re-read: seen by it, no sleep" : "done between the re-read and poll(): the pending event wakes it",
                 rc, (long long)took);
        CHECK(lbl, (pt == DMA_IRQ_PT_BEFORE_CHECK ? rc == DMA_IRQ_DONE_POLL : rc == DMA_IRQ_DONE_IRQ) && took < 100000);
        teardown(&q, &u);
    }

    printf("\n[d] missed interrupt: done, but no interrupt arrives\n");
    setup(&q, &u, 50, 40); atomic_store(&dma.sr, 0);
    dma_irq_arm(&q);
    j = (job_t){ &dma, &u, 2000, 1, 0 }; th = start_job(&j);
    t0 = dma_irq_now_us();
    rc = dma_irq_wait(&q, rd_sr, &dma, 0);
    took = dma_irq_now_us() - t0;
    pthread_join(th, NULL);
    CHECK("timeout fires, status says done: DMA_IRQ_DONE_MISSED", rc == DMA_IRQ_DONE_MISSED);
    CHECK("  ...counted as a missed interrupt (missed 1, irq 0, timeouts 0)", q.st.missed == 1 && q.st.irq == 0 && q.st.timeouts == 0);
    CHECK("  ...only after the timeout (floor 40 ms for a 0-byte job)", took >= 35000 && took < 500000);
    teardown(&q, &u);

    printf("\n[e] stuck hardware: nothing ever completes\n");
    setup(&q, &u, 50, 40); atomic_store(&dma.sr, 0);
    dma_irq_arm(&q);
    t0 = dma_irq_now_us();
    rc = dma_irq_wait(&q, rd_sr, &dma, 0);
    took = dma_irq_now_us() - t0;
    CHECK("returns DMA_IRQ_TIMEOUT (the caller reports a hardware failure)", rc == DMA_IRQ_TIMEOUT);
    CHECK("  ...after about the timeout, not before and not forever", took >= 35000 && took < 500000);
    CHECK("  ...counted: timeouts 1, missed 0", q.st.timeouts == 1 && q.st.missed == 0);
    atomic_store(&dma.sr, (1u << 4));
    CHECK("error bits in the status are reported at once (DMA_IRQ_ERR)", dma_irq_wait(&q, rd_sr, &dma, 0) == DMA_IRQ_ERR);
    teardown(&q, &u);

    printf("\n[f] re-arm\n");
    setup(&q, &u, 50, 400); atomic_store(&dma.sr, 0);
    dma_irq_arm(&q);
    j = (job_t){ &dma, &u, 3000, 1, 1 }; th = start_job(&j);
    rc = dma_irq_wait(&q, rd_sr, &dma, 64); pthread_join(th, NULL);
    CHECK("job 1 wakes on the interrupt", rc == DMA_IRQ_DONE_IRQ);
    atomic_store(&dma.sr, 0);                        /* clear IOC, start job 2 WITHOUT calling dma_irq_arm again */
    usleep(5000);
    j = (job_t){ &dma, &u, 3000, 1, 1 }; th = start_job(&j);
    rc = dma_irq_wait(&q, rd_sr, &dma, 64); pthread_join(th, NULL);
    CHECK("job 2 wakes too: only possible because wait re-armed after job 1", rc == DMA_IRQ_DONE_IRQ && atomic_load(&u.dropped) == 0);
    atomic_store(&dma.sr, DMA_DMASR_IOC);            /* a job that finishes while polling still raises an interrupt: stale event */
    fake_uio_fire(&u);
    usleep(5000);
    rc = dma_irq_wait(&q, rd_sr, &dma, 64);
    CHECK("job 3 finishes in the poll window (its interrupt stays pending)", rc == DMA_IRQ_DONE_POLL);
    atomic_store(&dma.sr, 0);
    dma_irq_arm(&q);                                 /* drains the stale event and re-enables */
    j = (job_t){ &dma, &u, 3000, 1, 1 }; th = start_job(&j);
    rc = dma_irq_wait(&q, rd_sr, &dma, 64); pthread_join(th, NULL);
    CHECK("job 4 after the stale event: arm drained it, so this wake-up is the real one", rc == DMA_IRQ_DONE_IRQ && q.st.spurious == 0);
    teardown(&q, &u);

    printf("\n[g] two engines at once (own UIO device and fd each, separate threads)\n");
    {
        dma_irq_t qa, qk; fake_uio_t ua, uk; fake_dma_t da, dk; job_t ja, jk; int ra = -9, rk = -9;
        setup(&qa, &ua, 50, 400); setup(&qk, &uk, 50, 400);
        atomic_store(&da.sr, 0); atomic_store(&dk.sr, 0);
        dma_irq_arm(&qa); dma_irq_arm(&qk);
        ja = (job_t){ &da, &ua, 8000, 1, 1 }; jk = (job_t){ &dk, &uk, 3000, 1, 1 };
        struct wa wa = { &qa, &da, &ra }, wk = { &qk, &dk, &rk };
        pthread_t tja = start_job(&ja), tjk = start_job(&jk), twa, twk;
        pthread_create(&twa, NULL, wait_thread, &wa); pthread_create(&twk, NULL, wait_thread, &wk);
        pthread_join(twa, NULL); pthread_join(twk, NULL); pthread_join(tja, NULL); pthread_join(tjk, NULL);
        CHECK("both waits return DMA_IRQ_DONE_IRQ", ra == DMA_IRQ_DONE_IRQ && rk == DMA_IRQ_DONE_IRQ);
        CHECK("  ...each woken by its own device (1 event each, no cross-talk)", atomic_load(&ua.fired) == 1 && atomic_load(&uk.fired) == 1 && qa.st.irq == 1 && qk.st.irq == 1);
        teardown(&qa, &ua); teardown(&qk, &uk);
    }

    printf("\n[h] level interrupt: clear the source, THEN re-enable (wait and pre-job drain)\n");
    {
        /* sanity: the fake is level-sensitive and flags a re-enable with the line still high */
        setup(&q, &u, 50, 400); u.level_fn = lvl_fn; u.level_ctx = &dma; atomic_store(&dma.sr, DMA_DMASR_IOC);
        dma_irq_arm(&q);                                 /* no clear callback: the wrong order, on purpose */
        usleep(10000);
        CHECK("fake: re-enable with bit 12 still set -> counted (rearm_high 1) and the interrupt re-fires at once", atomic_load(&u.rearm_high) == 1 && atomic_load(&u.fired) == 1);
        atomic_fetch_and(&dma.sr, ~DMA_DMASR_IOC);
        teardown(&q, &u);

        /* wait: the job finishes while we sleep; the wake-up must clear bit 12 before it re-enables */
        setup(&q, &u, 50, 400); u.level_fn = lvl_fn; u.level_ctx = &dma; atomic_store(&dma.sr, 0);
        q.clear = clr_fn; q.clear_ctx = &dma; q.hook = fake_uio_order_hook; q.hook_arg = &u;
        dma_irq_arm(&q);
        j = (job_t){ &dma, &u, 4000, 1, 1 }; th = start_job(&j);
        rc = dma_irq_wait(&q, rd_sr, &dma, 4096); pthread_join(th, NULL);
        usleep(10000);
        CHECK("wait: DONE_IRQ, not mistaken for a spurious wake (status read before the clear)", rc == DMA_IRQ_DONE_IRQ && q.st.spurious == 0);
        CHECK("  ...bit 12 is down afterwards and the fd was NOT re-enabled while it was up (rearm_high 0)", !(atomic_load(&dma.sr) & DMA_DMASR_IOC) && atomic_load(&u.rearm_high) == 0 && atomic_load(&u.reenable_high) == 0 && atomic_load(&u.reenable_calls) == 2);
        CHECK("  ...no re-fire: exactly one interrupt for the job, interrupt enabled again", atomic_load(&u.fired) == 1 && atomic_load(&u.enabled) == 1);
        teardown(&q, &u);

        /* pre-job drain: an old job left bit 12 set and an event pending */
        setup(&q, &u, 50, 400); u.level_fn = lvl_fn; u.level_ctx = &dma; atomic_store(&dma.sr, 0);
        q.clear = clr_fn; q.clear_ctx = &dma; q.hook = fake_uio_order_hook; q.hook_arg = &u;
        atomic_store(&u.enabled, 1); atomic_store(&dma.sr, DMA_DMASR_IOC); fake_uio_fire(&u);      /* leftover: line up, event pending */
        usleep(5000);
        CHECK("arm after a leftover: bit 12 is down at the moment of the fd write, and after it (reenable_high 0)", dma_irq_arm(&q) == 0 && !(atomic_load(&dma.sr) & DMA_DMASR_IOC));
        usleep(10000);
        CHECK("  ...nothing re-fired from the drain (fired 1 = the leftover only, rearm_high 0, enabled)", atomic_load(&u.rearm_high) == 0 && atomic_load(&u.reenable_high) == 0 && atomic_load(&u.reenable_calls) == 1 && atomic_load(&u.fired) == 1 && atomic_load(&u.enabled) == 1);
        j = (job_t){ &dma, &u, 3000, 1, 1 }; th = start_job(&j);
        rc = dma_irq_wait(&q, rd_sr, &dma, 64); pthread_join(th, NULL);
        CHECK("  ...the next job's wake-up is the real one (no spurious)", rc == DMA_IRQ_DONE_IRQ && q.st.spurious == 0);
        teardown(&q, &u);
    }

    printf("\nUIO lookup by name, timeout scaling\n");
    {
        char dir[] = "/tmp/pq_uio_XXXXXX"; char sys[200], dev[200], p[400];
        CHECK("temp dir", mkdtemp(dir) != NULL);
        snprintf(sys, sizeof sys, "%s/sys", dir); snprintf(dev, sizeof dev, "%s/dev", dir);
        mkdir(sys, 0700); mkdir(dev, 0700);
        static const char *names[] = { "keccak_dma", "aes_dma", "other" };
        static const int nums[] = { 3, 0, 1 };                  /* deliberately not in engine order: the number must not matter */
        for (int i = 0; i < 3; i++) {
            snprintf(p, sizeof p, "%s/uio%d", sys, nums[i]); mkdir(p, 0700);
            snprintf(p, sizeof p, "%s/uio%d/name", sys, nums[i]); FILE *f = fopen(p, "w"); fprintf(f, "%s\n", names[i]); fclose(f);
            snprintf(p, sizeof p, "%s/uio%d", dev, nums[i]); FILE *g = fopen(p, "w"); fclose(g);
        }
        setenv("PQ_UIO_SYSFS", sys, 1); setenv("PQ_UIO_DEVDIR", dev, 1);
        char path[200], have[200];
        CHECK("\"aes_dma\" is found as uio0", dma_irq_find("aes_dma", path, sizeof path, have, sizeof have) == 0 && strstr(path, "/dev/uio0") != NULL);
        CHECK("\"keccak_dma\" is found as uio3", dma_irq_find("keccak_dma", path, sizeof path, have, sizeof have) == 0 && strstr(path, "/dev/uio3") != NULL);
        CHECK("an unknown name is not found; the message lists what exists", dma_irq_find("nope", path, sizeof path, have, sizeof have) == -1 && strstr(have, "aes_dma") && strstr(have, "keccak_dma"));
        dma_irq_t aq, kq; char why[200];
        dma_irq_init(&aq); dma_irq_init(&kq);
        CHECK("attach by name opens the right device for each engine", dma_irq_attach(&aq, "aes_dma", why, sizeof why) == 0 && dma_irq_attach(&kq, "keccak_dma", why, sizeof why) == 0 &&
              strstr(aq.path, "uio0") && strstr(kq.path, "uio3") && aq.fd != kq.fd);
        dma_irq_t nq; dma_irq_init(&nq);
        CHECK("attach to a missing name fails with a one-line reason", dma_irq_attach(&nq, "missing", why, sizeof why) == -1 && strstr(why, "no UIO device named \"missing\"") && !strchr(why, '\n'));
        dma_irq_detach(&aq); dma_irq_detach(&kq);
        unsetenv("PQ_UIO_SYSFS"); unsetenv("PQ_UIO_DEVDIR");
        dma_irq_t t; dma_irq_init(&t);
        CHECK("timeout floor for a 0-byte job", dma_irq_timeout_ms(&t, 0) == DMA_IRQ_TIMEOUT_FLOOR_MS);
        CHECK("timeout grows with the job (1 MiB > 64 KiB > 0) and has a margin over 100 MB/s",
              dma_irq_timeout_ms(&t, 1 << 20) > dma_irq_timeout_ms(&t, 1 << 16) && dma_irq_timeout_ms(&t, 1 << 16) > dma_irq_timeout_ms(&t, 0) &&
              dma_irq_timeout_ms(&t, 1 << 20) >= 100 * ((1u << 20) / (100u * 1000)));
        CHECK("poll window default is 50 us", t.poll_us == 50 && DMA_IRQ_POLL_US_DEFAULT == 50);
        snprintf(p, sizeof p, "rm -rf %s", dir); (void)!system(p);
    }

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
