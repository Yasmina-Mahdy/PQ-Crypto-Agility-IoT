/*
 * fake_uio.h - a fake /dev/uioN for tests (no board): a SOCK_SEQPACKET pair. The code under test holds one end
 * (fake.dev, passed to the engine as its UIO fd): read() returns a 4-byte event count, write() of 4 bytes re-enables.
 * A reader thread on the other end models the kernel's uio_pdrv_genirq: an interrupt is DELIVERED only while it is
 * enabled; delivering one disables it until user space writes the 4-byte 1 again. So a missing re-arm shows up as a
 * lost interrupt, exactly as on the board.
 *
 * LEVEL-sensitive, like the board's lines: the test sets level_fn (reads the simulated source, i.e. DMASR bit 12). When
 * the fd is re-enabled while level_fn() is true the interrupt is delivered AGAIN at once, and the violation is counted
 * in rearm_high (re-enabled before the source was cleared). Clearing bit 12 drops the line.
 */
#ifndef FAKE_UIO_H
#define FAKE_UIO_H
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    int dev, tst;                       /* dev: given to the engine (dup'ed by the test); tst: the "kernel" end */
    atomic_int enabled;
    atomic_ulong rearms, fired, dropped, events;
    atomic_ulong reenable_calls, reenable_high;   /* sampled by fake_uio_order_hook AT the fd write: calls, and calls with the line high */
    atomic_ulong rearm_high;            /* re-enables seen while the source line was still high (wrong order) */
    int (*level_fn)(void *);            /* 1 = the interrupt source (DMASR bit 12) is set; NULL = edge-style fake */
    void *level_ctx;
    pthread_mutex_t mu;
    pthread_t th;
} fake_uio_t;

static void *fake_uio_reader(void *a) {
    fake_uio_t *u = a;
    for (;;) {
        uint32_t v;
        ssize_t r = recv(u->tst, &v, sizeof v, 0);
        if (r != (ssize_t)sizeof v) break;
        pthread_mutex_lock(&u->mu);
        atomic_fetch_add(&u->rearms, 1);
        if (u->level_fn && u->level_fn(u->level_ctx)) {          /* level line still high: fires again immediately */
            atomic_fetch_add(&u->rearm_high, 1);
            uint32_t n = (uint32_t)atomic_fetch_add(&u->events, 1) + 1;
            (void)!send(u->tst, &n, sizeof n, 0);
            atomic_fetch_add(&u->fired, 1);
        } else atomic_store(&u->enabled, 1);
        pthread_mutex_unlock(&u->mu);
    }
    return NULL;
}
/* dma_irq hook (hook_arg = the fake_uio_t): at DMA_IRQ_PT_BEFORE_REENABLE (immediately before the 4-byte write to the fd)
 * the interrupt source must already be clear. Deterministic: it samples the line at the write, not when the fake kernel
 * thread later gets round to reading the datagram. Other hook points are ignored. */
static void fake_uio_order_hook(void *arg, int point) {
    fake_uio_t *u = arg;
    if (point != 3 /* DMA_IRQ_PT_BEFORE_REENABLE */) return;
    atomic_fetch_add(&u->reenable_calls, 1);
    if (u->level_fn && u->level_fn(u->level_ctx)) atomic_fetch_add(&u->reenable_high, 1);
}
static int fake_uio_open(fake_uio_t *u) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) return -1;
    u->dev = sv[0]; u->tst = sv[1];
    atomic_store(&u->enabled, 0); atomic_store(&u->rearms, 0); atomic_store(&u->fired, 0); atomic_store(&u->dropped, 0); atomic_store(&u->events, 0); atomic_store(&u->rearm_high, 0); atomic_store(&u->reenable_calls, 0); atomic_store(&u->reenable_high, 0);
    u->level_fn = NULL; u->level_ctx = NULL; pthread_mutex_init(&u->mu, NULL);
    pthread_create(&u->th, NULL, fake_uio_reader, u);
    return 0;
}
/* The hardware raises its interrupt line: delivered only if enabled (waits briefly for a re-arm still in flight). */
static void fake_uio_fire(fake_uio_t *u) {
    for (int i = 0; i < 100 && !atomic_load(&u->enabled); i++) usleep(1000);
    int one = 1;
    pthread_mutex_lock(&u->mu);
    int got = atomic_compare_exchange_strong(&u->enabled, &one, 0);
    pthread_mutex_unlock(&u->mu);
    if (got) {
        uint32_t n = (uint32_t)atomic_fetch_add(&u->events, 1) + 1;
        (void)!send(u->tst, &n, sizeof n, 0);
        atomic_fetch_add(&u->fired, 1);
    } else atomic_fetch_add(&u->dropped, 1);
}
static void fake_uio_close(fake_uio_t *u) {
    shutdown(u->tst, SHUT_RDWR);
    pthread_join(u->th, NULL);
    close(u->tst); close(u->dev);
    pthread_mutex_destroy(&u->mu);
}
#endif
