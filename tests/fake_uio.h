/*
 * fake_uio.h - a fake /dev/uioN for tests (no board): a SOCK_SEQPACKET pair. The code under test holds one end
 * (fake.dev, passed to the engine as its UIO fd): read() returns a 4-byte event count, write() of 4 bytes re-enables.
 * A reader thread on the other end models the kernel's uio_pdrv_genirq: an interrupt is DELIVERED only while it is
 * enabled; delivering one disables it until user space writes the 4-byte 1 again. So a missing re-arm shows up as a
 * lost interrupt, exactly as on the board.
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
    pthread_t th;
} fake_uio_t;

static void *fake_uio_reader(void *a) {
    fake_uio_t *u = a;
    for (;;) {
        uint32_t v;
        ssize_t r = recv(u->tst, &v, sizeof v, 0);
        if (r != (ssize_t)sizeof v) break;
        atomic_store(&u->enabled, 1);
        atomic_fetch_add(&u->rearms, 1);
    }
    return NULL;
}
static int fake_uio_open(fake_uio_t *u) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) return -1;
    u->dev = sv[0]; u->tst = sv[1];
    atomic_store(&u->enabled, 0); atomic_store(&u->rearms, 0); atomic_store(&u->fired, 0); atomic_store(&u->dropped, 0); atomic_store(&u->events, 0);
    pthread_create(&u->th, NULL, fake_uio_reader, u);
    return 0;
}
/* The hardware raises its interrupt line: delivered only if enabled (waits briefly for a re-arm still in flight). */
static void fake_uio_fire(fake_uio_t *u) {
    for (int i = 0; i < 100 && !atomic_load(&u->enabled); i++) usleep(1000);
    int one = 1;
    if (atomic_compare_exchange_strong(&u->enabled, &one, 0)) {
        uint32_t n = (uint32_t)atomic_fetch_add(&u->events, 1) + 1;
        (void)!send(u->tst, &n, sizeof n, 0);
        atomic_fetch_add(&u->fired, 1);
    } else atomic_fetch_add(&u->dropped, 1);
}
static void fake_uio_close(fake_uio_t *u) {
    shutdown(u->tst, SHUT_RDWR);
    pthread_join(u->th, NULL);
    close(u->tst); close(u->dev);
}
#endif
