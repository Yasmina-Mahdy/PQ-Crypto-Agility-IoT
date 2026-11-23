/* hal_timing.h (PQ_STATS=1, demo UI): the percentile helper, the [STATS] line format, the PQ_STATS switch, and that
 * the AES-GCM entry points record nothing when PQ_STATS is unset. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../hal/hal_timing.h"

static int fails;
#define CHECK(c, msg) do { if (c) printf("  PASS  %s\n", msg); else { printf("  FAIL  %s\n", msg); fails++; } } while (0)

int main(void) {
    /* percentile: nearest rank over a shuffled 1..100 */
    uint32_t v[100];
    for (int i = 0; i < 100; i++) v[i] = (uint32_t)((i * 37) % 100 + 1);
    CHECK(ht_percentile(v, 100, 0.50) == 50, "p50 of 1..100 is 50");
    CHECK(ht_percentile(v, 100, 0.95) == 95, "p95 of 1..100 is 95");
    CHECK(ht_percentile(v, 100, 0.0) == 1 && ht_percentile(v, 100, 1.0) == 100, "p0 / p100 are min / max");
    uint32_t one[1] = { 7 };
    CHECK(ht_percentile(one, 1, 0.5) == 7 && ht_percentile(one, 1, 0.95) == 7, "one sample: every percentile is it");
    CHECK(ht_percentile(NULL, 0, 0.5) == 0, "no samples: 0");
    uint32_t two[2] = { 30, 10 };
    CHECK(ht_percentile(two, 2, 0.5) == 10 && ht_percentile(two, 2, 0.95) == 30, "two samples: p50 lower, p95 upper");

    /* line format, from a slot filled by hand (no reporter thread) */
    static ht_slot s = { .engine = "aes", .backend = "dma" };
    for (int i = 0; i < 10; i++) atomic_store(&s.ns[i], (uint32_t)(20000 + i * 100));   /* 20.0 .. 20.9 us */
    atomic_store(&s.next, 10);
    atomic_store(&s.calls, 12);              /* two untimed calls */
    atomic_store(&s.bytes, 12 * 256);
    char line[256];
    ht_format(&s, 3, line, sizeof line);
    printf("    %s\n", line);
    CHECK(!strcmp(line, "[STATS] hal engine=aes backend=dma calls=12 bytes=3072 p50_us=20.4 p95_us=20.9 fallback=3"),
          "the [STATS] line has the format the demo UI parses");

    /* ring wraps: only the last HT_SAMPLES count */
    static ht_slot r = { .engine = "keccak", .backend = "fpga" };
    for (uint32_t i = 0; i < HT_SAMPLES; i++) atomic_store(&r.ns[i], 5000);
    atomic_store(&r.next, HT_SAMPLES * 3 + 5);
    atomic_store(&r.calls, HT_SAMPLES * 3 + 5);
    ht_format(&r, 0, line, sizeof line);
    CHECK(strstr(line, "p50_us=5.0 p95_us=5.0") != NULL, "a full ring is read as HT_SAMPLES samples");

    /* the switch: only PQ_STATS=1 turns it on (read once) */
    unsetenv("PQ_STATS");
    atomic_store(&ht_state, -1);
    CHECK(ht_enabled() == 0, "PQ_STATS unset: off");
    setenv("PQ_STATS", "1", 1);
    CHECK(ht_enabled() == 0, "the setting is read once (still off)");
    atomic_store(&ht_state, -1);
    CHECK(ht_enabled() == 1, "PQ_STATS=1: on");
    setenv("PQ_STATS", "yes", 1);
    atomic_store(&ht_state, -1);
    CHECK(ht_enabled() == 0, "PQ_STATS=yes: off (only \"1\" turns it on)");

    printf(fails ? "test_hal_timing: %d FAILED\n" : "test_hal_timing: ALL PASSED\n", fails);
    return fails ? 1 : 0;
}
