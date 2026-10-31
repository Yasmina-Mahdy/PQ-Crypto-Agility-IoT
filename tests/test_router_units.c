/*
 * test_router_units.c -- the routing label (route.h), the idle-timeout rules
 * (idle_timeout.h) and the AP station-list parser (l2_discover.h). No network.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "session-management/route.h"
#include "session-management/idle_timeout.h"
#include "session-management/l2_discover.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } else printf("ok:   %s\n", msg); } while (0)

static void labels(void)
{
    uint8_t buf[256];
    route_msg_t m;
    size_t n = route_encode(buf, sizeof buf, ROUTE_TO, "server-a", 0, 0, 0, "hi", 2);
    CHECK(n == ROUTE_HDR + 8 + 2 && route_decode(buf, n, &m) == 0 && m.kind == ROUTE_TO &&
          !strcmp(m.name, "server-a") && m.data_len == 2 && !memcmp(m.data, "hi", 2), "TO label round-trips");
    n = route_encode(buf, sizeof buf, ROUTE_FROM, "device-01", 1, 1, 0, "x", 1);
    CHECK(route_decode(buf, n, &m) == 0 && m.kind == ROUTE_FROM && m.kem == 1 && m.sig == 1, "FROM label keeps the origin hop's modes");
    n = route_encode(buf, sizeof buf, ROUTE_ERR, "nobody", 0, 0, ROUTE_ERR_NO_SUCH_NODE, NULL, 0);
    CHECK(route_decode(buf, n, &m) == 0 && m.code == ROUTE_ERR_NO_SUCH_NODE && m.data_len == 0, "ERR label carries its reason");
    CHECK(route_decode((const uint8_t *)"hello from the device #2", 24, &m) < 0, "plain text is not mistaken for a label");
    char longname[80];
    memset(longname, 'a', sizeof longname - 1); longname[79] = 0;
    CHECK(route_encode(buf, sizeof buf, ROUTE_TO, longname, 0, 0, 0, NULL, 0) == 0, "over-long names are refused");
    CHECK(route_encode(buf, 10, ROUTE_TO, "server-a", 0, 0, 0, "toolong", 7) == 0, "a label that does not fit is refused");
    buf[5] = 200;
    CHECK(route_decode(buf, 20, &m) < 0, "a corrupt name length is rejected");
}

static void timeouts(void)
{
    idle_timer_t t;
    idle_init(&t, IDLE_DEFAULT_INIT_MS, 1.0, IDLE_DEFAULT_MIN_MS, IDLE_DEFAULT_MAX_MS);
    CHECK(t.timeout_ms == 120000, "classical starts at 120 s");
    idle_timer_t p;
    idle_init(&p, IDLE_DEFAULT_INIT_MS, idle_cost_ratio(5.0, 15.0), IDLE_DEFAULT_MIN_MS, IDLE_DEFAULT_MAX_MS);
    CHECK(p.timeout_ms == 360000, "PQ starts at 120 s x handshake-cost ratio (3x -> 360 s)");
    idle_init(&p, IDLE_DEFAULT_INIT_MS, 1000.0, IDLE_DEFAULT_MIN_MS, IDLE_DEFAULT_MAX_MS);
    CHECK(p.timeout_ms == IDLE_DEFAULT_MAX_MS, "never above the 30 min cap");
    CHECK(idle_cost_ratio(10.0, 5.0) == 1.0, "a PQ handshake cheaper than classical never shortens the timeout");

    CHECK(!idle_expired(&t, 1000, 1000 + 119999) && idle_expired(&t, 1000, 1000 + 120000), "expires after exactly the timeout");

    /* the example timeline: idle close at t=220 s, needed again at t=230 s -> closed too early */
    idle_on_idle_close(&t, 220000);
    CHECK(idle_on_reopen(&t, 230000) == +1 && t.timeout_ms == 240000, "re-opened 10 s after an idle close: timeout doubles to 240 s");

    /* two idle closes in a row, each followed by a long gap -> halve */
    idle_on_idle_close(&t, 1000000);
    CHECK(idle_on_reopen(&t, 1000000 + 500000) == 0 && t.timeout_ms == 240000, "one long gap: unchanged");
    idle_on_idle_close(&t, 2000000);
    CHECK(idle_on_reopen(&t, 2000000 + 500000) == -1 && t.timeout_ms == 120000, "two long gaps in a row: timeout halves");

    idle_init(&t, 12000, 1.0, IDLE_DEFAULT_MIN_MS, IDLE_DEFAULT_MAX_MS);
    for (int i = 0; i < 10; i++) { idle_on_idle_close(&t, 0); idle_on_reopen(&t, 10000000); }
    CHECK(t.timeout_ms == IDLE_DEFAULT_MIN_MS, "never below the 10 s floor");
    CHECK(idle_on_reopen(&t, 5) == 0, "a re-open that did not follow an idle close changes nothing");
}

static void stations(void)
{
    const char *dump =
        "Station 3c:71:bf:aa:bb:01 (on wlan0)\n"
        "\tinactive time:\t30 ms\n"
        "\trx bytes:\t1234\n"
        "Station 3c:71:bf:aa:bb:02 (on wlan0)\n"
        "\tsignal:  \t-40 dBm\n"
        "Station unix:/tmp/dev3.sock\n"
        "Station not-an-address\n";
    l2_addr_t a[8];
    int n = l2_parse_station_dump(dump, a, 8);
    CHECK(n == 3, "station dump: three stations found, junk ignored");
    CHECK(n == 3 && a[0].mac[5] == 0x01 && a[1].mac[5] == 0x02 && !strcmp(a[2].path, "/tmp/dev3.sock"),
          "station dump: MACs and socket paths parsed");
    n = l2_discover_stations("printf 'Station aa:bb:cc:dd:ee:ff (on wlan0)\\n'", a, 8);
    CHECK(n == 1 && a[0].mac[0] == 0xaa, "station list read from a command's output");
}

int main(void)
{
    labels();
    timeouts();
    stations();
    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}
