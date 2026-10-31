#ifndef L2_DISCOVER_H
#define L2_DISCOVER_H

/*
 * l2_discover.h -- which stations are on the gateway's access point (Linux).
 *
 * The gateway is the Wi-Fi AP for its devices, so the AP's station list says who could be
 * reached: `iw dev <iface> station dump` prints one "Station aa:bb:cc:dd:ee:ff (on wlan0)"
 * block per associated station. Phones and laptops are listed too; they just ignore our
 * EtherType. Any command printing "Station <address>" lines works (the PC tests print
 * unix: socket paths), see --l2-stations-cmd.
 */

#include <stdio.h>
#include <string.h>
#include "session-management/l2_link.h"

/* Parse every "Station <address>" line of text. Returns how many addresses were stored. */
static inline int l2_parse_station_dump(const char *text, l2_addr_t *out, int max)
{
    int n = 0;
    const char *p = text;
    while (p && *p && n < max) {
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "Station ", 8) == 0 && l2_parse_addr(p + 8, &out[n]) == 0) n++;
        p = strchr(p, '\n');
        if (p) p++;
    }
    return n;
}

/* Run cmd and parse its output. Returns how many addresses were found, -1 if cmd failed. */
static inline int l2_discover_stations(const char *cmd, l2_addr_t *out, int max)
{
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    static __thread char text[65536];
    size_t len = fread(text, 1, sizeof(text) - 1, f);
    text[len] = '\0';
    int st = pclose(f);
    if (st == -1) return -1;
    return l2_parse_station_dump(text, out, max);
}

#endif /* L2_DISCOVER_H */
