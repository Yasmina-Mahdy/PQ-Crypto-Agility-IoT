#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "risk_collect.h"

/* ── Injectable /proc paths (real paths by default) ─────────────────────── */
static const char *g_proc_net_dev_path  = "/proc/net/dev";
static const char *g_proc_net_snmp_path = "/proc/net/snmp";

void risk_collect_set_proc_net_dev_path(const char *path)
{
    g_proc_net_dev_path = path;
}

void risk_collect_set_proc_net_snmp_path(const char *path)
{
    g_proc_net_snmp_path = path;
}

/* ── /proc/net/dev ───────────────────────────────────────────────────────── */

/*
 * /proc/net/dev line format (after 2 header lines):
 *
 *   <iface>: rx_bytes rx_pkts rx_err rx_drop rx_fifo rx_frame rx_comp rx_mc
 *            tx_bytes tx_pkts tx_err tx_drop tx_fifo tx_colls tx_carr tx_comp
 *
 * We only need rx_pkts [1], rx_err [2], rx_drop [3], tx_pkts [9].
 */
int risk_collect_interface_stats(const char *interface_name,
                                  InterfaceStats *stats)
{
    if (!interface_name || !stats) {
        fprintf(stderr, "risk_collect_interface_stats: NULL argument\n");
        return -1;
    }

    FILE *f = fopen(g_proc_net_dev_path, "r");
    if (!f) {
        fprintf(stderr, "risk_collect_interface_stats: cannot open '%s': %s\n",
                g_proc_net_dev_path, strerror(errno));
        return -1;
    }

    char line[256];
    /* skip the two header lines */
    if (!fgets(line, sizeof(line), f) || !fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }

    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        /* find the colon that separates interface name from data */
        char *colon = strchr(line, ':');
        if (!colon) continue;

        /* extract and trim the interface name */
        char iface[IFACE_NAME_MAX] = {0};
        int len = (int)(colon - line);
        int start = 0;
        while (start < len && line[start] == ' ') start++;
        int copy = len - start;
        if (copy <= 0 || copy >= IFACE_NAME_MAX) continue;
        memcpy(iface, line + start, (size_t)copy);
        iface[copy] = '\0';

        if (strncmp(iface, interface_name, IFACE_NAME_MAX - 1) != 0) continue;

        /* parse 16 numeric fields after the colon */
        unsigned long long fields[16] = {0};
        char *data = colon + 1;
        int parsed = sscanf(data,
            "%llu %llu %llu %llu %llu %llu %llu %llu "
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &fields[0],  &fields[1],  &fields[2],  &fields[3],
            &fields[4],  &fields[5],  &fields[6],  &fields[7],
            &fields[8],  &fields[9],  &fields[10], &fields[11],
            &fields[12], &fields[13], &fields[14], &fields[15]);

        if (parsed < 10) {
            fprintf(stderr,
                    "risk_collect_interface_stats: short parse for '%s' (%d fields)\n",
                    interface_name, parsed);
            fclose(f);
            return -1;
        }

        stats->rx_packets_curr = fields[1];   /* rx_pkts  */
        stats->rx_errors_curr  = fields[2];   /* rx_err   */
        stats->rx_drop_curr    = fields[3];   /* rx_drop  */
        stats->tx_packets_curr = fields[9];   /* tx_pkts  */
        strncpy(stats->interface_name, interface_name, IFACE_NAME_MAX - 1);

        found = 1;
        break;
    }

    fclose(f);
    if (!found) {
        fprintf(stderr,
                "risk_collect_interface_stats: interface '%s' not found in %s\n",
                interface_name, g_proc_net_dev_path);
        return -1;
    }
    return 0;
}

/* ── /proc/net/snmp — RetransSegs ────────────────────────────────────────── */

/*
 * /proc/net/snmp contains header/value pairs, one per protocol.
 * The Tcp section looks like:
 *
 *   Tcp: RtoAlgorithm RtoMin ... OutSegs RetransSegs InErrs OutRsts ...
 *   Tcp: 1 200 120000 -1 ... 90000 500 10 100 ...
 *
 * RetransSegs is the 12th value field (1-indexed after "Tcp:").
 * We skip 11 fields and read the 12th.
 */
int risk_collect_retransmit_stats(InterfaceStats *stats)
{
    if (!stats) return -1;

    FILE *f = fopen(g_proc_net_snmp_path, "r");
    if (!f) {
        fprintf(stderr, "risk_collect_retransmit_stats: cannot open '%s': %s\n",
                g_proc_net_snmp_path, strerror(errno));
        return -1;
    }

    char line[512];
    /* Find the second "Tcp:" line (first is the header, second is values) */
    int tcp_lines_seen = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Tcp:", 4) != 0) continue;
        tcp_lines_seen++;
        if (tcp_lines_seen < 2) continue;   /* skip the header line */

        /* parse 16 fields; RetransSegs is field index 11 (0-based after label) */
        unsigned long long fields[16] = {0};
        int parsed = sscanf(line + 4,   /* skip "Tcp:" */
            "%llu %llu %llu %llu %llu %llu %llu %llu "
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &fields[0],  &fields[1],  &fields[2],  &fields[3],
            &fields[4],  &fields[5],  &fields[6],  &fields[7],
            &fields[8],  &fields[9],  &fields[10], &fields[11],
            &fields[12], &fields[13], &fields[14], &fields[15]);

        if (parsed < 12) {
            fprintf(stderr,
                    "risk_collect_retransmit_stats: short parse (%d fields)\n",
                    parsed);
            fclose(f);
            return -1;
        }

        /* field[11] = RetransSegs (RtoAlgorithm=0 ... OutSegs=10, RetransSegs=11) */
        stats->retransmit_curr = fields[11];
        fclose(f);
        return 0;
    }

    fprintf(stderr, "risk_collect_retransmit_stats: Tcp values line not found\n");
    fclose(f);
    return -1;
}

/* ── iptables helpers ────────────────────────────────────────────────────── */

/* Run an iptables command via popen. Returns 0 if exit code is 0. */
static int run_ipt(const char *cmd)
{
    FILE *p = popen(cmd, "r");
    if (!p) {
        fprintf(stderr, "run_ipt: popen failed for: %s\n", cmd);
        return -1;
    }
    int rc = pclose(p);
    return (rc == 0) ? 0 : -1;
}

int risk_collect_init_chain(void)
{
    /* Create RISK_COUNTERS chain — silently ignore "already exists" */
    run_ipt("iptables -N RISK_COUNTERS 2>/dev/null");

    /* Add a RETURN rule at chain end so traffic falls back to FORWARD */
    run_ipt("iptables -A RISK_COUNTERS -j RETURN 2>/dev/null");

    /* Jump from FORWARD to RISK_COUNTERS (idempotent check first) */
    if (run_ipt("iptables -C FORWARD -j RISK_COUNTERS 2>/dev/null") != 0)
        return run_ipt("iptables -I FORWARD -j RISK_COUNTERS");

    return 0;
}

void risk_collect_destroy_chain(void)
{
    run_ipt("iptables -D FORWARD -j RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -F RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -X RISK_COUNTERS 2>/dev/null");
}

int risk_collect_setup_device_rule(const char *device_ip,
                                    const char *interface_name)
{
    if (!device_ip || !interface_name) return -1;

    char cmd[256];
    /* Insert source and destination counting rules before the tail RETURN */
    snprintf(cmd, sizeof(cmd),
             "iptables -I RISK_COUNTERS 1 -s %s -i %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    if (run_ipt(cmd) != 0) return -1;

    snprintf(cmd, sizeof(cmd),
             "iptables -I RISK_COUNTERS 1 -d %s -o %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    return run_ipt(cmd);
}

int risk_collect_teardown_device_rule(const char *device_ip,
                                       const char *interface_name)
{
    if (!device_ip || !interface_name) return -1;

    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "iptables -D RISK_COUNTERS -s %s -i %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    run_ipt(cmd);

    snprintf(cmd, sizeof(cmd),
             "iptables -D RISK_COUNTERS -d %s -o %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    run_ipt(cmd);
    return 0;
}

/*
 * Parse `iptables -L RISK_COUNTERS -v -n -x` output.
 *
 * Output format (with -v -n -x):
 *   pkts bytes target prot opt in out source destination
 *   5    450   RETURN all  --  eth0 *  192.168.1.10  0.0.0.0/0
 *
 * We sum pkts/bytes from both the source rule and the dest rule for this IP.
 */
int risk_collect_device_iface_stats(const char       *device_ip,
                                     const char       *interface_name,
                                     DeviceIfaceState *dev_state)
{
    if (!device_ip || !interface_name || !dev_state) return -1;

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "iptables -L RISK_COUNTERS -v -n -x 2>/dev/null");

    FILE *p = popen(cmd, "r");
    if (!p) {
        fprintf(stderr,
                "risk_collect_device_iface_stats: popen failed\n");
        return -1;
    }

    unsigned long long total_pkts  = 0;
    unsigned long long total_bytes = 0;
    int found = 0;

    char line[512];
    while (fgets(line, sizeof(line), p)) {
        /* Skip header lines */
        if (line[0] == 'C' || line[0] == 'p') continue;  /* Chain/pkts header */

        if (!strstr(line, device_ip)) continue;

        unsigned long long pkts = 0, bytes = 0;
        /* sscanf: pkts bytes target prot opt in out source destination */
        if (sscanf(line, "%llu %llu", &pkts, &bytes) == 2) {
            total_pkts  += pkts;
            total_bytes += bytes;
            found++;
        }
    }
    pclose(p);

    if (!found) return -1;

    dev_state->packets_curr = total_pkts;
    dev_state->bytes_curr   = total_bytes;
    strncpy(dev_state->device_ip, device_ip, sizeof(dev_state->device_ip) - 1);
    return 0;
}
