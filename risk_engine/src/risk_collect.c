#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <stddef.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include "risk_collect.h"

/* ── Injectable paths and test mode ─────────────────────────────────────── */

static const char *g_proc_net_dev_path  = "/proc/net/dev";
static const char *g_proc_net_snmp_path = "/proc/net/snmp";
static int         g_test_mode          = 0;
static int         g_iptables_available = 0;

/* Monotonically increasing mock counter: each call to device_iface_stats
 * in test mode returns this value multiplied by fixed increments. */
static unsigned long long g_mock_call_count = 0;
#define MOCK_PKT_PER_CALL  1000ULL
#define MOCK_BYTE_PER_CALL 512000ULL

void risk_collect_set_proc_net_dev_path(const char *path)
{
    g_proc_net_dev_path = path;
}

void risk_collect_set_proc_net_snmp_path(const char *path)
{
    g_proc_net_snmp_path = path;
}

void risk_collect_set_test_mode(int enabled)
{
    g_test_mode      = enabled;
    g_mock_call_count = 0;   /* reset so each test starts from a clean baseline */
}

/* ── Time ────────────────────────────────────────────────────────────────── */

long risk_collect_current_time(void)
{
    return (long)time(NULL);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Per-socket TCP_INFO (Phase 3, gap #9 fix)
 *
 * struct tcp_info's layout has grown across kernel versions (fields added
 * over time, e.g. tcpi_segs_in/out came much later than the struct's
 * original fields). The four fields this reads — tcpi_total_retrans,
 * tcpi_lost, tcpi_rtt, tcpi_rttvar — are all part of the struct's original,
 * long-stable layout, present on any kernel this project targets (Ubuntu
 * x86-64 per RISK_COLLECT.h's existing REVIEW LATER note; unconfirmed on
 * Zynq ARM, same open item as the /proc paths below).
 *
 * The compatibility guard here is deliberately simple: trust getsockopt's
 * own success/failure and the optlen it returns, rather than probing
 * individual field offsets — if the kernel is too old or the fd is bad,
 * getsockopt itself reports that, and the caller (risk_ers.c) falls back to
 * the host-wide /proc path entirely. There is no partial/degraded read.
 * ════════════════════════════════════════════════════════════════════════ */
int risk_collect_socket_tcp_info(int fd, SocketTcpInfo *out)
{
    if (!out) return -1;
    if (fd < 0) return -1;

    struct tcp_info info;
    socklen_t len = sizeof(info);
    memset(&info, 0, sizeof(info));

    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0) {
        /* EBADF (caller closed the fd), ENOPROTOOPT (not a TCP socket), etc.
         * Log once per call so a stuck bad registration is visible, but
         * never crash — the caller falls back to /proc. */
        fprintf(stderr, "risk_collect_socket_tcp_info: getsockopt(fd=%d) failed: %s\n",
                fd, strerror(errno));
        return -1;
    }

    /* Kernel returned less than we asked for — too old to trust the fields
     * this needs (offsetof(tcpi_rttvar) is well within any struct tcp_info
     * that has ever shipped, so this check is a floor, not a real limit). */
    if (len < (socklen_t)(offsetof(struct tcp_info, tcpi_rttvar) + sizeof(info.tcpi_rttvar))) {
        fprintf(stderr,
                "risk_collect_socket_tcp_info: kernel returned only %u bytes of "
                "tcp_info, too old for this path\n", (unsigned)len);
        return -1;
    }

    out->total_retrans = info.tcpi_total_retrans;
    out->lost          = info.tcpi_lost;
    out->rtt_us        = info.tcpi_rtt;
    out->rttvar_us      = info.tcpi_rttvar;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════
 * /proc/net/dev — interface counters
 *
 * Real kernel format (after 2 header lines):
 *
 *   <iface>: f0      f1      f2   f3   f4   f5    f6         f7
 *            rx_bytes rx_pkts err  drop fifo frame compressed multicast
 *            f8       f9      f10  f11  f12  f13   f14        f15
 *            tx_bytes tx_pkts err  drop fifo colls carrier    compressed
 *
 * Fields we use:
 *   f1  rx_packets  (rx packet count)
 *   f2  rx_errors
 *   f3  rx_drop
 *   f8  tx_bytes    (tx byte count — used for tx_pattern packet size avg)
 *   f9  tx_packets  (tx packet count, index 9 counting from 0 after the colon)
 * ════════════════════════════════════════════════════════════════════════ */
int risk_collect_interface_stats(const char *interface_name, InterfaceStats *stats)
{
    if (!interface_name || !stats) {
        fprintf(stderr, "risk_collect_interface_stats: NULL argument\n");
        return -1;
    }

    FILE *fp = fopen(g_proc_net_dev_path, "r");
    if (!fp) {
        fprintf(stderr, "risk_collect_interface_stats: cannot open '%s': %s\n",
                g_proc_net_dev_path, strerror(errno));
        return -1;
    }

    char line[256];
    /* Skip two header lines */
    if (!fgets(line, sizeof(line), fp) || !fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return -1;
    }

    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;

        /* Trim leading whitespace from interface name */
        char iface[IFACE_NAME_MAX] = {0};
        int len = (int)(colon - line);
        int start = 0;
        while (start < len && line[start] == ' ') start++;
        int copy = len - start;
        if (copy <= 0 || copy >= IFACE_NAME_MAX) continue;
        memcpy(iface, line + start, (size_t)copy);
        iface[copy] = '\0';

        if (strncmp(iface, interface_name, IFACE_NAME_MAX - 1) != 0) continue;

        /* Parse all 16 fields after the colon.
         * rx side: [0]=bytes [1]=packets [2]=errs [3]=drop [4]=fifo [5]=frame [6]=comp [7]=mc
         * tx side: [8]=bytes [9]=packets [10]=errs [11]=drop [12]=fifo [13]=colls [14]=carrier [15]=comp */
        unsigned long long flds[16] = {0};
        int parsed = sscanf(colon + 1,
            "%llu %llu %llu %llu %llu %llu %llu %llu "
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &flds[0],  &flds[1],  &flds[2],  &flds[3],
            &flds[4],  &flds[5],  &flds[6],  &flds[7],
            &flds[8],  &flds[9],  &flds[10], &flds[11],
            &flds[12], &flds[13], &flds[14], &flds[15]);

        if (parsed < 10) {
            fprintf(stderr,
                    "risk_collect_interface_stats: short parse for '%s' (%d fields)\n",
                    interface_name, parsed);
            fclose(fp);
            return -1;
        }

        stats->rx_packets_curr = flds[1];   /* rx_pkts  — field index 1 */
        stats->rx_errors_curr  = flds[2];   /* rx_errs  — field index 2 */
        stats->rx_drop_curr    = flds[3];   /* rx_drop  — field index 3 */
        stats->tx_bytes_curr   = flds[8];   /* tx_bytes — field index 8 */
        stats->tx_packets_curr = flds[9];   /* tx_pkts  — field index 9 */
        strncpy(stats->interface_name, interface_name, IFACE_NAME_MAX - 1);
        found = 1;
        break;
    }

    fclose(fp);
    if (!found) {
        fprintf(stderr, "risk_collect_interface_stats: interface '%s' not found in %s\n",
                interface_name, g_proc_net_dev_path);
        return -1;
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════
 * /proc/net/snmp — TCP RetransSegs
 *
 * Real format (multiple protocol blocks in same file):
 *   Ip: <headers...>
 *   Ip: <values...>
 *   ...
 *   Tcp: RtoAlgorithm RtoMin ... OutSegs RetransSegs InErrs OutRsts ...
 *   Tcp: 1 200 120000 ...  11000 42 0 0 ...
 *
 * Strategy: find the Tcp header line, locate "RetransSegs" by string search
 * to get its 0-based column index, then read that column from the data line.
 * This is robust against reordering of fields in future kernels.
 * ════════════════════════════════════════════════════════════════════════ */

/* Return the 0-based column index of needle in a whitespace-separated header.
 * Returns -1 if not found. */
static int find_field_index(const char *header, const char *needle)
{
    int col = 0;
    const char *p = header;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') break;
        const char *tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
        size_t tlen = (size_t)(p - tok);
        if (tlen == strlen(needle) && strncmp(tok, needle, tlen) == 0)
            return col;
        col++;
    }
    return -1;
}

/* Extract the value at 0-based column col from a whitespace-separated line. */
static int read_field_ull(const char *line, int col, unsigned long long *out)
{
    const char *p = line;
    for (int i = 0; i < col; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') return -1;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    }
    while (*p == ' ' || *p == '\t') p++;
    return (sscanf(p, "%llu", out) == 1) ? 0 : -1;
}

int risk_collect_retransmit_stats(InterfaceStats *stats)
{
    if (!stats) return -1;

    FILE *f = fopen(g_proc_net_snmp_path, "r");
    if (!f) {
        fprintf(stderr, "risk_collect_retransmit_stats: cannot open '%s': %s\n",
                g_proc_net_snmp_path, strerror(errno));
        return -1;
    }

    char header[512] = {0};
    char data[512]   = {0};
    char line[512];
    int  tcp_hdr_found = 0;

    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Tcp:", 4) != 0) continue;

        if (!tcp_hdr_found) {
            /* First Tcp: line is the header */
            strncpy(header, line + 4, sizeof(header) - 1);
            tcp_hdr_found = 1;
        } else {
            /* Second Tcp: line is the values */
            strncpy(data, line + 4, sizeof(data) - 1);
            break;
        }
    }
    fclose(f);

    if (!tcp_hdr_found || data[0] == '\0') {
        fprintf(stderr, "risk_collect_retransmit_stats: Tcp section not found in %s\n",
                g_proc_net_snmp_path);
        return -1;
    }

    int col = find_field_index(header, "RetransSegs");
    if (col < 0) {
        fprintf(stderr, "risk_collect_retransmit_stats: RetransSegs not in Tcp header\n");
        return -1;
    }

    if (read_field_ull(data, col, &stats->retransmit_curr) != 0) {
        fprintf(stderr, "risk_collect_retransmit_stats: failed to read field %d\n", col);
        return -1;
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════
 * iptables — per-device packet/byte counting
 *
 * Real iptables -L RISK_COUNTERS -v -n -x output format:
 *
 *   Chain RISK_COUNTERS (1 references)
 *    pkts bytes target  prot opt in   out  source          destination
 *     142  9832 RETURN  all  --  eth0 *    192.168.1.50    0.0.0.0/0
 *     89   4520 RETURN  all  --  *    eth0 0.0.0.0/0       192.168.1.50
 *
 * Column layout (after stripping leading whitespace):
 *   col 0: pkts
 *   col 1: bytes
 *   col 2: target
 *   col 3: prot
 *   col 4: opt
 *   col 5: in
 *   col 6: out
 *   col 7: source
 *   col 8: destination
 *
 * We match source (col 7) against device_ip and sum pkts+bytes from both
 * the source rule and the destination rule for this IP.
 *
 * REVIEW LATER: replace with libnetfilter_queue/libmnl for production use.
 * ════════════════════════════════════════════════════════════════════════ */

static int run_ipt(const char *cmd)
{
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    int rc = pclose(p);
    return (rc == 0) ? 0 : -1;
}

int risk_collect_init_chain(void)
{
    if (g_test_mode) return 0;
    if (geteuid() != 0) {
        fprintf(stderr, "[risk] not root — iptables traffic counting disabled"
                        " (tx_pattern scoring will use zero counters)\n");
        g_iptables_available = 0;
        return 0;
    }
    g_iptables_available = 1;
    run_ipt("iptables -N RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -A RISK_COUNTERS -j RETURN 2>/dev/null");
    if (run_ipt("iptables -C FORWARD -j RISK_COUNTERS 2>/dev/null") != 0)
        return run_ipt("iptables -I FORWARD -j RISK_COUNTERS");
    if (run_ipt("iptables -C OUTPUT -j RISK_COUNTERS 2>/dev/null") != 0)
        return run_ipt("iptables -I OUTPUT -j RISK_COUNTERS");
    if (run_ipt("iptables -C INPUT -j RISK_COUNTERS 2>/dev/null") != 0)
        return run_ipt("iptables -I INPUT -j RISK_COUNTERS");
    return 0;
}

void risk_collect_destroy_chain(void)
{
    if (g_test_mode || !g_iptables_available) return;
    run_ipt("iptables -D INPUT -j RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -D OUTPUT -j RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -D FORWARD -j RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -F RISK_COUNTERS 2>/dev/null");
    run_ipt("iptables -X RISK_COUNTERS 2>/dev/null");
}

int risk_collect_setup_device_rule(const char *device_ip, const char *interface_name)
{
    if (!device_ip || !interface_name) return -1;
    if (g_test_mode || !g_iptables_available) return 0;
    if (strcmp(device_ip, "0.0.0.0") == 0) return 0;

    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "iptables -I RISK_COUNTERS 1 -s %s -i %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    if (run_ipt(cmd) != 0) return -1;

    snprintf(cmd, sizeof(cmd),
             "iptables -I RISK_COUNTERS 1 -d %s -o %s -j RETURN 2>/dev/null",
             device_ip, interface_name);
    return run_ipt(cmd);
}

int risk_collect_teardown_device_rule(const char *device_ip, const char *interface_name)
{
    if (!device_ip || !interface_name) return -1;
    if (g_test_mode || !g_iptables_available) return 0;
    if (strcmp(device_ip, "0.0.0.0") == 0) return 0;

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

int risk_collect_device_iface_stats(const char       *device_ip,
                                     const char       *interface_name,
                                     DeviceIfaceState *dev_state)
{
    if (!device_ip || !interface_name || !dev_state) return -1;

    /* Test mode: return synthetic incrementing counters so tests work without root */
    if (g_test_mode) {
        g_mock_call_count++;
        dev_state->packets_curr = g_mock_call_count * MOCK_PKT_PER_CALL;
        dev_state->bytes_curr   = g_mock_call_count * MOCK_BYTE_PER_CALL;
        strncpy(dev_state->device_ip, device_ip, sizeof(dev_state->device_ip) - 1);
        return 0;
    }

    /* Non-root: iptables unavailable, return zero counters */
    if (!g_iptables_available) {
        dev_state->packets_curr = 0;
        dev_state->bytes_curr   = 0;
        strncpy(dev_state->device_ip, device_ip, sizeof(dev_state->device_ip) - 1);
        return 0;
    }

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "iptables -L RISK_COUNTERS -v -n -x 2>/dev/null");

    FILE *p = popen(cmd, "r");
    if (!p) {
        fprintf(stderr, "risk_collect_device_iface_stats: popen failed\n");
        return -1;
    }

    unsigned long long total_pkts  = 0;
    unsigned long long total_bytes = 0;
    int found = 0;
    char line[512];

    while (fgets(line, sizeof(line), p)) {
        /* Parse pkts, bytes, then skip 5 fields to reach the source IP.
         * sscanf format: pkts bytes target prot opt in out source */
        unsigned long long pkts = 0, bytes = 0;
        char src_ip[46] = {0};
        if (sscanf(line, " %llu %llu %*s %*s %*s %*s %*s %45s",
                   &pkts, &bytes, src_ip) == 3) {
            if (strcmp(src_ip, device_ip) == 0) {
                total_pkts  += pkts;
                total_bytes += bytes;
                found++;
            }
        }
    }
    pclose(p);

    if (!found) return -1;

    dev_state->packets_curr = total_pkts;
    dev_state->bytes_curr   = total_bytes;
    strncpy(dev_state->device_ip, device_ip, sizeof(dev_state->device_ip) - 1);
    return 0;
}
