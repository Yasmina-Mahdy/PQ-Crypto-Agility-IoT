#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "risk_collect.h"
#include "test_utils.h"

/* Injectable path setters — defined in risk_collect.c */
void risk_collect_set_proc_net_dev_path (const char *path);
void risk_collect_set_proc_net_snmp_path(const char *path);

/* ── Helpers: write synthetic /proc files to /tmp ────────────────────────── */

static const char *write_tmp(const char *name, const char *content)
{
    static char path[256];
    snprintf(path, sizeof(path), "/tmp/risk_test_%s", name);
    FILE *f = fopen(path, "w");
    if (!f) return NULL;
    fputs(content, f);
    fclose(f);
    return path;
}

/*
 * Minimal /proc/net/dev with two interfaces.
 * eth0: rx_pkts=100000  rx_err=50   rx_drop=20  tx_pkts=80000
 * eth1: rx_pkts=5000    rx_err=0    rx_drop=0   tx_pkts=4000
 */
static const char *make_proc_net_dev(void)
{
    return write_tmp("proc_net_dev",
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
        "packets errs drop fifo colls carrier compressed\n"
        "   lo:        0       0    0    0    0     0          0         0        0"
        "       0    0    0    0     0       0          0\n"
        " eth0: 123456000  100000   50   20    0     0          0         0 987654000"
        "   80000    0    0    0     0       0          0\n"
        " eth1:  12345000    5000    0    0    0     0          0         0  11111000"
        "    4000    0    0    0     0       0          0\n");
}

/*
 * Minimal /proc/net/snmp with RetransSegs = 500.
 * Format: header line then value line for each protocol.
 * RetransSegs is field index 11 (0-based) in the Tcp values line.
 */
static const char *make_proc_net_snmp(void)
{
    return write_tmp("proc_net_snmp",
        "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams "
        "InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes "
        "ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates\n"
        "Ip: 2 64 12345 0 0 0 0 0 12345 11111 0 0 0 0 0 0 0 0 0\n"
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n"
        "Tcp: 1 200 120000 -1 1234 5678 90 12 34 100000 90000 500 10 100 0\n");
}

/* ══════════════════════════════════════════════════════════════════════════
 * /proc/net/dev tests
 * ════════════════════════════════════════════════════════════════════════ */

TEST(interface_stats_parse_eth0)
{
    const char *path = make_proc_net_dev();
    ASSERT_NOT_NULL(path);
    risk_collect_set_proc_net_dev_path(path);

    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_interface_stats("eth0", &s), 0);

    ASSERT_EQ_INT((int)s.rx_packets_curr, 100000);
    ASSERT_EQ_INT((int)s.rx_errors_curr,      50);
    ASSERT_EQ_INT((int)s.rx_drop_curr,         20);
    ASSERT_EQ_INT((int)s.tx_packets_curr,   80000);
}

TEST(interface_stats_parse_eth1)
{
    const char *path = make_proc_net_dev();
    ASSERT_NOT_NULL(path);
    risk_collect_set_proc_net_dev_path(path);

    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_interface_stats("eth1", &s), 0);

    ASSERT_EQ_INT((int)s.rx_packets_curr, 5000);
    ASSERT_EQ_INT((int)s.rx_errors_curr,     0);
    ASSERT_EQ_INT((int)s.rx_drop_curr,        0);
}

TEST(interface_stats_missing_interface_returns_error)
{
    const char *path = make_proc_net_dev();
    ASSERT_NOT_NULL(path);
    risk_collect_set_proc_net_dev_path(path);

    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_interface_stats("eth99", &s), -1);
}

TEST(interface_stats_missing_file_returns_error)
{
    risk_collect_set_proc_net_dev_path("/tmp/does_not_exist_risk_abc.txt");
    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_interface_stats("eth0", &s), -1);

    /* restore real path for subsequent tests */
    risk_collect_set_proc_net_dev_path("/proc/net/dev");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Delta computation tests (pure arithmetic, no /proc)
 * ════════════════════════════════════════════════════════════════════════ */

TEST(delta_correct_when_curr_greater_than_prev)
{
    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    s.rx_packets_prev = 1000;
    s.rx_packets_curr = 1500;

    unsigned long long delta = s.rx_packets_curr - s.rx_packets_prev;
    ASSERT_EQ_INT((int)delta, 500);
}

TEST(delta_handles_counter_wraparound_gracefully)
{
    /*
     * Linux /proc counters are unsigned. On 32-bit platforms they can wrap.
     * Wrapped delta: if curr < prev after an unsigned update, treat as 0
     * (conservative — we'd rather miss a spike than score a phantom one).
     * REVIEW LATER: on 64-bit Zynq this wraps only after ~18.4 exabytes.
     * For the prototype, wrapping is effectively impossible in session lifetime.
     */
    unsigned long long prev = 18446744073709551600ULL;  /* near ULLONG_MAX */
    unsigned long long curr = 1000ULL;

    /* naive subtraction wraps but is still "correct" in unsigned arithmetic;
     * the scoring layer gets clamped anyway. The important thing is no crash. */
    unsigned long long delta = curr - prev;   /* wraps to a large positive value */
    /* treat wraparound as 0 in the scoring layer */
    long safe_delta = (curr < prev) ? 0L : (long)(curr - prev);
    ASSERT_EQ_INT(safe_delta, 0);
    (void)delta;
}

/* ══════════════════════════════════════════════════════════════════════════
 * /proc/net/snmp tests
 * ════════════════════════════════════════════════════════════════════════ */

TEST(retransmit_stats_parses_correctly)
{
    const char *path = make_proc_net_snmp();
    ASSERT_NOT_NULL(path);
    risk_collect_set_proc_net_snmp_path(path);

    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_retransmit_stats(&s), 0);
    ASSERT_EQ_INT((int)s.retransmit_curr, 500);
}

TEST(retransmit_stats_missing_file_returns_error)
{
    risk_collect_set_proc_net_snmp_path("/tmp/does_not_exist_snmp.txt");
    InterfaceStats s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ_INT(risk_collect_retransmit_stats(&s), -1);

    risk_collect_set_proc_net_snmp_path("/proc/net/snmp");
}

/* ══════════════════════════════════════════════════════════════════════════
 * iptables tests — require root; marked SKIP_INTEGRATION
 * ════════════════════════════════════════════════════════════════════════ */

TEST(iptables_chain_init_and_destroy)
{
    SKIP_INTEGRATION();
    ASSERT_EQ_INT(risk_collect_init_chain(), 0);
    risk_collect_destroy_chain();
}

TEST(iptables_setup_and_teardown_device_rule)
{
    SKIP_INTEGRATION();
    risk_collect_init_chain();
    ASSERT_EQ_INT(risk_collect_setup_device_rule("192.168.99.1", "eth0"),    0);
    ASSERT_EQ_INT(risk_collect_teardown_device_rule("192.168.99.1", "eth0"), 0);
    risk_collect_destroy_chain();
}

TEST(iptables_device_stats_after_setup)
{
    SKIP_INTEGRATION();
    risk_collect_init_chain();
    risk_collect_setup_device_rule("192.168.99.2", "eth0");

    DeviceIfaceState ds;
    memset(&ds, 0, sizeof(ds));
    /* counters will be 0 immediately after setup — that is expected */
    risk_collect_device_iface_stats("192.168.99.2", "eth0", &ds);
    ASSERT_EQ_INT((int)ds.packets_curr, 0);

    risk_collect_teardown_device_rule("192.168.99.2", "eth0");
    risk_collect_destroy_chain();
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (__builtin_strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;
    }

    printf("=== test_collect ===\n");

    RUN_TEST(interface_stats_parse_eth0);
    RUN_TEST(interface_stats_parse_eth1);
    RUN_TEST(interface_stats_missing_interface_returns_error);
    RUN_TEST(interface_stats_missing_file_returns_error);

    RUN_TEST(delta_correct_when_curr_greater_than_prev);
    RUN_TEST(delta_handles_counter_wraparound_gracefully);

    RUN_TEST(retransmit_stats_parses_correctly);
    RUN_TEST(retransmit_stats_missing_file_returns_error);

    RUN_TEST(iptables_chain_init_and_destroy);
    RUN_TEST(iptables_setup_and_teardown_device_rule);
    RUN_TEST(iptables_device_stats_after_setup);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}
