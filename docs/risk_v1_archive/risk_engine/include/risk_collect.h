#ifndef RISK_COLLECT_H
#define RISK_COLLECT_H

/*
 * risk_collect.h — Data collection layer for the Risk Engine.
 *
 * Reads raw counters from /proc/net/dev, /proc/net/snmp, and per-device
 * iptables counting rules in the RISK_COUNTERS chain.
 *
 * REVIEW LATER: replace popen() iptables calls with libnetfilter_queue/libmnl
 * for production — popen is simpler but has higher overhead.
 * REVIEW LATER: /proc paths verified on Ubuntu x86-64; confirm on Zynq ARM.
 */

#include "risk_internal.h"

/* ── Testability hooks ───────────────────────────────────────────────────── */

/* Override /proc file paths so unit tests can use synthetic files instead of
 * the real kernel interfaces. Defaults to /proc/net/dev and /proc/net/snmp. */
void risk_collect_set_proc_net_dev_path (const char *path);
void risk_collect_set_proc_net_snmp_path(const char *path);

/* When test mode is enabled (enabled=1):
 *   - iptables setup/teardown/chain functions return 0 without calling system()
 *   - risk_collect_device_iface_stats() returns synthetic incrementing counters
 * Call risk_collect_set_test_mode(0) to restore real behaviour.
 * Must be called BEFORE risk_engine_init() in tests. */
void risk_collect_set_test_mode(int enabled);

/* ── Time ────────────────────────────────────────────────────────────────── */

/* Returns current unix timestamp in seconds.
 * Wraps time(NULL) so tests can inject a mock clock in the future. */
long risk_collect_current_time(void);

/* ── Per-socket collection (Phase 3) ─────────────────────────────────────── */

/* Reads getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...) into *out.
 * Returns 0 on success, -1 on any failure (invalid fd, EBADF, getsockopt
 * error, or a kernel too old to report the fields this needs) — the caller
 * falls back to the host-wide /proc path on failure; this function never
 * crashes on a bad fd. */
int risk_collect_socket_tcp_info(int fd, SocketTcpInfo *out);

/* ── Interface-level collection ──────────────────────────────────────────── */

/* Read /proc/net/dev for one interface into stats->*_curr fields.
 * Does NOT update _prev fields or last_poll_time — caller does that after
 * computing deltas. Returns 0 on success, -1 if interface not found. */
int risk_collect_interface_stats(const char *interface_name, InterfaceStats *stats);

/* Read RetransSegs from /proc/net/snmp into stats->retransmit_curr.
 * Dynamically finds the column index of RetransSegs from the Tcp header line.
 * Returns 0 on success, -1 on parse failure. */
int risk_collect_retransmit_stats(InterfaceStats *stats);

/* ── Per-device collection via iptables ──────────────────────────────────── */

/* One-time setup of the RISK_COUNTERS iptables chain. Call once at startup.
 * REVIEW LATER: requires root. */
int risk_collect_init_chain(void);

/* Remove the RISK_COUNTERS chain. Call at shutdown. */
void risk_collect_destroy_chain(void);

/* Insert source+destination counting rules for device_ip into RISK_COUNTERS.
 * REVIEW LATER: requires root. Returns 0 on success, -1 on failure. */
int risk_collect_setup_device_rule(const char *device_ip,
                                    const char *interface_name);

/* Remove counting rules for device_ip. Called by risk_session_end. */
int risk_collect_teardown_device_rule(const char *device_ip,
                                       const char *interface_name);

/* Read iptables packet/byte counters for device_ip from RISK_COUNTERS.
 * Updates dev_state->packets_curr and dev_state->bytes_curr.
 * Does NOT update _prev fields — caller does that.
 * Returns 0 on success, -1 if device IP not found in chain. */
int risk_collect_device_iface_stats(const char       *device_ip,
                                     const char       *interface_name,
                                     DeviceIfaceState *dev_state);

#endif /* RISK_COLLECT_H */
