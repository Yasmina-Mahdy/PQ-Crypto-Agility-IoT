#ifndef RISK_COLLECT_H
#define RISK_COLLECT_H

/*
 * risk_collect.h — Data collection layer for the Risk Engine.
 *
 * Reads raw counters from Linux kernel interfaces (/proc/net/dev,
 * /proc/net/snmp) and from iptables per-device counting rules.
 * Fills InterfaceStats and DeviceIfaceState structs used by the scoring loop.
 *
 * REVIEW LATER: all iptables operations use popen() against the iptables
 * CLI. In a production system these should be replaced with libnetfilter_queue
 * / libmnl to avoid the overhead and privilege requirements of forking.
 *
 * REVIEW LATER: /proc paths are confirmed on Ubuntu x86-64. Verify they
 * behave identically on the Zynq ARM target before deploying.
 */

#include "risk_internal.h"

/* ── Injectable paths for unit testing (default to real /proc paths) ─────── */
void risk_collect_set_proc_net_dev_path (const char *path);
void risk_collect_set_proc_net_snmp_path(const char *path);

/* ── Interface-level collection ──────────────────────────────────────────── */

/*
 * risk_collect_interface_stats — read /proc/net/dev for one interface.
 *
 * Updates rx_packets_curr, rx_errors_curr, rx_drop_curr, tx_packets_curr
 * in stats. Does NOT update the _prev fields or last_poll_time — the caller
 * (scoring loop) does that after computing deltas.
 *
 * Returns 0 on success, -1 if the interface is not found in the file.
 */
int risk_collect_interface_stats(const char *interface_name,
                                  InterfaceStats *stats);

/*
 * risk_collect_retransmit_stats — read RetransSegs from /proc/net/snmp.
 *
 * Updates retransmit_curr in stats.
 * Returns 0 on success, -1 on parse failure.
 */
int risk_collect_retransmit_stats(InterfaceStats *stats);

/* ── Per-device collection via iptables ──────────────────────────────────── */

/*
 * risk_collect_setup_device_rule — insert counting rules for a device IP.
 *
 * Adds two rules to the RISK_COUNTERS chain (source + destination).
 * Uses -j RETURN so normal FORWARD policy is not affected.
 * REVIEW LATER: requires root. Confirm this is acceptable on the gateway.
 *
 * Returns 0 on success, -1 if the iptables command fails.
 */
int risk_collect_setup_device_rule(const char *device_ip,
                                    const char *interface_name);

/*
 * risk_collect_teardown_device_rule — remove counting rules for a device IP.
 * Called by risk_session_end.
 */
int risk_collect_teardown_device_rule(const char *device_ip,
                                       const char *interface_name);

/*
 * risk_collect_device_iface_stats — read iptables packet/byte counters for
 * a specific device IP from the RISK_COUNTERS chain.
 *
 * Updates packets_curr and bytes_curr in dev_state (sum of source + dest rules).
 * Does NOT update _prev fields.
 *
 * Returns 0 on success, -1 if the device IP is not found in iptables output.
 */
int risk_collect_device_iface_stats(const char       *device_ip,
                                     const char       *interface_name,
                                     DeviceIfaceState *dev_state);

/*
 * risk_collect_init_chain — one-time setup of the RISK_COUNTERS iptables chain.
 *
 * Creates the chain if it does not exist and inserts a jump from FORWARD.
 * Called once by risk_engine_init.
 * REVIEW LATER: requires root.
 */
int risk_collect_init_chain(void);

/*
 * risk_collect_destroy_chain — remove the RISK_COUNTERS chain on shutdown.
 * Called by risk_engine_stop.
 */
void risk_collect_destroy_chain(void);

#endif /* RISK_COLLECT_H */
