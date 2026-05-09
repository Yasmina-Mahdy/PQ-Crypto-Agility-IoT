#ifndef RISK_COLLECT_H
#define RISK_COLLECT_H

/*
 * risk_collect.h — Data collection layer for the Risk Engine.
 * Reads raw counters from /proc/net/dev, /proc/net/snmp, and iptables per-device rules.
 *
 * REVIEW LATER: replace popen() iptables calls with libnetfilter_queue/libmnl.
 * REVIEW LATER: /proc paths verified on Ubuntu x86-64; confirm on Zynq ARM.
 */

#include "risk_internal.h"

/* Injectable paths for unit testing (default to real /proc paths). */
void risk_collect_set_proc_net_dev_path(const char *path);
void risk_collect_set_proc_net_snmp_path(const char *path);

/* Read /proc/net/dev for one interface into stats->*_curr fields.
 * Does not update _prev fields or last_poll_time — caller does that after computing deltas.
 * Returns 0 on success, -1 if interface not found. */
int risk_collect_interface_stats(const char *interface_name, InterfaceStats *stats);

/* Read RetransSegs from /proc/net/snmp into stats->retransmit_curr.
 * Returns 0 on success, -1 on parse failure. */
int risk_collect_retransmit_stats(InterfaceStats *stats);

/* Insert per-device counting rules into the RISK_COUNTERS iptables chain.
 * REVIEW LATER: requires root.
 * Returns 0 on success, -1 if the iptables command fails. */
int risk_collect_setup_device_rule(const char *device_ip, const char *interface_name);

/* Remove counting rules for a device IP. Called by risk_session_end. */
int risk_collect_teardown_device_rule(const char *device_ip, const char *interface_name);

/* Read iptables packet/byte counters for a device IP from RISK_COUNTERS into dev_state->*_curr.
 * Does not update _prev fields.
 * Returns 0 on success, -1 if device IP not found. */
int risk_collect_device_iface_stats(const char *device_ip,
                                    const char *interface_name,
                                    DeviceIfaceState *dev_state);

/* One-time setup of the RISK_COUNTERS iptables chain. Called once by risk_engine_init.
 * REVIEW LATER: requires root. */
int risk_collect_init_chain(void);

/* Remove the RISK_COUNTERS chain on shutdown. Called by risk_engine_stop. */
void risk_collect_destroy_chain(void);

#endif /* RISK_COLLECT_H */
