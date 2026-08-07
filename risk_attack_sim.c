/*
 * risk_attack_sim.c — Isolated attack scenarios, one ERS component at a time.
 *
 * risk_demo.c shows the whole pipeline running realistically together. This
 * tool is the diagnostic counterpart: four scenarios, each engineered to
 * move exactly ONE component while holding the others at (near) zero, so
 * you can confirm each one detects the attack it's meant to detect without
 * the others muddying the signal.
 *
 *   age        — stale/replayed session (Session Age)
 *   anomaly    — packet corruption / replay storm (Behavioral Anomaly)
 *   tx_pattern — burst exfiltration / beaconing (Transmission Pattern)
 *   boundary   — identical attack scored on TB1 vs TB2 (Network Boundary Context)
 *
 * Isolation strategy:
 *   - anomaly/tx_pattern/boundary all override /proc/net/dev and
 *     /proc/net/snmp to a controlled fake file (interface "atk0", never a
 *     real host interface) via the same risk_collect_set_proc_net_*_path()
 *     hooks the test suite uses — deterministic and reproducible, not at
 *     the mercy of whatever else is happening on this machine's real
 *     interfaces (see risk_engine/PROGRESS.md gap #9 for why that matters).
 *   - age's session_created is fabricated directly; no traffic needed at all.
 *   - tx_pattern/boundary drive one real TCP connection (same mechanism as
 *     risk_demo.c) so the traffic itself is genuine, just deliberately
 *     shaped.
 *
 * Uses risk_engine/config/risk_attack_config.json — fast cadence
 * (learning_window=6s, full_score_interval=2s) for quick iteration; this is
 * a diagnostic tool, not a realistic-pacing demo. Fast-watch thresholds are
 * set high enough to stay out of the way so timing is deterministic.
 *
 * Build: make risk_attack_sim
 * Run:   ./risk_attack_sim                 (all four scenarios)
 *        ./risk_attack_sim age             (just one)
 *        ./risk_attack_sim anomaly|tx_pattern|boundary
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "risk_engine/include/risk_engine.h"
#include "risk_engine/include/risk_collect.h"

#define ATTACK_CONFIG   "risk_engine/config/risk_attack_config.json"
#define FAKE_IFACE      "atk0"
#define DEV_PATH        "/tmp/risk_attack_net_dev"
#define SNMP_PATH       "/tmp/risk_attack_net_snmp"
#define SERVER_PORT     47824
#define FULL_SCORE_WAIT 3   /* full_score_interval_seconds(2) + margin */

static void on_rekey(const uint8_t *session_id, int new_kem_mode)
{
    (void)session_id;
    printf("      >>> REKEY: escalated to %s <<<\n", new_kem_mode == 1 ? "PQ" : "Classical");
}

static const char *mode_str(risk_mode_t m) { return m == CRYPTO_MODE_PQ ? "PQ" : "Classical"; }

static void banner(const char *title)
{
    printf("\n══════════════════════════════════════════════════════════════\n");
    printf("  %s\n", title);
    printf("══════════════════════════════════════════════════════════════\n");
}

/* ── Controlled /proc fixtures — same shape test_risk.c uses ────────────── */
static void write_proc_dev(unsigned long long pkts, unsigned long long errs,
                            unsigned long long drops)
{
    FILE *f = fopen(DEV_PATH, "w");
    if (!f) { perror(DEV_PATH); exit(1); }
    fprintf(f, "Inter-|   Receive                                                "
               "|  Transmit\n");
    fprintf(f, " face |bytes    packets errs drop fifo frame compressed multicast"
               "|bytes    packets errs drop fifo colls carrier compressed\n");
    fprintf(f, "%5s: %llu %llu %llu %llu 0 0 0 0 %llu %llu 0 0 0 0 0 0\n",
            FAKE_IFACE, pkts * 512ULL, pkts, errs, drops, pkts * 512ULL, pkts);
    fclose(f);
}

static void write_proc_snmp(unsigned long long retrans)
{
    FILE *f = fopen(SNMP_PATH, "w");
    if (!f) { perror(SNMP_PATH); exit(1); }
    fprintf(f, "Ip: Forwarding DefaultTTL InReceives InHdrErrors\n");
    fprintf(f, "Ip: 1 64 999 0\n");
    fprintf(f,
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
        "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs "
        "InErrs OutRsts InCsumErrors\n");
    fprintf(f, "Tcp: 1 200 120000 -1 50 20 2 1 1 200000 100000 %llu 0 5 0\n", retrans);
    fclose(f);
}

/* ── Persistent real TCP echo server (loops across scenarios) ───────────── */
static void *run_server(void *arg)
{
    (void)arg;
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(SERVER_PORT);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return NULL; }
    if (listen(listen_fd, 4) < 0) { perror("listen"); return NULL; }

    for (;;) {
        int conn_fd = accept(listen_fd, NULL, NULL);
        if (conn_fd < 0) break;
        uint8_t buf[2048];
        for (;;) {
            ssize_t n = recv(conn_fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            uint8_t ack = 1;
            if (send(conn_fd, &ack, 1, 0) < 0) break;
        }
        close(conn_fd);
    }
    return NULL;
}

static int connect_client(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(SERVER_PORT);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("connect"); exit(1); }
    return fd;
}

/* Sends real traffic for duration_secs at rate_pps, reporting each send to
 * up to two session ids (sid2 may be NULL) — lets boundary scenario feed
 * byte-for-byte identical real traffic into two parallel sessions. */
static void send_burst(int fd, const uint8_t *sid1, const uint8_t *sid2,
                        const char *label, int duration_secs,
                        double rate_pps, int payload_size)
{
    printf("  %s: %.0f msg/s, %dB, %ds\n", label, rate_pps, payload_size, duration_secs);
    uint8_t *payload = calloc(1, (size_t)payload_size);
    memset(payload, 0x42, (size_t)payload_size);
    long interval_usec = (long)(1000000.0 / rate_pps);
    time_t start = time(NULL);
    while (time(NULL) - start < duration_secs) {
        if (send(fd, payload, (size_t)payload_size, 0) < 0) break;
        risk_report_tx(sid1, 1, payload_size);
        if (sid2) risk_report_tx(sid2, 1, payload_size);
        uint8_t ack;
        recv(fd, &ack, 1, 0);
        struct timespec ts = { interval_usec / 1000000, (interval_usec % 1000000) * 1000 };
        nanosleep(&ts, NULL);
    }
    free(payload);
}

/* ── Scenario 1: Session Age — stale/replayed session ────────────────────
 * Attack: an attacker replays a stolen or long-idle session token instead
 * of forcing re-authentication. No traffic needed — age alone should push
 * ERS up on registration. */
static void scenario_age(void)
{
    banner("ATTACK 1 / Session Age — stale session replay");
    printf("  An attacker reuses a session token that should have expired\n"
           "  long ago, skipping re-authentication.\n\n");

    write_proc_dev(0, 0, 0);
    write_proc_snmp(0);

    static const uint8_t sid_fresh[16]     = { 0xA0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    static const uint8_t sid_stale_tb1[16] = { 0xA1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    static const uint8_t sid_stale_tb2[16] = { 0xA2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    time_t now = time(NULL);
    long stale_age = 7200; /* 2h old, replayed — needed to cross w=0.30's TB1 ceiling of 25.9 */

    risk_evaluate(sid_fresh,     /*TB2*/1, now, "127.0.0.1");
    risk_evaluate(sid_stale_tb1, /*TB1*/0, now - stale_age, "127.0.0.1");
    risk_evaluate(sid_stale_tb2, /*TB2*/1, now - stale_age, "127.0.0.1");

    RiskDecision d_fresh, d_tb1, d_tb2;
    risk_get_session_score(sid_fresh, &d_fresh);
    risk_get_session_score(sid_stale_tb1, &d_tb1);
    risk_get_session_score(sid_stale_tb2, &d_tb2);

    printf("  fresh session         (age=0s):    ERS=%5.1f  age=%5.1f  -> %s\n",
           d_fresh.crs_score, d_fresh.component_session_age, mode_str(d_fresh.recommended_mode));
    printf("  replayed on TB1 (w=%.1f, age=%lds): ERS=%5.1f  age=%5.1f  -> %s%s\n",
           d_tb1.boundary_weight_applied, stale_age, d_tb1.crs_score, d_tb1.component_session_age,
           mode_str(d_tb1.recommended_mode), d_tb1.rekey_required ? "  (rekey!)" : "");
    printf("  replayed on TB2 (w=%.1f, age=%lds): ERS=%5.1f  age=%5.1f  -> %s%s\n",
           d_tb2.boundary_weight_applied, stale_age, d_tb2.crs_score, d_tb2.component_session_age,
           mode_str(d_tb2.recommended_mode), d_tb2.rekey_required ? "  (rekey!)" : "");
    printf("  Age alone now crosses threshold on both boundaries (w_session_age=0.30,"
           " ceiling=30 > threshold_classical=25) — previously TB1's ceiling (25, at the old"
           " w=0.25) could never exceed a 25 threshold, so a stale-session replay against a"
           " TB1-side session went undetected by age alone no matter how old it got.\n");

    risk_session_close(sid_fresh);
    risk_session_close(sid_stale_tb1);
    risk_session_close(sid_stale_tb2);
}

/* ── Scenario 2: Behavioral Anomaly — packet corruption / replay storm ───
 * Attack: link-layer jamming, corruption, or a replay attack that forces
 * heavy retransmission. Session stays fresh and sends no app traffic, so
 * only the anomaly channel can move. */
static void scenario_anomaly(void)
{
    banner("ATTACK 2 / Behavioral Anomaly — packet corruption / replay storm");
    printf("  An attacker jams or corrupts the link (or replays stale segments),\n"
           "  forcing a spike in errors, drops, and TCP retransmits.\n\n");

    write_proc_dev(100000, 0, 0);
    write_proc_snmp(0);

    static const uint8_t sid[16] = { 0xB1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    time_t now = time(NULL);
    risk_evaluate(sid, /*TB2*/1, now, "127.0.0.1");

    printf("  waiting for a clean baseline cycle...\n");
    sleep(FULL_SCORE_WAIT);
    RiskDecision d0;
    risk_get_session_score(sid, &d0);
    printf("  before: ERS=%5.1f  anomaly=%5.1f  -> %s\n",
           d0.crs_score, d0.component_anomaly, mode_str(d0.recommended_mode));

    printf("\n  injecting attack: +30000 pkts, +10500 errs (35%%), +8000 drops (27%%),"
           " +14000 retransmits (47%%)...\n");
    write_proc_dev(130000, 10500, 8000);
    write_proc_snmp(14000);
    sleep(FULL_SCORE_WAIT);

    RiskDecision d1;
    risk_get_session_score(sid, &d1);
    printf("  after:  ERS=%5.1f  anomaly=%5.1f  -> %s%s\n",
           d1.crs_score, d1.component_anomaly, mode_str(d1.recommended_mode),
           d1.rekey_required ? "  (rekey!)" : "");

    risk_session_close(sid);
    write_proc_dev(0, 0, 0);
    write_proc_snmp(0);
}

/* ── Scenario 3: Transmission Pattern — burst exfiltration / beaconing ───
 * Attack: a compromised device suddenly exfiltrates data or beacons to a
 * C2 server at a rate/size far outside its established baseline. Anomaly
 * channel held at zero via the fake proc fixture so only tx_pattern moves. */
static void scenario_tx_pattern(int fd)
{
    banner("ATTACK 3 / Transmission Pattern — burst exfiltration / beaconing");
    printf("  A compromised device suddenly transmits far more / larger data\n"
           "  than its learned baseline, e.g. exfiltration or C2 beaconing.\n\n");

    write_proc_dev(0, 0, 0);
    write_proc_snmp(0);

    static const uint8_t sid[16] = { 0xC1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    time_t now = time(NULL);
    risk_evaluate(sid, /*TB2*/1, now, "127.0.0.1");

    send_burst(fd, sid, NULL, "learning baseline", 8, 20.0, 200);
    sleep(FULL_SCORE_WAIT);
    RiskDecision d0;
    risk_get_session_score(sid, &d0);
    printf("  post-baseline: ERS=%5.1f  tx=%5.1f  -> %s\n",
           d0.crs_score, d0.component_tx_pattern, mode_str(d0.recommended_mode));

    /* Read immediately, no extra sleep here: a full-score cycle already ran
     * during the burst itself (full_score_interval=2s < 8s burst) and
     * captured the peak. An extra sleep would let one more zero-traffic
     * cycle run after the burst stops and decay the reading before we see it. */
    send_burst(fd, sid, NULL, "burst attack (5x rate, 4x size)", 8, 100.0, 800);
    RiskDecision d1;
    risk_get_session_score(sid, &d1);
    printf("  after attack:   ERS=%5.1f  tx=%5.1f  -> %s%s\n",
           d1.crs_score, d1.component_tx_pattern, mode_str(d1.recommended_mode),
           d1.rekey_required ? "  (rekey!)" : "");

    risk_session_close(sid);
}

/* ── Scenario 4: Network Boundary Context — same attack, TB1 vs TB2 ──────
 * Not really an "attack" of its own — reuses the tx_pattern burst, fed
 * byte-for-byte identically into a TB1 session and a TB2 session at once,
 * to isolate the structural boundary multiplier from everything else. */
static void scenario_boundary(int fd)
{
    banner("ATTACK 4 / Network Boundary Context — same attack, TB1 vs TB2");
    printf("  Identical traffic pattern as ATTACK 3, scored once as TB1 (IoT)\n"
           "  and once as TB2 (Cloud/server-gateway), side by side.\n\n");

    write_proc_dev(0, 0, 0);
    write_proc_snmp(0);

    static const uint8_t sid_tb1[16] = { 0xD1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    static const uint8_t sid_tb2[16] = { 0xD2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    time_t now = time(NULL);
    risk_evaluate(sid_tb1, /*TB1*/0, now, "127.0.0.1");
    risk_evaluate(sid_tb2, /*TB2*/1, now, "127.0.0.1");

    send_burst(fd, sid_tb1, sid_tb2, "learning baseline (both sessions)", 8, 20.0, 200);
    sleep(FULL_SCORE_WAIT);
    /* No trailing sleep after the attack burst — see scenario_tx_pattern. */
    send_burst(fd, sid_tb1, sid_tb2, "burst attack (both sessions, identical bytes)", 8, 100.0, 800);

    RiskDecision d1, d2;
    risk_get_session_score(sid_tb1, &d1);
    risk_get_session_score(sid_tb2, &d2);
    printf("  TB1 (weight %.1f): ERS=%5.1f  tx=%5.1f  -> %s\n",
           d1.boundary_weight_applied, d1.crs_score, d1.component_tx_pattern, mode_str(d1.recommended_mode));
    printf("  TB2 (weight %.1f): ERS=%5.1f  tx=%5.1f  -> %s\n",
           d2.boundary_weight_applied, d2.crs_score, d2.component_tx_pattern, mode_str(d2.recommended_mode));
    printf("  Identical traffic, %.1f-point ERS difference from boundary context alone.\n",
           d2.crs_score - d1.crs_score);

    risk_session_close(sid_tb1);
    risk_session_close(sid_tb2);
}

int main(int argc, char **argv)
{
    const char *which = (argc > 1) ? argv[1] : "all";

    write_proc_dev(0, 0, 0);
    write_proc_snmp(0);
    risk_collect_set_proc_net_dev_path(DEV_PATH);
    risk_collect_set_proc_net_snmp_path(SNMP_PATH);

    if (risk_engine_init(ATTACK_CONFIG) != 0) {
        fprintf(stderr, "risk_engine_init failed\n");
        return 1;
    }
    risk_mode_t modes[] = { CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ };
    risk_set_available_modes(modes, 2);
    risk_register_rekey_callback(on_rekey);
    risk_engine_start();

    pthread_t server_thread;
    pthread_create(&server_thread, NULL, run_server, NULL);
    pthread_detach(server_thread);
    sleep(1); /* let the listener bind */

    int need_fd = (strcmp(which, "tx_pattern") == 0 || strcmp(which, "boundary") == 0
                   || strcmp(which, "all") == 0);
    int fd = need_fd ? connect_client() : -1;

    if (strcmp(which, "age") == 0 || strcmp(which, "all") == 0) scenario_age();
    if (strcmp(which, "anomaly") == 0 || strcmp(which, "all") == 0) scenario_anomaly();
    if (strcmp(which, "tx_pattern") == 0 || strcmp(which, "all") == 0) scenario_tx_pattern(fd);
    if (strcmp(which, "boundary") == 0 || strcmp(which, "all") == 0) scenario_boundary(fd);

    if (fd >= 0) close(fd);
    printf("\n");
    risk_engine_stop();
    return 0;
}
