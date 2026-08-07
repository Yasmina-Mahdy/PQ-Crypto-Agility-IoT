/*
 * risk_demo.c — Live simulation of the ERS pipeline against REAL data.
 *
 * This is not a mock. It:
 *   - opens a real TCP connection over loopback and exchanges real bytes
 *   - reads the live /proc/net/dev and /proc/net/snmp counters from THIS
 *     machine (no path overrides, no fake fixtures)
 *   - drives the real risk_report_tx() app-reported counters from bytes
 *     actually just sent on the socket
 *   - runs the real background scoring loop (risk_engine_start) and prints
 *     the real decisions it produces, every cycle, for ~2.75 minutes
 *
 * It does NOT need libsodium/liboqs — it talks raw sockets, not the
 * encrypted wire protocol, so it builds and runs even while extern/ is
 * unbuilt. The server–gateway trust boundary is simulated as TB2 (Cloud),
 * matching the only boundary currently in scope (see risk_engine/PROGRESS.md).
 *
 * Cadence matches the agreed PoC config (learning_window_seconds=60,
 * full_score_interval_seconds=10 — see risk_engine/PROGRESS.md "Agreed PoC
 * Configuration"): the learning window collects ~6 real samples before
 * closing, instead of the razor-thin n=2 from the first version of this demo.
 *
 * Traffic phases (see run_client_traffic below):
 *   0–65s    PHASE 1  steady baseline (20 msg/s, 200B)   — learning window open (~6 samples)
 *   65–95s   PHASE 2  same baseline                      — watch tx_pattern stay ~0
 *   95–135s  PHASE 3  5x burst (100 msg/s, 800B)          — watch tx_pattern rise, PQ + rekey
 *   135–165s PHASE 4  back to baseline                    — watch mode STAY PQ (no downgrade)
 *
 * Optional: to see the anomaly channel react to something real, run this
 * in another terminal while the demo is running:
 *   sudo tc qdisc add dev lo root netem loss 15% corrupt 5%
 * and remove it afterward with:
 *   sudo tc qdisc del dev lo root
 * Real loss on a real TCP loopback connection causes real kernel-level
 * TCP retransmits, which the anomaly component reads from the live
 * /proc/net/snmp RetransSegs counter — genuinely fetched, not simulated.
 * Note: /proc/net/dev counters for "lo" are system-wide, so any other
 * local traffic on loopback (other apps, language servers, etc.) shows up
 * too — this is the known per-interface-not-per-session limitation
 * tracked as gap #9 in risk_engine/PROGRESS.md.
 *
 * Build: make risk_demo
 * Run:   ./risk_demo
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

#define DEMO_CONFIG   "risk_engine/config/risk_demo_config.json"
#define DEMO_PORT     47823
#define TOTAL_SECONDS 165

static const uint8_t g_session_id[16] = {
    0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,
    0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF
};

static volatile int g_client_done = 0;

static void sleep_usec(long usec)
{
    struct timespec ts = { .tv_sec = usec / 1000000, .tv_nsec = (usec % 1000000) * 1000 };
    nanosleep(&ts, NULL);
}

/* ── Rekey callback — fires from the risk engine's background thread ────── */
static void on_rekey(const uint8_t *session_id, int new_kem_mode)
{
    (void)session_id;
    printf("\n  >>> REKEY FIRED — engine escalated to %s <<<\n\n",
           new_kem_mode == 1 ? "PQ" : "Classical");
}

/* ── Real TCP echo server on 127.0.0.1:DEMO_PORT ─────────────────────────
 * Purely so the client's writes are real socket I/O with a real peer —
 * no crypto, no framing, just bytes so /proc/net/dev on "lo" moves for
 * real. Exits when the client closes the connection (recv returns 0). */
static void *run_server(void *arg)
{
    (void)arg;
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(DEMO_PORT);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[server] bind"); return NULL;
    }
    if (listen(listen_fd, 1) < 0) { perror("[server] listen"); return NULL; }

    int conn_fd = accept(listen_fd, NULL, NULL);
    close(listen_fd);
    if (conn_fd < 0) { perror("[server] accept"); return NULL; }

    uint8_t buf[2048];
    for (;;) {
        ssize_t n = recv(conn_fd, buf, sizeof(buf), 0);
        if (n <= 0) break; /* client closed or error — real EOF */
        uint8_t ack = 1;
        if (send(conn_fd, &ack, 1, 0) < 0) break;
    }
    close(conn_fd);
    return NULL;
}

/* ── Real traffic generator + risk_report_tx feeder ──────────────────────
 * Connects to the server above and sends real payloads at a controlled
 * pace per phase. After every real send, reports the exact bytes just
 * sent to the risk engine via risk_report_tx — the same call gateway.c
 * makes from its real data_loop(). */
static void send_phase(int fd, const char *label, int duration_secs,
                        double rate_pps, int payload_size)
{
    printf("\n── %s: %.0f msg/s, %d B/msg, for %ds ──\n",
           label, rate_pps, payload_size, duration_secs);

    uint8_t *payload = calloc(1, (size_t)payload_size);
    memset(payload, 0x42, (size_t)payload_size);

    long interval_usec = (long)(1000000.0 / rate_pps);
    time_t phase_start = time(NULL);

    while (time(NULL) - phase_start < duration_secs) {
        if (send(fd, payload, (size_t)payload_size, 0) < 0) break;
        risk_report_tx(g_session_id, 1, payload_size);

        uint8_t ack;
        recv(fd, &ack, 1, 0); /* wait for the real echo before pacing next send */

        sleep_usec(interval_usec);
    }
    free(payload);
}

static void *run_client_traffic(void *arg)
{
    (void)arg;
    /* Give the server a moment to bind/listen */
    sleep_usec(200000);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(DEMO_PORT);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[client] connect"); g_client_done = 1; return NULL;
    }

    send_phase(fd, "PHASE 1 — baseline (learning window open, ~6 samples)", 65, 20.0, 200);
    send_phase(fd, "PHASE 2 — steady baseline (watch tx_pattern stay ~0)", 30, 20.0, 200);
    send_phase(fd, "PHASE 3 — 5x burst (watch tx_pattern rise, PQ + rekey)", 40, 100.0, 800);
    send_phase(fd, "PHASE 4 — back to baseline (watch mode STAY PQ)", 30, 20.0, 200);

    close(fd);
    g_client_done = 1;
    return NULL;
}

/* ── Show the literal /proc/net/dev "lo" line — proof this is real ──────── */
static void print_raw_lo_line(void)
{
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return;
    char line[256];
    fgets(line, sizeof(line), f); /* skip header x2 */
    fgets(line, sizeof(line), f);
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "lo:")) {
            char *p = line;
            while (*p == ' ') p++;
            printf("  [/proc/net/dev raw]  %s", p);
            break;
        }
    }
    fclose(f);
}

int main(void)
{
    printf("══════════════════════════════════════════════════════════════\n");
    printf("  ERS Live Simulation — real /proc data, real TCP traffic\n");
    printf("══════════════════════════════════════════════════════════════\n");
    printf("  Session: TB2 (server-gateway boundary), fresh (age ≈ 0)\n");
    printf("  Config:  %s  (tb1/tb2 interface = lo, threshold_classical = 25)\n",
           DEMO_CONFIG);
    printf("  Optional real anomaly signal — run in another terminal:\n");
    printf("    sudo tc qdisc add dev lo root netem loss 15%% corrupt 5%%\n");
    printf("    sudo tc qdisc del dev lo root      (to remove afterward)\n");
    printf("══════════════════════════════════════════════════════════════\n");

    if (risk_engine_init(DEMO_CONFIG) != 0) {
        fprintf(stderr, "risk_engine_init failed\n");
        return 1;
    }
    risk_mode_t modes[] = { CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ };
    risk_set_available_modes(modes, 2);
    risk_register_rekey_callback(on_rekey);
    risk_engine_start();

    time_t now = time(NULL);
    int rec = risk_evaluate(g_session_id, /*trust_boundary=*/1, now, "127.0.0.1");
    printf("\n  risk_evaluate() initial recommendation: %s\n",
           rec == 1 ? "PQ" : "Classical");

    pthread_t server_thread, client_thread;
    pthread_create(&server_thread, NULL, run_server, NULL);
    pthread_create(&client_thread, NULL, run_client_traffic, NULL);

    time_t start = time(NULL);
    while (!g_client_done && (time(NULL) - start) < TOTAL_SECONDS + 5) {
        sleep(3);
        long elapsed = (long)(time(NULL) - start);

        RiskDecision d;
        if (risk_get_session_score(g_session_id, &d) == 0) {
            printf("\n[t=%3lds] ERS=%5.1f  age=%5.1f  anomaly=%5.1f  tx=%5.1f"
                   "  bw=%.2f  → %-10s%s\n",
                   elapsed, d.crs_score, d.component_session_age,
                   d.component_anomaly, d.component_tx_pattern,
                   d.boundary_weight_applied,
                   d.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical",
                   d.rekey_required ? "  (rekey this cycle)" : "");
            print_raw_lo_line();
        } else {
            printf("\n[t=%3lds] (no scoring cycle completed yet)\n", elapsed);
        }
    }

    pthread_join(client_thread, NULL);
    pthread_join(server_thread, NULL);

    RiskDecision final;
    if (risk_get_session_score(g_session_id, &final) == 0) {
        printf("\n══════════════════════════════════════════════════════════════\n");
        printf("  Final: ERS=%.1f  mode=%s\n", final.crs_score,
               final.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical");
        printf("══════════════════════════════════════════════════════════════\n");
    }

    risk_session_close(g_session_id);
    risk_engine_stop();
    return 0;
}
