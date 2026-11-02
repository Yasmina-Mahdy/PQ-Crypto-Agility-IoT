/*
 * test_realnet.c  —  Integration test: full Gateway+Server handshake over a
 *                    real TCP socket with the Risk Engine reading live /proc data.
 *
 * Three scenarios run in sequence; each spins up a gateway thread (TCP server)
 * and a server thread (TCP client) connected over 127.0.0.1.  The Risk Engine
 * is initialised once and left running across all scenarios.
 *
 * Scenarios
 *   1  session_created = now-1800 (30 min),  TB1 (IoT boundary,  weight=1.0)
 *   2  session_created = now-1800 (30 min),  TB2 (Cloud boundary, weight=1.3)
 *   3  session_created = now-7200 (2 h),     TB2
 *
 * Assertions
 *   A  TB2 boundary weight > TB1 boundary weight
 *   B  TB2 ERS > TB1 ERS  (same session age, higher multiplier)
 *   C  Aged session-age component > 30-min session-age component
 *   D  Mode is consistent: PQ iff ERS > threshold_classical (25.0)
 *
 * Build:  make realtest
 * Run:    sudo ./test_realnet        (sudo for iptables tx_pattern scoring)
 *         ./test_realnet             (works without sudo; tx_pattern = 0)
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE   /* usleep() is not in POSIX.1-2008 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <sodium.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "session-management/net_utils.h"
#include "Crypto/include/crypto_api.h"
#include "ca/include/ca.h"
#include "risk_engine/include/risk_engine.h"

#define REALTEST_CONFIG  "risk_engine/config/risk_realtest_config.json"
#define BASE_PORT        19876
#define DATA_ROUNDS      8          /* encrypted packets exchanged per scenario */
#define SCORE_WAIT_SEC   5          /* seconds to wait for a background scoring cycle */
#define THRESHOLD_CLASSICAL 25.0f  /* must match risk_realtest_config.json */

/* ── Pass/fail counters ──────────────────────────────────────────────────── */
static int g_pass = 0;
static int g_fail = 0;

#define ASSERT(cond, fmt, ...) do {                                     \
    if (cond) {                                                         \
        printf("  PASS  " fmt "\n", ##__VA_ARGS__); g_pass++;          \
    } else {                                                            \
        printf("  FAIL  " fmt "\n", ##__VA_ARGS__); g_fail++;          \
    }                                                                   \
} while (0)

/* ── Scenario result ─────────────────────────────────────────────────────── */
typedef struct {
    RiskDecision initial;   /* score read immediately after risk_evaluate */
    RiskDecision after;     /* score read after SCORE_WAIT_SEC background cycles */
    int          ok;        /* 1 if handshake and data exchange completed cleanly */
} ScenarioResult;

/* ── Per-thread arguments ────────────────────────────────────────────────── */
typedef struct {
    int           listen_fd;        /* pre-bound listen socket; thread calls accept() */
    BoundaryID    boundary;
    time_t        session_created;
    uint8_t       session_id[STUB_SESSION_ID_SIZE];
    ScenarioResult result;          /* written by thread */
} GwArgs;

typedef struct {
    int port;                       /* thread connects to 127.0.0.1:port */
} SrvArgs;

/* ══════════════════════════════════════════════════════════════════════════
 * Shared helpers
 * ══════════════════════════════════════════════════════════════════════════ */

/* Transcript: rolling SHA-256 over all handshake messages in wire order. */
static void tr_update(crypto_hash_sha256_state *st, int *init,
                      msg_type_t type, const void *payload, size_t len)
{
    if (!*init) { crypto_hash_sha256_init(st); *init = 1; }
    uint8_t t = (uint8_t)type;
    uint8_t le[4] = {
        (uint8_t)( len        & 0xFF), (uint8_t)((len >>  8) & 0xFF),
        (uint8_t)((len >> 16) & 0xFF), (uint8_t)((len >> 24) & 0xFF)
    };
    crypto_hash_sha256_update(st, &t,  1);
    crypto_hash_sha256_update(st, le,  4);
    crypto_hash_sha256_update(st, (const unsigned char *)payload, len);
}

static void tr_hash(crypto_hash_sha256_state *st, uint8_t out[32])
{
    crypto_hash_sha256_state copy = *st;
    crypto_hash_sha256_final(&copy, out);
}

static int recv_msg(int fd, msg_type_t expected, void *buf, size_t sz, size_t *len_out)
{
    msg_type_t got; size_t len;
    if (net_recv_frame(fd, &got, buf, sz, &len) < 0) return -1;
    if (got != expected) {
        fprintf(stderr, "[TEST] expected msg 0x%02x got 0x%02x\n", expected, got);
        return -1;
    }
    if (len_out) *len_out = len;
    return 0;
}

/* Send one encrypted payload frame (seq | len | ciphertext). */
static int send_payload(int fd, session_ctx_t *sess, const char *plain)
{
    uint8_t ct[128]; size_t ct_len;
    size_t  pt_len = strlen(plain);
    if (aead_encrypt(sess, (uint8_t *)plain, pt_len, ct, &ct_len, NULL, 0) != CRYPTO_OK)
        return -1;
    uint8_t  frame[8 + 4 + 128];
    uint64_t seq  = sess->seq_num_enc - 1;
    uint32_t clen = (uint32_t)ct_len;
    memcpy(frame,      &seq,  8);
    memcpy(frame + 8,  &clen, 4);
    memcpy(frame + 12, ct, ct_len);
    return net_send_frame(fd, MSG_ENCRYPTED_PAYLOAD, frame, 12 + ct_len);
}

/* Receive and decrypt one encrypted payload frame. */
static int recv_payload(int fd, session_ctx_t *sess)
{
    uint8_t    buf[8 + 4 + 128]; msg_type_t t; size_t rlen;
    if (net_recv_frame(fd, &t, buf, sizeof(buf), &rlen) < 0) return -1;
    if (t != MSG_ENCRYPTED_PAYLOAD) return -1;
    uint64_t seq; uint32_t ct_len;
    memcpy(&seq, buf, 8); memcpy(&ct_len, buf + 8, 4);
    uint64_t saved_enc = sess->seq_num_enc;
    sess->seq_num_dec  = seq;
    uint8_t pt[128]; size_t pt_len;
    if (aead_decrypt(sess, buf + 12, ct_len, pt, &pt_len, NULL, 0) != CRYPTO_OK) {
        sess->seq_num_enc = saved_enc; return -1;
    }
    sess->seq_num_enc = saved_enc;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Gateway thread  —  full 15-step handshake + risk engine + data loop
 * ══════════════════════════════════════════════════════════════════════════ */
static void *gw_thread(void *arg)
{
    GwArgs *g = arg;
    g->result.ok = 0;

    /* Accept the server's connection. */
    int fd = accept(g->listen_fd, NULL, NULL);
    if (fd < 0) { perror("accept"); return NULL; }

    session_ctx_t       sess;
    uint8_t  shared[STUB_SHARED_SIZE], kem_ct[STUB_CT_SIZE];
    /* Gateway is the Local CA: ca_id signs, ep_id is the endpoint whose key
     * goes into the cert. Both depend on the negotiated sig_mode. */
    ca_identity_t *ca_id = NULL, *ep_id = NULL;
    uint8_t  peer_pk[CA_PEER_PK_MAX]; size_t peer_pk_len;
    uint8_t  nonce_gw[NONCE_SIZE], nonce_peer[NONCE_SIZE];
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;
    crypto_hash_sha256_state tr; int tr_init = 0;
    size_t dummy;

    /* Step 1: receive GatewayHello from server */
    msg_gateway_hello_t hello1;
    if (recv_msg(fd, MSG_GATEWAY_HELLO, &hello1, sizeof(hello1), &dummy) < 0) goto done;
    memcpy(nonce_peer, hello1.nonce, NONCE_SIZE);
    tr_update(&tr, &tr_init, MSG_GATEWAY_HELLO, &hello1, sizeof(hello1));

    /* Step 2: risk_evaluate — registers session, scores synchronously from /proc */
    int rec = risk_evaluate(g->session_id, (int)g->boundary, g->session_created, "127.0.0.1");
    kem_mode = (wire_kem_mode_t)rec;
    sig_mode = (wire_sig_mode_t)rec;
    risk_get_session_score(g->session_id, &g->result.initial);

    /* Step 3: send ServerHello with risk-recommended mode */
    msg_server_hello_t hello3;
    memset(&hello3, 0, sizeof(hello3));
    hello3.version = PROTO_VERSION;
    memcpy(hello3.session_id, g->session_id, STUB_SESSION_ID_SIZE);
    hello3.proposed_kem = kem_mode;
    hello3.proposed_sig = sig_mode;
    if (generate_nonce(nonce_gw) != CRYPTO_OK) goto done;
    memcpy(hello3.nonce, nonce_gw, NONCE_SIZE);
    if (session_init(&sess, (kem_mode_t)kem_mode, (sig_mode_t)sig_mode, g->session_id) != CRYPTO_OK) goto done;
    if (NET_SEND(fd, MSG_SERVER_HELLO, &hello3) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_SERVER_HELLO, &hello3, sizeof(hello3));

    /* Step 4: receive ConfirmMode */
    msg_confirm_mode_t confirm;
    if (recv_msg(fd, MSG_CONFIRM_MODE, &confirm, sizeof(confirm), &dummy) < 0) goto done;
    kem_mode = confirm.kem_mode; sig_mode = confirm.sig_mode;
    sess.kem_mode = (kem_mode_t)kem_mode; sess.sig_mode = (sig_mode_t)sig_mode;
    tr_update(&tr, &tr_init, MSG_CONFIRM_MODE, &confirm, sizeof(confirm));

    if (ca_generate_identity(&sess, &ca_id) != CRYPTO_OK) goto done;
    if (ca_generate_identity(&sess, &ep_id) != CRYPTO_OK) goto done;

    /* Step 6: receive server's KEM public key, encapsulate */
    msg_key_exchange_t ke6;
    if (recv_msg(fd, MSG_KEY_EXCHANGE, &ke6, sizeof(ke6), &dummy) < 0) goto done;
    if (kem_encapsulate(&sess, ke6.public_key, kem_ct, shared) != CRYPTO_OK) goto done;
    tr_update(&tr, &tr_init, MSG_KEY_EXCHANGE, &ke6, sizeof(ke6));

    /* Step 7: send ciphertext to server */
    msg_key_exchange_t ke7;
    memset(&ke7, 0, sizeof(ke7));
    memcpy(ke7.public_key, kem_ct, STUB_CT_SIZE);
    memcpy(ke7.ciphertext,  kem_ct, STUB_CT_SIZE);
    if (NET_SEND(fd, MSG_KEY_EXCHANGE, &ke7) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_KEY_EXCHANGE, &ke7, sizeof(ke7));

    /* Step 9: derive session keys */
    int pq = (sess.kem_mode == KEM_PQ);
    if (kdf_derive(&sess, shared, STUB_SHARED_SIZE, nonce_gw, nonce_peer,
                   kem_ct,   pq ? KYBER768_CT_SIZE : X25519_CT_SIZE,
                   ke6.public_key, pq ? KYBER768_PK_SIZE : X25519_PK_SIZE,
                   PARTY_GATEWAY) != CRYPTO_OK) goto done;
    sess.seq_num_enc = 0; sess.seq_num_dec = 0;

    /* Step 10: receive server certificate, extract its public key */
    msg_signed_certificate_t cert10;
    if (recv_msg(fd, MSG_SIGNED_CERTIFICATE, &cert10, sizeof(cert10), &dummy) < 0) goto done;
    if (cert_msg_validate(&cert10, dummy) < 0) goto done;
    if (ca_verify_peer_cert(&sess, cert10.cert_der, cert10.cert_len,
                            peer_pk, sizeof(peer_pk), &peer_pk_len) != CRYPTO_OK) goto done;
    tr_update(&tr, &tr_init, MSG_SIGNED_CERTIFICATE, &cert10, cert_msg_wire_size(&cert10));

    /* Step 12: send gateway certificate (issued by the Local CA) */
    msg_signed_certificate_t cert12; size_t der_len;
    if (ca_issue_cert(&sess, ca_id, ca_identity_pkey(ep_id),
                      CA_CN_LOCAL_CA, CA_CN_GATEWAY,
                      cert12.cert_der, sizeof(cert12.cert_der), &der_len) != CRYPTO_OK) goto done;
    cert12.cert_len = (uint32_t)der_len;
    if (net_send_cert(fd, MSG_SIGNED_CERTIFICATE, &cert12) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_SIGNED_CERTIFICATE, &cert12, cert_msg_wire_size(&cert12));

    /* Step 14: receive and verify server Finished (HMAC over transcript) */
    { msg_finished_t fin;
      if (recv_msg(fd, MSG_FINISHED, &fin, sizeof(fin), &dummy) < 0) goto done;
      uint8_t thash[32], expected[STUB_HMAC_SIZE];
      tr_hash(&tr, thash);
      if (hmac_sha256(sess.aes_key_dec, sizeof(sess.aes_key_dec),
                      thash, sizeof(thash), expected) != CRYPTO_OK) goto done;
      if (sodium_memcmp(expected, fin.hmac, STUB_HMAC_SIZE) != 0)
          { fprintf(stderr, "[GW] Finished HMAC mismatch\n"); goto done; } }

    /* Step 15: send gateway Finished */
    { msg_finished_t fin; uint8_t thash[32];
      tr_hash(&tr, thash);
      if (hmac_sha256(sess.aes_key_enc, sizeof(sess.aes_key_enc),
                      thash, sizeof(thash), fin.hmac) != CRYPTO_OK) goto done;
      if (NET_SEND(fd, MSG_FINISHED, &fin) < 0) goto done; }

    /* Data loop: exchange encrypted packets so the interface sees real traffic */
    for (int i = 0; i < DATA_ROUNDS; i++) {
        char plain[64]; snprintf(plain, sizeof(plain), "gw-payload-%d", i);
        if (send_payload(fd, &sess, plain) < 0) goto done;
        if (recv_payload(fd, &sess)        < 0) goto done;
    }

    /* Wait for at least one background scoring cycle to complete, then read score */
    sleep(SCORE_WAIT_SEC);
    risk_get_session_score(g->session_id, &g->result.after);

    risk_session_close(g->session_id);
    session_destroy(&sess);
    g->result.ok = 1;

done:
    ca_free_identity(ep_id);
    ca_free_identity(ca_id);
    close(fd);
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Server thread  —  server side of the same handshake
 * ══════════════════════════════════════════════════════════════════════════ */
static void *srv_thread(void *arg)
{
    SrvArgs *s = arg;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return NULL; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons((uint16_t)s->port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    /* small retry loop in case gateway accept() hasn't fired yet */
    for (int i = 0; i < 10; i++) {
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) break;
        usleep(5000);
    }

    session_ctx_t       sess;
    uint8_t  local_pk[STUB_PK_SIZE], local_sk[STUB_PK_SIZE];
    uint8_t  shared[STUB_SHARED_SIZE];
    /* Server runs its own local CA until a CSR flow to the Gateway's CA exists. */
    ca_identity_t *ca_id = NULL, *ep_id = NULL;
    uint8_t  peer_pk[CA_PEER_PK_MAX]; size_t peer_pk_len;
    uint8_t  nonce_gw[NONCE_SIZE], nonce_peer[NONCE_SIZE];
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;
    crypto_hash_sha256_state tr; int tr_init = 0;
    size_t dummy;

    /* Step 1: send GatewayHello */
    msg_gateway_hello_t hello1;
    memset(&hello1, 0, sizeof(hello1));
    hello1.version       = PROTO_VERSION;
    hello1.supported_kem = WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ;
    hello1.supported_sig = WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ;
    if (generate_nonce(nonce_peer) != CRYPTO_OK) goto done;
    memcpy(hello1.nonce, nonce_peer, NONCE_SIZE);
    if (NET_SEND(fd, MSG_GATEWAY_HELLO, &hello1) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_GATEWAY_HELLO, &hello1, sizeof(hello1));

    /* Step 3: receive ServerHello */
    msg_server_hello_t hello3;
    if (recv_msg(fd, MSG_SERVER_HELLO, &hello3, sizeof(hello3), &dummy) < 0) goto done;
    kem_mode = hello3.proposed_kem; sig_mode = hello3.proposed_sig;
    memcpy(nonce_gw, hello3.nonce, NONCE_SIZE);
    tr_update(&tr, &tr_init, MSG_SERVER_HELLO, &hello3, sizeof(hello3));
    if (session_init(&sess, (kem_mode_t)kem_mode, (sig_mode_t)sig_mode, hello3.session_id) != CRYPTO_OK) goto done;
    if (ca_generate_identity(&sess, &ca_id) != CRYPTO_OK) goto done;
    if (ca_generate_identity(&sess, &ep_id) != CRYPTO_OK) goto done;

    /* Step 4: send ConfirmMode */
    msg_confirm_mode_t confirm; confirm.kem_mode = kem_mode; confirm.sig_mode = sig_mode;
    if (NET_SEND(fd, MSG_CONFIRM_MODE, &confirm) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_CONFIRM_MODE, &confirm, sizeof(confirm));

    /* Step 6: send KEM keypair public key */
    if (kem_keypair(&sess, local_pk, local_sk) != CRYPTO_OK) goto done;
    msg_key_exchange_t ke6; memset(&ke6, 0, sizeof(ke6));
    memcpy(ke6.public_key, local_pk, STUB_PK_SIZE);
    if (NET_SEND(fd, MSG_KEY_EXCHANGE, &ke6) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_KEY_EXCHANGE, &ke6, sizeof(ke6));

    /* Step 7: receive gateway ciphertext, decapsulate */
    msg_key_exchange_t ke7;
    if (recv_msg(fd, MSG_KEY_EXCHANGE, &ke7, sizeof(ke7), &dummy) < 0) goto done;
    if (kem_decapsulate(&sess, ke7.ciphertext, local_sk, shared) != CRYPTO_OK) goto done;
    tr_update(&tr, &tr_init, MSG_KEY_EXCHANGE, &ke7, sizeof(ke7));

    /* Step 8: derive session keys */
    int pq = (sess.kem_mode == KEM_PQ);
    if (kdf_derive(&sess, shared, STUB_SHARED_SIZE, nonce_gw, nonce_peer,
                   ke7.ciphertext, pq ? KYBER768_CT_SIZE : X25519_CT_SIZE,
                   local_pk,       pq ? KYBER768_PK_SIZE : X25519_PK_SIZE,
                   PARTY_PEER) != CRYPTO_OK) goto done;
    sess.seq_num_enc = 0; sess.seq_num_dec = 0;

    /* Step 10: send server certificate (issued by the Server's local CA) */
    msg_signed_certificate_t cert10; size_t der_len;
    if (ca_issue_cert(&sess, ca_id, ca_identity_pkey(ep_id),
                      CA_CN_LOCAL_CA, CA_CN_SERVER,
                      cert10.cert_der, sizeof(cert10.cert_der), &der_len) != CRYPTO_OK) goto done;
    cert10.cert_len = (uint32_t)der_len;
    if (net_send_cert(fd, MSG_SIGNED_CERTIFICATE, &cert10) < 0) goto done;
    tr_update(&tr, &tr_init, MSG_SIGNED_CERTIFICATE, &cert10, cert_msg_wire_size(&cert10));

    /* Steps 12–13: receive gateway certificate, extract its public key */
    msg_signed_certificate_t cert12;
    if (recv_msg(fd, MSG_SIGNED_CERTIFICATE, &cert12, sizeof(cert12), &dummy) < 0) goto done;
    if (cert_msg_validate(&cert12, dummy) < 0) goto done;
    if (ca_verify_peer_cert(&sess, cert12.cert_der, cert12.cert_len,
                            peer_pk, sizeof(peer_pk), &peer_pk_len) != CRYPTO_OK) goto done;
    tr_update(&tr, &tr_init, MSG_SIGNED_CERTIFICATE, &cert12, cert_msg_wire_size(&cert12));

    /* Step 14: send Finished */
    { msg_finished_t fin; uint8_t thash[32];
      tr_hash(&tr, thash);
      if (hmac_sha256(sess.aes_key_enc, sizeof(sess.aes_key_enc),
                      thash, sizeof(thash), fin.hmac) != CRYPTO_OK) goto done;
      if (NET_SEND(fd, MSG_FINISHED, &fin) < 0) goto done; }

    /* Step 15: receive and verify gateway Finished */
    { msg_finished_t fin;
      if (recv_msg(fd, MSG_FINISHED, &fin, sizeof(fin), &dummy) < 0) goto done;
      uint8_t thash[32], expected[STUB_HMAC_SIZE];
      tr_hash(&tr, thash);
      if (hmac_sha256(sess.aes_key_dec, sizeof(sess.aes_key_dec),
                      thash, sizeof(thash), expected) != CRYPTO_OK) goto done;
      if (sodium_memcmp(expected, fin.hmac, STUB_HMAC_SIZE) != 0)
          { fprintf(stderr, "[SRV] Finished HMAC mismatch\n"); goto done; } }

    /* Data loop: mirror of gateway's DATA_ROUNDS */
    for (int i = 0; i < DATA_ROUNDS; i++) {
        if (recv_payload(fd, &sess) < 0) goto done;
        char plain[64]; snprintf(plain, sizeof(plain), "srv-ack-%d", i);
        if (send_payload(fd, &sess, plain) < 0) goto done;
    }

    session_destroy(&sess);

done:
    ca_free_identity(ep_id);
    ca_free_identity(ca_id);
    close(fd);
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════
 * run_scenario — wire up one gateway+server pair and return the risk scores
 * ══════════════════════════════════════════════════════════════════════════ */
static ScenarioResult run_scenario(int scenario_num,
                                    BoundaryID boundary,
                                    time_t session_created)
{
    int port = BASE_PORT + scenario_num;

    /* Bind listen socket before spawning threads so the server can connect. */
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr));
    listen(listen_fd, 1);

    GwArgs gw_args;
    memset(&gw_args, 0, sizeof(gw_args));
    gw_args.listen_fd      = listen_fd;
    gw_args.boundary       = boundary;
    gw_args.session_created = session_created;
    for (int i = 0; i < STUB_SESSION_ID_SIZE; i++)
        gw_args.session_id[i] = (uint8_t)(scenario_num * 0x11 + i);

    SrvArgs srv_args = { .port = port };

    pthread_t gw_tid, srv_tid;
    pthread_create(&gw_tid,  NULL, gw_thread,  &gw_args);
    pthread_create(&srv_tid, NULL, srv_thread, &srv_args);
    pthread_join(gw_tid,  NULL);
    pthread_join(srv_tid, NULL);

    close(listen_fd);
    return gw_args.result;
}

/* ══════════════════════════════════════════════════════════════════════════
 * print_score — formatted ERS breakdown
 * ══════════════════════════════════════════════════════════════════════════ */
static void print_score(const char *label, const RiskDecision *d)
{
    printf("  %-12s │ ERS %5.1f │ age %5.1f │ anomaly %5.1f │ tx %5.1f"
           " │ bw %.2f │ %s\n",
           label,
           d->crs_score,
           d->component_session_age,
           d->component_anomaly,
           d->component_tx_pattern,
           d->boundary_weight_applied,
           d->recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical");
}

/* ══════════════════════════════════════════════════════════════════════════
 * main
 * ══════════════════════════════════════════════════════════════════════════ */
int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  Real-Network Integration Test — Risk Engine + Live /proc   ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n");
    printf("  Config   : %s\n", REALTEST_CONFIG);
    printf("  Interface: lo (loopback) for both TB1 and TB2\n");
    printf("  Threshold: classical=%.0f  (ERS > %.0f → PQ)\n\n",
           THRESHOLD_CLASSICAL, THRESHOLD_CLASSICAL);

    if (ca_global_init() != CRYPTO_OK) {
        fprintf(stderr, "ca_global_init failed\n"); return 1;
    }
    if (risk_engine_init(REALTEST_CONFIG) != 0) {
        fprintf(stderr, "risk_engine_init failed\n"); ca_global_cleanup(); return 1;
    }
    { risk_mode_t modes[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
      risk_set_available_modes(modes, 2); }
    risk_register_rekey_callback(NULL);
    if (risk_engine_start() != 0) {
        fprintf(stderr, "risk_engine_start failed\n"); return 1;
    }

    time_t now = time(NULL);

    /* ── Scenario 1: 30-min session, TB1 ─────────────────────────────────── */
    printf("┌─ Scenario 1: session_age=30 min, boundary=TB1 (weight=1.0) ─────\n");
    ScenarioResult s1 = run_scenario(1, TB1, now - 1800);
    if (!s1.ok) { fprintf(stderr, "Scenario 1 handshake failed\n"); goto stop; }
    print_score("initial", &s1.initial);
    print_score("after-5s", &s1.after);
    printf("\n");

    /* ── Scenario 2: 30-min session, TB2 ─────────────────────────────────── */
    printf("┌─ Scenario 2: session_age=30 min, boundary=TB2 (weight=1.3) ─────\n");
    ScenarioResult s2 = run_scenario(2, TB2, now - 1800);
    if (!s2.ok) { fprintf(stderr, "Scenario 2 handshake failed\n"); goto stop; }
    print_score("initial", &s2.initial);
    print_score("after-5s", &s2.after);
    printf("\n");

    /* ── Scenario 3: 2-hour session, TB2 ─────────────────────────────────── */
    printf("┌─ Scenario 3: session_age=2 h,     boundary=TB2 (weight=1.3) ─────\n");
    ScenarioResult s3 = run_scenario(3, TB2, now - 7200);
    if (!s3.ok) { fprintf(stderr, "Scenario 3 handshake failed\n"); goto stop; }
    print_score("initial", &s3.initial);
    print_score("after-5s", &s3.after);
    printf("\n");

    risk_engine_stop();

    /* ── Assertions ──────────────────────────────────────────────────────── */
    printf("══════════════════════════════════════════════════════════════\n");
    printf("  Assertions\n");
    printf("══════════════════════════════════════════════════════════════\n");

    /* A: TB2 boundary weight > TB1 boundary weight */
    ASSERT(s2.initial.boundary_weight_applied > s1.initial.boundary_weight_applied,
           "A  TB2 boundary weight (%.2f) > TB1 boundary weight (%.2f)",
           s2.initial.boundary_weight_applied, s1.initial.boundary_weight_applied);

    /* B: TB2 ERS > TB1 ERS for same session age */
    ASSERT(s2.initial.crs_score > s1.initial.crs_score,
           "B  TB2 ERS (%.2f) > TB1 ERS (%.2f)  [same 30-min age, higher multiplier]",
           s2.initial.crs_score, s1.initial.crs_score);

    /* C: 2h age-component > 30-min age-component */
    ASSERT(s3.initial.component_session_age > s1.initial.component_session_age,
           "C  2h age score (%.1f) > 30-min age score (%.1f)",
           s3.initial.component_session_age, s1.initial.component_session_age);

    /* D: mode is consistent with ERS vs threshold for all three scenarios */
    for (int i = 0; i < 3; i++) {
        RiskDecision *d = (i == 0) ? &s1.initial : (i == 1) ? &s2.initial : &s3.initial;
        int expected_pq  = (d->crs_score > THRESHOLD_CLASSICAL) ? 1 : 0;
        int actual_pq    = (d->recommended_mode == CRYPTO_MODE_PQ) ? 1 : 0;
        ASSERT(expected_pq == actual_pq,
               "D  scenario %d: mode=%s consistent with ERS=%.1f vs thresh=%.0f",
               i + 1,
               actual_pq ? "PQ" : "Classical",
               d->crs_score, THRESHOLD_CLASSICAL);
    }

    printf("\n  Results: %d passed,  %d failed\n", g_pass, g_fail);
    ca_global_cleanup();
    return g_fail ? 1 : 0;

stop:
    risk_engine_stop();
    ca_global_cleanup();
    return 1;
}
