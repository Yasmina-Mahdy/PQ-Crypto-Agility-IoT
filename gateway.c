/*
 * gateway.c — Gateway / Local-CA node
 *
 * Implements the Gateway side of the Gateway ↔ Server handshake.
 * Trust is fixed at build time (trust/include/trust_anchor.h): the CA's PUBLIC
 * key and the Gateway's OWN CA-issued certificate are compiled in (written by
 * `ca_tool embed --node gateway`). Certs are issued at enrollment, after a
 * human approves the request on the CA machine (ca/tools/ca_tool.c) — the
 * running Gateway no longer touches the CA secret key, runs no CA and issues
 * nothing. Its own secret key is a 0600 file that never leaves this machine.
 *
 * Connection setup: the Gateway is the TCP CLIENT — it dials out to the
 * Server's address. This is deliberate: the Gateway typically sits behind
 * NAT/CGNAT (home, campus, mobile, or eventually an embedded board) with no
 * way to be reached inbound, whereas the Server has a routable public IP
 * (e.g. a cloud VM). Only the TCP connect/accept roles are swapped from what
 * you might expect from the "Gateway ↔ Server" naming — the PROTOCOL roles
 * below (who sends which message) are unaffected; the Gateway still waits to
 * receive GatewayHello first, same as always.
 *
 * Sequence diagram reference (images 7 & 8):
 *
 *  Step  1  : [Server → GW]  GatewayHello
 *  Step  2  : [GW internal]  Evaluate gateway identity & risk
 *  Step  3  : [GW → Server]  ServerHello
 *  Step  4  : [Server → GW]  Confirm mode selection
 *  Step  5  : [GW → Server]  Acknowledge mode locked
 *  Step  6  : [Server → GW]  Key exchange  (server sends its PK)
 *  Step  7  : [GW → Server]  Key exchange  (gateway sends its PK + ciphertext)
 *  Step  8  : [Server]       Derive session keys via HKDF
 *  Step  9  : [GW internal]  Derive session keys via HKDF
 *  Step 10  : [Server → GW]  Certificate (Server's own baked-in, CA-issued cert)
 *  Step 11  : [GW internal]  Verify the Server's cert against the baked-in CA public key
 *  Step 12  : [GW → Server]  Certificate (Gateway's own baked-in, CA-issued cert)
 *  Step 13  : [Server]       Verifies the Gateway's cert the same way
 *  Step 13b : [Server → GW]  CertVerify (signature over the transcript)
 *  Step 13c : [GW → Server]  CertVerify (signature over the transcript)
 *  Step 14  : [Server → GW]  Finished with HMAC proof
 *  Step 15  : [GW → Server]  Finished with HMAC proof
 *  Loop     :                Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                Risk escalation → rekey
 *
 * Build: `make gateway` (needs the generated trust headers — see README).
 *
 * Usage:
 *   ./gateway <server_ip> [port] [device_session_type] [server_session_type]
 *   e.g.  ./gateway 34.201.xx.xx 9000                                    (AWS server)
 *         ./gateway 127.0.0.1 9000                                       (same-machine testing)
 *         ./gateway 127.0.0.1 9000 ecg-waveform-stream firmware-push     (Phase 4 DSS demo)
 * Reads its secret key from $PQ_PKI_DIR (default ./pki)/gateway_identity_*.key.
 *
 * device_session_type / server_session_type (optional, Phase 4 demo only):
 * locally-declared stand-ins for what the device/Server would eventually
 * declare over the wire once session-management signs off on a protocol
 * change (there is no such wire field today — see risk_evaluate_ex2()'s
 * doc comment in risk_engine.h). device_session_type is looked up in
 * risk_engine/config/session_registry.json, server_session_type in
 * risk_engine/config/server_session_registry.json. Also requires a config
 * with dss_enabled=true (point PQ_RISK_CONFIG at one — the shipped default
 * risk_config.json keeps dss_enabled=false, so omitting these two args
 * reproduces the exact pre-Phase-4 behavior).
 */

/* Must precede every include: usleep()/SIGRTMIN etc. are hidden under -std=c11
 * otherwise (newer compilers reject the implicit declaration outright). */
#ifndef _DEFAULT_SOURCE
#  define _DEFAULT_SOURCE
#endif
#ifndef _BSD_SOURCE
#  define _BSD_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <sodium.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "Crypto/include/crypto_api.h"
#include "session-management/net_utils.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/cert_verify.h"
#include "risk_engine/include/risk_engine.h"

/* ── Anomaly simulation flags ─────────────────────────────────────────── */
/* SIGUSR1  / SIGUSR2    → high TX rate on/off  (50 pps vs 1 pps)         */
/* SIGRTMIN / SIGRTMIN+1 → large packet mode on/off (1400 B vs 64 B)      */
#define MAX_PAYLOAD 1500

static volatile int g_fast_mode  = 0;
static volatile int g_large_mode = 0;

static void handle_sigusr1(int sig)    { (void)sig; g_fast_mode  = 1; }
static void handle_sigusr2(int sig)    { (void)sig; g_fast_mode  = 0; }
static void handle_sigrtmin(int sig)   { (void)sig; g_large_mode = 1; }
static void handle_sigrtmin1(int sig)  { (void)sig; g_large_mode = 0; }

/* ── Configuration ───────────────────────────────────────────────────── */
#define DEFAULT_PORT    9000
#define DEFAULT_HOST    "127.0.0.1"

/* ── Internal state machine ─────────────────────────────────────────── */
typedef enum {
    GW_STATE_WAIT_GATEWAY_HELLO,
    GW_STATE_SEND_SERVER_HELLO,
    GW_STATE_WAIT_CONFIRM_MODE,
    GW_STATE_SEND_ACK_MODE,
    GW_STATE_WAIT_KEY_EXCHANGE,
    GW_STATE_SEND_KEY_EXCHANGE,
    GW_STATE_DERIVE_KEYS,
    GW_STATE_WAIT_CERT,
    GW_STATE_SEND_CERT,
    GW_STATE_WAIT_FINISHED,
    GW_STATE_SEND_FINISHED,
    GW_STATE_SESSION_ACTIVE,
    GW_STATE_REKEY,
    GW_STATE_DONE,
    GW_STATE_ERROR,
} gw_state_t;

/* ── Gateway context ─────────────────────────────────────────────────── */
typedef struct {
    session_ctx_t   sess;

    /* Local ephemeral KEM keys */
    uint8_t         local_pk[STUB_PK_SIZE];
    uint8_t         local_sk[STUB_SK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* KEM ciphertext produced during encapsulation */
    uint8_t         kem_ct[STUB_CT_SIZE];

    /* Server's KEM public key as received (bound into the KDF) */
    uint8_t         peer_kem_pk[STUB_PK_SIZE];

    /* Session creation timestamp (UTC epoch seconds) */
    time_t          session_created;

    /* Trust boundary: 0 = IoT boundary, 1 = Cloud boundary */
    BoundaryID      trust_boundary;

    /* Risk engine session tracking */
    char            device_id[64];
    char            device_ip[INET_ADDRSTRLEN];

    /* Phase 4 demo: locally-declared session types (CLI args — no wire
     * field carries these yet, see risk_evaluate_ex2()'s doc comment).
     * device_session_type stands in for what the device would eventually
     * declare; server_session_type stands in for what the Server declares
     * about the session IT is opening. Empty string = not declared. */
    char            device_session_type[64];
    char            server_session_type[64];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /* Public key extracted from the Server's cert once it verified against the
     * baked-in CA public key (step 11). Used to check its CertVerify. (The
     * Gateway's own keys are process-lifetime, see g_identity[] below.) */
    uint8_t         peer_pk[STUB_SIG_PK_SIZE];
    size_t          peer_pk_len;

    /*
     * Separate TX / RX sequence counters.
     *
     * sess.seq_num is used exclusively for TX (outgoing encryption).
     * rx_seq tracks the last received seq so we can set it correctly
     * in the session context during decryption, then restore tx state.
     */
    uint64_t        rx_seq;
    /* Handshake nonces (gateway and peer) */
    uint8_t         nonce_gw[NONCE_SIZE];
    uint8_t         nonce_peer[NONCE_SIZE];

    /* Handshake transcript hash state */
    crypto_hash_sha256_state transcript;
    int             transcript_initialized;

    int             conn_fd;
    gw_state_t      state;
} gw_ctx_t;

/* ── Risk rekey callback (called from risk engine background thread) ─────── */
static volatile int g_rekey_pending    = 0;
static uint8_t      g_rekey_session_id[16];
static int          g_rekey_new_mode   = 0;

static void on_risk_rekey(const uint8_t *session_id, int new_kem_mode)
{
    memcpy(g_rekey_session_id, session_id, 16);
    g_rekey_new_mode = new_kem_mode;
    g_rekey_pending  = 1;
}

static wire_kem_mode_t map_risk_kem_mode(risk_kem_mode_t mode) {
    return (mode == CRYPTO_MODE_PQ) ? KEM_PQ : KEM_CLASSICAL;
}

static wire_sig_mode_t map_risk_sig_mode(risk_kem_mode_t mode) {
    return (mode == CRYPTO_MODE_PQ) ? SIG_PQ : SIG_CLASSICAL;
}

static int stub_supports_pq(void) {
    return (STUB_PK_SIZE     >= KYBER768_PK_SIZE)  &&
           (STUB_CT_SIZE     >= KYBER768_CT_SIZE)  &&
           (STUB_SIG_PK_SIZE >= DILITHIUM_PK_SIZE) &&
           (STUB_SIG_SK_SIZE >= DILITHIUM_SK_SIZE);
}

/* ══════════════════════════════════════════════════════════════════════
 * Gateway's own long-term identity (process-lifetime)
 *
 * One keypair per sig_mode (indexed by sig_mode_t), loaded once in main()
 * before any connection from the 0600 key files by trust_load_node_identity(),
 * which also checks that each key is exactly the one bound by the baked-in
 * cert of that mode (and that the cert verifies under the baked-in CA key).
 * ══════════════════════════════════════════════════════════════════════ */
static void log_err(const char *msg); /* defined below, in Logging helpers */

typedef struct {
    uint8_t pk[STUB_SIG_PK_SIZE];
    uint8_t sk[STUB_SIG_SK_SIZE];
} gw_identity_t;

static gw_identity_t g_identity[2];

static int gw_load_all_identities(void) {
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        if (trust_load_node_identity((sig_mode_t)m, g_identity[m].pk, g_identity[m].sk) < 0) {
            log_err("could not load the Gateway identity — see the messages above / README");
            return -1;
        }
    }
    printf("  [GW]  Loaded Gateway identity (Classical + PQ); baked-in CA trust anchor ✓\n");
    return 0;
}

/* ── Logging helpers ─────────────────────────────────────────────────── */
static void log_step(int step, const char *desc) {
    printf("\n══════════════════════════════════════\n");
    printf("  GATEWAY  Step %-3d : %s\n", step, desc);
    printf("══════════════════════════════════════\n");
}
static void log_info(const char *msg) { printf("  [GW]  %s\n", msg); }
static void log_err(const char *msg)  { fprintf(stderr, "  [GW ERROR]  %s\n", msg); }

static void log_risk_score(const RiskDecision *d) {
    printf("  ┌─ RISK SCORE ──────────────────────────────────────┐\n");
    printf("  │  ERS         : %5.1f / 100\n",  d->crs_score);
    printf("  │  Session age : %5.1f  (w=0.05, freshness only)\n", d->component_session_age);
    printf("  │  Anomaly     : %5.1f  (w=0.325, src=%s)\n", d->component_anomaly,
           d->anomaly_source == RISK_ANOMALY_SOURCE_PER_SOCKET ? "per-socket" : "HOST-WIDE-DEGRADED");
    printf("  │  TX pattern  : %5.1f  (w=0.325)\n", d->component_tx_pattern);
    printf("  │  Key wear    : %5.1f  (w=0.30)\n", d->component_key_wear);
    printf("  │  Boundary wt : %5.2f\n",           d->boundary_weight_applied);
    if (d->dss_score > 0.0f)
        printf("  │  DSS         : %5.1f  (%s%s)\n", d->dss_score,
               d->session_type_known ? "known type" : "UNKNOWN type, fail-closed fallback",
               d->floor_applied ? ", *** t=0 PQ FLOOR ***" : "");
    if (d->override_reason != RISK_OVERRIDE_NONE)
        printf("  │  *** SATURATION OVERRIDE (reason=%d) ***\n", (int)d->override_reason);
    printf("  │  Mode        : %s\n",
           d->recommended_mode == CRYPTO_MODE_PQ ? "PQ (Kyber/Dilithium)" : "Classical (X25519/ECDSA)");
    if (d->rekey_required)
        printf("  │  *** REKEY RECOMMENDED ***\n");
    printf("  └───────────────────────────────────────────────────┘\n");
}

/* ── Handshake transcript helpers ───────────────────────────────────── */
static void transcript_init(gw_ctx_t *g) {
    crypto_hash_sha256_init(&g->transcript);
    g->transcript_initialized = 1;
}

static void transcript_update(gw_ctx_t *g, msg_type_t type, const void *payload, size_t len) {
    if (!g->transcript_initialized) {
        transcript_init(g);
    }
    uint8_t t = (uint8_t)type;
    uint8_t len_le[4] = {
        (uint8_t)(len & 0xFF),
        (uint8_t)((len >> 8) & 0xFF),
        (uint8_t)((len >> 16) & 0xFF),
        (uint8_t)((len >> 24) & 0xFF)
    };
    crypto_hash_sha256_update(&g->transcript, &t, sizeof(t));
    crypto_hash_sha256_update(&g->transcript, len_le, sizeof(len_le));
    crypto_hash_sha256_update(&g->transcript, (const unsigned char *)payload, len);
}

static void transcript_hash(gw_ctx_t *g, uint8_t out[crypto_hash_sha256_BYTES]) {
    crypto_hash_sha256_state st = g->transcript;
    crypto_hash_sha256_final(&st, out);
}

static void log_transcript(gw_ctx_t *g, const char *when) {
    uint8_t h[crypto_hash_sha256_BYTES];
    char hex[2 * crypto_hash_sha256_BYTES + 1];
    transcript_hash(g, h);
    trust_hex(h, sizeof(h), hex);
    printf("    transcript SHA-256 (%s): %s\n", when, hex);
}

/* ── Recv helper with type check ─────────────────────────────────────── */
static int recv_expect(gw_ctx_t *g, msg_type_t expected,
                        void *buf, size_t buf_size, size_t *len_out)
{
    msg_type_t got;
    size_t     len;
    if (net_recv_frame(g->conn_fd, &got, buf, buf_size, &len) < 0) return -1;
    if (got != expected) {
        fprintf(stderr, "  [GW] Expected msg 0x%02X, got 0x%02X\n",
                (unsigned)expected, (unsigned)got);
        return -1;
    }
    if (len_out) *len_out = len;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Handshake steps
 * ══════════════════════════════════════════════════════════════════════ */

static int step1_recv_gateway_hello(gw_ctx_t *g) {
    log_step(1, "Receive GatewayHello  [Server → Gateway]");
    msg_gateway_hello_t hello;
    size_t len;
    if (recv_expect(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello), &len) < 0) return -1;

    log_info("GatewayHello received");
    printf("    version       : %u\n", hello.version);
    printf("    supported KEM :%s%s\n",
           (hello.supported_kem & WIRE_KEM_CAP_CLASSICAL) ? "  Classical (X25519)" : "",
           (hello.supported_kem & WIRE_KEM_CAP_PQ)        ? "  PQ (Kyber-768)"     : "");
    printf("    supported SIG :%s%s\n",
           (hello.supported_sig & WIRE_SIG_CAP_CLASSICAL) ? "  Classical (ECDSA)"  : "",
           (hello.supported_sig & WIRE_SIG_CAP_PQ)        ? "  PQ (Dilithium)"     : "");

    /* Track server's highest supported mode so step2 risk engine knows what's available. */
    g->kem_mode = (hello.supported_kem & WIRE_KEM_CAP_PQ) ? KEM_PQ : KEM_CLASSICAL;
    g->sig_mode = (hello.supported_sig & WIRE_SIG_CAP_PQ) ? SIG_PQ : SIG_CLASSICAL;
    /* save peer (server) nonce from GatewayHello */
    memcpy(g->nonce_peer, hello.nonce, NONCE_SIZE);
    log_info("Server nonce received");
    hex_dump("Server nonce", g->nonce_peer, NONCE_SIZE);
    fflush(stdout);
    transcript_update(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello));
    return 0;
}

static void step2_evaluate_risk(gw_ctx_t *g) {
    log_step(2, "Evaluate gateway identity & risk  [Internal]");

    /* Pre-generate session_id here so risk_evaluate can register the session.
     * step3_send_server_hello reads g->sess.session_id directly, so it picks
     * up this value and passes it to session_init unchanged. */
    for (int i = 0; i < STUB_SESSION_ID_SIZE; i++)
        g->sess.session_id[i] = (uint8_t)(0x20 + i);

    const char *device_type = g->device_session_type[0] ? g->device_session_type : NULL;
    const char *server_type = g->server_session_type[0] ? g->server_session_type : NULL;

    int recommended_kem = risk_evaluate_ex2(
        g->sess.session_id,
        (int)g->trust_boundary,
        g->session_created,
        g->device_ip,
        device_type,
        server_type
    );

    g->kem_mode = (wire_kem_mode_t)recommended_kem;
    g->sig_mode = (wire_sig_mode_t)recommended_kem;

    if (device_type || server_type) {
        printf("  [GW]  Declared session types — device: %s   server: %s\n",
               device_type ? device_type : "(none)",
               server_type ? server_type : "(none)");
    }
    printf("  [GW]  Risk engine recommends KEM=%s\n",
           recommended_kem == 1 ? "PQ" : "Classical");
}

static int step3_send_server_hello(gw_ctx_t *g) {
    log_step(3, "Send ServerHello  [Gateway → Server]");
    msg_server_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version = PROTO_VERSION;

    /* session_id was pre-generated in step2_evaluate_risk so the risk engine
     * could register it; copy it into the hello message here. */
    memcpy(hello.session_id, g->sess.session_id, STUB_SESSION_ID_SIZE);

    /* Gateway generates its handshake nonce */
    if (generate_nonce(g->nonce_gw) != CRYPTO_OK) {
        log_err("generate_nonce failed");
        return -1;
    }
    memcpy(hello.nonce, g->nonce_gw, NONCE_SIZE);
    log_info("Gateway nonce generated");
    hex_dump("Gateway nonce", g->nonce_gw, NONCE_SIZE);
    fflush(stdout);

    if (session_init(&g->sess,
                     (kem_mode_t)g->kem_mode,
                     (sig_mode_t)g->sig_mode,
                     hello.session_id) != CRYPTO_OK) {
        log_err("session_init failed");
        return -1;
    }
    hello.proposed_kem = g->kem_mode;
    hello.proposed_sig = g->sig_mode;
    memcpy(hello.session_id, g->sess.session_id, STUB_SESSION_ID_SIZE);

    if (NET_SEND(g->conn_fd, MSG_SERVER_HELLO, &hello) < 0) return -1;
    log_info("ServerHello (session_id + proposed modes) sent");
    printf("    proposed KEM : %s\n", hello.proposed_kem == KEM_PQ ? "PQ" : "Classical");
    printf("    proposed SIG : %s\n", hello.proposed_sig == SIG_PQ ? "PQ" : "Classical");
    transcript_update(g, MSG_SERVER_HELLO, &hello, sizeof(hello));
    return 0;
}

static int step4_recv_confirm_mode(gw_ctx_t *g) {
    log_step(4, "Receive ConfirmMode  [Server → Gateway]");
    msg_confirm_mode_t msg;
    if (recv_expect(g, MSG_CONFIRM_MODE, &msg, sizeof(msg), NULL) < 0) return -1;
    log_info("Mode selection confirmed by server");
    printf("    locked KEM : %s\n", msg.kem_mode == KEM_PQ ? "PQ" : "Classical");
    printf("    locked SIG : %s\n", msg.sig_mode == SIG_PQ ? "PQ" : "Classical");
    g->kem_mode = msg.kem_mode;
    g->sig_mode = msg.sig_mode;
    g->sess.kem_mode = (kem_mode_t)msg.kem_mode;
    g->sess.sig_mode = (sig_mode_t)msg.sig_mode;
    transcript_update(g, MSG_CONFIRM_MODE, &msg, sizeof(msg));
    return 0;
}

static int step6_recv_key_exchange(gw_ctx_t *g) {
    log_step(6, "Receive KeyExchange  [Server → Gateway]");
    msg_key_exchange_t msg;
    if (recv_expect(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg), NULL) < 0) return -1;
    hex_dump("Server PK received", msg.public_key, STUB_PK_SIZE);

    memcpy(g->peer_kem_pk, msg.public_key, STUB_PK_SIZE);
    if (kem_encapsulate(&g->sess, msg.public_key, g->kem_ct, g->shared_secret) != CRYPTO_OK) {
        log_err("kem_encapsulate failed");
        return -1;
    }
    hex_dump("Shared secret (derived)", g->shared_secret, STUB_SHARED_SIZE);
    transcript_update(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step7_send_key_exchange(gw_ctx_t *g) {
    log_step(7, "Send KeyExchange  [Gateway → Server]");
    msg_key_exchange_t msg;
    memset(&msg, 0, sizeof(msg));
    /*
     * For X25519: kem_ct holds the ephemeral public key produced by
     * x25519_encapsulate.  Both fields carry it so the server can use
     * msg.ciphertext for kem_decapsulate regardless of algorithm.
     */
    memcpy(msg.public_key, g->kem_ct, STUB_CT_SIZE);
    memcpy(msg.ciphertext, g->kem_ct, STUB_CT_SIZE);

    if (NET_SEND(g->conn_fd, MSG_KEY_EXCHANGE, &msg) < 0) return -1;
    hex_dump("Gateway ciphertext/PK sent", g->kem_ct, STUB_PK_SIZE);
    transcript_update(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step9_derive_keys(gw_ctx_t *g) {
    log_step(9, "Derive session keys via HKDF  [Internal]");
    int pq = (g->sess.kem_mode == KEM_PQ);
    if (kdf_derive(&g->sess, g->shared_secret, STUB_SHARED_SIZE,
                   g->nonce_gw, g->nonce_peer,
                   g->kem_ct,      pq ? KYBER768_CT_SIZE : X25519_CT_SIZE,
                   g->peer_kem_pk, pq ? KYBER768_PK_SIZE : X25519_PK_SIZE,
                   PARTY_GATEWAY) != CRYPTO_OK) {
        log_err("kdf_derive failed");
        return -1;
    }
    hex_dump("AES key (enc)", g->sess.aes_key_enc, 32);
    hex_dump("AES key (dec)", g->sess.aes_key_dec, 32);
    hex_dump("IV seed (enc)", g->sess.iv_seed_enc, 12);
    hex_dump("IV seed (dec)", g->sess.iv_seed_dec, 12);
    /* Reset both TX and RX sequence counters after key derivation */
    g->sess.seq_num_enc = 0;
    g->sess.seq_num_dec = 0;
    g->rx_seq           = 0;
    log_info("Session keys ready");
    return 0;
}

static int step10_recv_verify_server_cert(gw_ctx_t *g) {
    log_step(10, "Receive Server certificate  [Server → Gateway]");
    msg_signed_certificate_t msg;
    size_t len = 0;
    if (recv_expect(g, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg), &len) < 0) return -1;
    if (cert_msg_validate(&msg, len) < 0) {
        log_err("Malformed Server certificate message");
        return -1;
    }
    printf("    ← received MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload (cert_len field = %u) + %d B frame header\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, len, msg.cert_len, FRAME_HEADER_SIZE);
    printf("    what the Server claims to be (nothing below is trusted yet):\n");
    trust_print_cert_info(stdout, "    ", msg.cert_der, msg.cert_len);
    transcript_update(g, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(g, "after Server certificate");

    log_step(11, "Verify Server certificate against baked-in CA public key  [Internal]");
    if (trust_verify_peer_cert(g->sig_mode, msg.cert_der, msg.cert_len, TRUST_CN_SERVER,
                               g->peer_pk, sizeof(g->peer_pk), &g->peer_pk_len) < 0) {
        log_err("Server certificate REJECTED");
        return -1;
    }
    char fp[65];
    trust_fingerprint_hex(g->peer_pk, g->peer_pk_len, fp);
    log_info("Server certificate verified against baked-in CA public key ✓");
    printf("    Server's public key (%zu bytes, SHA-256 %s) is now the key its CertVerify must match\n",
           g->peer_pk_len, fp);
    return 0;
}

static int step12_send_cert(gw_ctx_t *g) {
    log_step(12, "Send own certificate  [Gateway → Server]  (baked-in, CA-issued)");

    size_t len = 0;
    const uint8_t *der = trust_node_cert(g->sig_mode, &len);
    msg_signed_certificate_t msg;
    if (!der || len == 0 || len > sizeof(msg.cert_der)) {
        log_err("Baked-in Gateway certificate is missing or too large");
        return -1;
    }
    memcpy(msg.cert_der, der, len);
    msg.cert_len = (uint32_t)len;

    printf("    presenting the baked-in %s certificate (the one matching the negotiated mode);\n"
           "    it was issued by the CA at enrollment — the CA is not contacted now\n",
           trust_mode_name(g->sig_mode));
    trust_print_cert_info(stdout, "    ", der, len);

    if (net_send_cert(g->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    printf("    → sent MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, cert_msg_wire_size(&msg), FRAME_HEADER_SIZE,
           cert_msg_wire_size(&msg) + FRAME_HEADER_SIZE);
    transcript_update(g, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(g, "after Gateway certificate");
    return 0;
}

static int step13b_recv_cert_verify(gw_ctx_t *g) {
    log_step(13, "Receive CertVerify (proof of key possession)  [Server → Gateway]");
    msg_cert_verify_t cv;
    size_t len = 0;
    if (recv_expect(g, MSG_CERT_VERIFY, &cv, sizeof(cv), &len) < 0) return -1;
    if (cert_verify_msg_validate(&cv, len) < 0) {
        log_err("Malformed CertVerify message");
        return -1;
    }
    printf("    ← received MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header\n",
           (unsigned)MSG_CERT_VERIFY, len, FRAME_HEADER_SIZE);
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);
    if (cert_verify_check(&g->sess, CERT_VERIFY_LABEL_SERVER, thash, g->peer_pk, &cv) < 0) {
        log_err("Server CertVerify FAILED — peer does not hold its certificate's key");
        return -1;
    }
    log_info("Server proved possession of its certificate's key ✓");
    transcript_update(g, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(g, "after Server CertVerify");
    return 0;
}

static int step13c_send_cert_verify(gw_ctx_t *g) {
    log_step(13, "Send CertVerify (proof of key possession)  [Gateway → Server]");
    printf("    why: a certificate is public; this signature shows we hold the matching secret key\n");
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);

    msg_cert_verify_t cv;
    if (cert_verify_make(&g->sess, CERT_VERIFY_LABEL_GATEWAY, thash, g_identity[g->sig_mode].sk, &cv) < 0) {
        log_err("Could not sign the transcript with the Gateway's key");
        return -1;
    }
    if (net_send_cert_verify(g->conn_fd, &cv) < 0) return -1;
    printf("    → sent MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_CERT_VERIFY, cert_verify_msg_wire_size(&cv), FRAME_HEADER_SIZE,
           cert_verify_msg_wire_size(&cv) + FRAME_HEADER_SIZE);
    transcript_update(g, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(g, "after Gateway CertVerify — feeds the Finished HMACs");
    return 0;
}

/* Steps 10-13c: mutual authentication from the baked-in trust. Runs after
 * key derivation, on the initial handshake and again on every rekey (g->sig_mode
 * may have flipped, which just selects the other mode's cert and key). */
static int gateway_authenticate(gw_ctx_t *g) {
    size_t ca_len = 0;
    const uint8_t *ca = trust_ca_pk(g->sig_mode, &ca_len);
    char ca_fp[65], own_fp[65];
    trust_fingerprint_hex(ca, ca_len, ca_fp);
    trust_fingerprint_hex(g_identity[g->sig_mode].pk, trust_sig_pk_len(g->sig_mode), own_fp);
    printf("\n  ┌── CERTIFICATE EXCHANGE (mutual authentication) ──────────────────────\n");
    printf("  │  signature mode : %s\n", trust_mode_name(g->sig_mode));
    printf("  │  trust anchor   : baked-in CA public key, %zu B, SHA-256 %s\n", ca_len, ca_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", ca, ca_len);
    printf("  │  own identity   : CN=%s, public key SHA-256 %s\n", trust_node_cn(), own_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", g_identity[g->sig_mode].pk, trust_sig_pk_len(g->sig_mode));
    printf("  │  own secret key : %zu B, loaded from its 0600 file — NOT logged, never leaves this node\n",
           trust_sig_sk_len(g->sig_mode));
    printf("  │  message order  : Server cert → Gateway cert → verify → Server CertVerify → Gateway CertVerify\n");
    printf("  └───────────────────────────────────────────────────────────────────────\n");

    if (step10_recv_verify_server_cert(g) < 0) return -1;
    if (step12_send_cert(g)               < 0) return -1;
    if (step13b_recv_cert_verify(g)       < 0) return -1;
    if (step13c_send_cert_verify(g)       < 0) return -1;
    log_info("Mutual authentication complete ✓ — both sides proved identity from the same CA");
    return 0;
}

static int step14_recv_finished(gw_ctx_t *g) {
    log_step(14, "Receive Finished (HMAC proof)  [Server → Gateway]");
    msg_finished_t msg;
    if (recv_expect(g, MSG_FINISHED, &msg, sizeof(msg), NULL) < 0) return -1;
    uint8_t thash[crypto_hash_sha256_BYTES];
    uint8_t expected[STUB_HMAC_SIZE];
    transcript_hash(g, thash);
    if (hmac_sha256(g->sess.aes_key_dec, sizeof(g->sess.aes_key_dec),
                    thash, sizeof(thash), expected) != CRYPTO_OK ||
        sodium_memcmp(expected, msg.hmac, STUB_HMAC_SIZE) != 0) {
        log_err("Server HMAC proof FAILED");
        return -1;
    }
    log_info("Server HMAC proof verified ✓");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

static int step15_send_finished(gw_ctx_t *g) {
    log_step(15, "Send Finished (HMAC proof)  [Gateway → Server]");
    msg_finished_t msg;
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);
    if (hmac_sha256(g->sess.aes_key_enc, sizeof(g->sess.aes_key_enc),
                    thash, sizeof(thash), msg.hmac) != CRYPTO_OK) {
        log_err("hmac_compute failed");
        return -1;
    }
    if (NET_SEND(g->conn_fd, MSG_FINISHED, &msg) < 0) return -1;
    log_info("Gateway HMAC proof sent");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Data phase
 * ══════════════════════════════════════════════════════════════════════ */

static int send_encrypted_payload(gw_ctx_t *g, const char *plaintext_str, size_t pt_len) {
    printf("\n  [GW] → Sending encrypted payload (seq=%llu, %zu B): \"%.*s%s\"\n",
           (unsigned long long)g->sess.seq_num_enc, pt_len,
           (int)(pt_len > 40 ? 40 : pt_len), plaintext_str,
           pt_len > 40 ? "…" : "");

    uint8_t plaintext[MAX_PAYLOAD];
    if (pt_len > MAX_PAYLOAD) pt_len = MAX_PAYLOAD;
    memcpy(plaintext, plaintext_str, pt_len);

    uint8_t ct[MAX_PAYLOAD + STUB_TAG_SIZE];
    size_t  ct_len;

    /*
     * aead_encrypt uses and then increments sess.seq_num (TX counter).
     * We do NOT touch rx_seq here.
     */
    if (aead_encrypt(&g->sess, plaintext, pt_len, ct, &ct_len, NULL, 0) != CRYPTO_OK) {
        log_err("aead_encrypt failed");
        return -1;
    }

    uint8_t  frame_payload[8 + 4 + MAX_PAYLOAD + STUB_TAG_SIZE];
    uint64_t seq  = g->sess.seq_num_enc - 1;   /* incremented inside aead_encrypt */
    uint32_t clen = (uint32_t)ct_len;
    memcpy(frame_payload,      &seq,  8);
    memcpy(frame_payload + 8,  &clen, 4);
    memcpy(frame_payload + 12, ct, ct_len);

    if (net_send_frame(g->conn_fd, MSG_ENCRYPTED_PAYLOAD,
                       frame_payload, 12 + ct_len) < 0) return -1;
    hex_dump("Ciphertext", ct, ct_len);
    return 0;
}

static int recv_encrypted_payload(gw_ctx_t *g,
                                   uint8_t *req_buf, size_t req_buf_size,
                                   size_t *req_len_out)
{
    uint8_t    buf[8 + 4 + MAX_PAYLOAD + STUB_TAG_SIZE];
    msg_type_t type;
    size_t     len;

    if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;

    if (type == MSG_REKEY_REQUEST) {
        log_info("← Rekey request received during data phase");
        if (req_buf && req_len_out) {
            size_t copy_len = len < req_buf_size ? len : req_buf_size;
            memcpy(req_buf, buf, copy_len);
            *req_len_out = len;
        }
        return 1;
    }

    if (type != MSG_ENCRYPTED_PAYLOAD) {
        fprintf(stderr, "  [GW] Unexpected msg 0x%02X in data phase\n", (unsigned)type);
        return -1;
    }

    uint64_t seq;
    uint32_t ct_len;
    memcpy(&seq,    buf,     8);
    memcpy(&ct_len, buf + 8, 4);

    uint8_t plaintext[256];
    size_t  pt_len;

    /*
     * build_nonce (inside aead_decrypt) derives the ChaCha20 nonce as:
     *
     *   nonce = iv_seed XOR seq_num   (seq_num in last 8 bytes, little-endian)
     *
     * Both sides share the same iv_seed (from HKDF), so decryption succeeds
     * only when sess.seq_num matches the seq_num the sender used when
     * encrypting.  We set sess.seq_num to the wire value just for this call,
     * then restore the TX counter so outgoing packets are unaffected.
     */
    uint64_t saved_tx_seq = g->sess.seq_num_enc;
    g->sess.seq_num_dec = seq;   /* point build_nonce at the sender's seq */

    if (aead_decrypt(&g->sess, buf + 12, ct_len, plaintext, &pt_len, NULL, 0) != CRYPTO_OK) {
        g->sess.seq_num_enc = saved_tx_seq;   /* restore on failure too */
        log_err("aead_decrypt failed");
        return -1;
    }

    /* aead_decrypt incremented seq_num past the RX value; save it, then
     * restore the TX counter so the next send uses the correct TX nonce. */
    g->rx_seq       = g->sess.seq_num_dec;   /* = wire_seq + 1 */
    g->sess.seq_num_enc = saved_tx_seq;      /* restore TX counter */

    plaintext[pt_len] = '\0';
    printf("  [GW] ← Received encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)seq, plaintext);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Rekey sub-flow  (opt 7.*)
 * ══════════════════════════════════════════════════════════════════════ */

static int handle_rekey_request(gw_ctx_t *g, const uint8_t *req_buf, size_t req_len) {
    (void)req_len;
    msg_rekey_request_t req;
    memcpy(&req, req_buf, sizeof(req));

    printf("\n  ┌─ REKEY FLOW (risk escalation) ─────────────────────┐\n");
    printf("  │  Requested KEM : %s\n", req.new_kem_mode == KEM_PQ ? "PQ" : "Classical");
    printf("  │  Requested SIG : %s\n", req.new_sig_mode == SIG_PQ ? "PQ" : "Classical");
    printf("  │  Reason        : 0x%02X\n", req.reason);

    if ((req.new_kem_mode == KEM_PQ || req.new_sig_mode == SIG_PQ) && !stub_supports_pq()) {
        msg_rekey_ack_t ack = { .accepted = 0x00 };
        if (NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
        log_err("Rekey rejected: PQ modes not supported in stub build");
        return -1;
    }

    msg_rekey_ack_t ack = { .accepted = 0x01 };
    if (NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
    log_info("Rekey acknowledged");

    if (session_rekey(&g->sess,
                      (kem_mode_t)req.new_kem_mode,
                      (sig_mode_t)req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    g->kem_mode = req.new_kem_mode;
    g->sig_mode = req.new_sig_mode;

    /* sig_mode may have flipped classical↔PQ — gateway_authenticate() below
     * presents/verifies the certs and keys of the new mode. */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    if (gateway_authenticate(g)    < 0) return -1;

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    risk_notify_rekeyed(g->sess.session_id);
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

static int request_rekey(gw_ctx_t *g,
                          wire_kem_mode_t new_kem, wire_sig_mode_t new_sig,
                          uint8_t reason)
{
    printf("\n  ┌─ REKEY FLOW (risk escalation) ─────────────────────┐\n");
    log_info("Escalating modes due to risk trigger...");

    msg_rekey_request_t req;
    req.new_kem_mode = new_kem;
    req.new_sig_mode = new_sig;
    req.reason       = reason;
    if (NET_SEND(g->conn_fd, MSG_REKEY_REQUEST, &req) < 0) return -1;
    printf("  │  Rekey request sent → KEM=%s, SIG=%s\n",
           req.new_kem_mode == KEM_PQ ? "PQ" : "Classical",
           req.new_sig_mode == SIG_PQ ? "PQ" : "Classical");

    msg_rekey_ack_t ack;
    if (recv_expect(g, MSG_REKEY_ACK, &ack, sizeof(ack), NULL) < 0) return -1;
    if (ack.accepted != 0x01) { log_err("Server rejected rekey"); return -1; }
    log_info("Rekey acknowledged by server");

    if (session_rekey(&g->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    g->kem_mode = req.new_kem_mode;
    g->sig_mode = req.new_sig_mode;

    /* sig_mode may have flipped classical↔PQ — gateway_authenticate() below
     * presents/verifies the certs and keys of the new mode. */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    if (gateway_authenticate(g)    < 0) return -1;

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    risk_notify_rekeyed(g->sess.session_id);
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

static int maybe_trigger_risk_rekey(gw_ctx_t *g) {
    if (!g_rekey_pending) return 0;
    if (memcmp(g_rekey_session_id, g->sess.session_id, 16) != 0) return 0;

    g_rekey_pending = 0;
    wire_kem_mode_t new_kem = map_risk_kem_mode((risk_kem_mode_t)g_rekey_new_mode);
    wire_sig_mode_t new_sig = map_risk_sig_mode((risk_kem_mode_t)g_rekey_new_mode);

    if (new_kem == g->kem_mode && new_sig == g->sig_mode) return 0;

    log_info("Risk engine triggered rekey");
    return request_rekey(g, new_kem, new_sig, 0x01);
}

static int data_loop(gw_ctx_t *g) {
    /* Phase 4 demo: shape baseline pacing from the declared device session
     * type's envelope (risk_engine/config/session_registry.json) instead
     * of the fixed ~64 B/2 s default — so a run genuinely looks like the
     * declared type (e.g. ecg-waveform-stream paces much faster/larger
     * than device-heartbeat). No session type given -> byte-for-byte the
     * old fixed behavior. g_fast_mode/g_large_mode (SIGUSR1/SIGRTMIN)
     * still override this baseline for manual anomaly injection. */
    size_t base_msg_size    = 64;   /* old default */
    long   base_interval_us = 2000000; /* old default: 2s */
    if (g->device_session_type[0]) {
        RiskSessionEnvelope env;
        if (risk_get_session_envelope(g->device_session_type, &env) == 0 && env.known) {
            long mid_size = (env.msg_size_min + env.msg_size_max) / 2;
            if (mid_size < 16) mid_size = 16;
            if (mid_size > MAX_PAYLOAD - 100) {
                printf("  [GW]  NOTE: '%s' envelope size (%ld-%ld B) exceeds this demo's "
                       "MAX_PAYLOAD — clamping to %d B (no real fragmentation implemented)\n",
                       g->device_session_type, env.msg_size_min, env.msg_size_max,
                       MAX_PAYLOAD - 100);
                mid_size = MAX_PAYLOAD - 100;
            }
            base_msg_size = (size_t)mid_size;

            float mid_rate = (env.rate_min_hz + env.rate_max_hz) / 2.0f;
            if (mid_rate > 0.0f)
                base_interval_us = (long)(1000000.0f / mid_rate);
            else
                base_interval_us = 60000000; /* effectively one-shot-paced: 60s between sends */

            printf("  [GW]  '%s' envelope: ~%zu B/msg, ~%.3f Hz (interval %.2fs)\n",
                   g->device_session_type, base_msg_size, mid_rate, base_interval_us / 1e6);
        } else {
            printf("  [GW]  NOTE: declared session type '%s' not found in registry — "
                   "using default traffic pacing\n", g->device_session_type);
        }
    }

    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop — Ctrl-C to stop)\n");
    printf("  Gateway PID: %d\n", (int)getpid());
    printf("  Anomaly control (from a 3rd terminal):\n");
    printf("    pkill -USR1 gateway              ← start high-TX rate  (50 pps)\n");
    printf("    pkill -USR2 gateway              ← stop  high-TX rate\n");
    printf("    pkill -RTMIN   gateway           ← start large packets (~1400 B)\n");
    printf("    pkill -RTMIN+1 gateway           ← stop  large packets\n");
    printf("    # Combine both TX anomalies:\n");
    printf("    pkill -USR1 gateway && pkill -RTMIN gateway\n");
    printf("    # Network faults (sudo required):\n");
    printf("    sudo tc qdisc add dev lo root netem loss 15%%\n");
    printf("    sudo tc qdisc add dev lo root netem corrupt 10%%\n");
    printf("    sudo tc qdisc add dev lo root netem loss 15%% corrupt 10%%\n");
    printf("    sudo tc qdisc del dev lo root    ← remove all faults\n");
    printf("══════════════════════════════════════\n");

    for (int round = 1; ; round++) {
        char   msg[MAX_PAYLOAD];
        size_t msg_len;
        if (g_large_mode) {
            /* Large-packet anomaly: fill to ~1400 bytes to spike bw= score */
            msg_len = (size_t)snprintf(msg, sizeof(msg),
                          "Gateway sensor data [LARGE PKT] — round %d ", round);
            memset(msg + msg_len, 'X', MAX_PAYLOAD - 100 - msg_len);
            msg_len = MAX_PAYLOAD - 100;
            msg[msg_len] = '\0';
        } else {
            /* Pad to base_msg_size (envelope-derived, or the 64 B default).
             * snprintf's return value is how much it WOULD write if
             * unbounded, not the truncated length, so clamp explicitly
             * rather than trusting it as msg_len — a naive use of the
             * return value here would overrun into uninitialized stack
             * bytes for small envelopes (e.g. device-heartbeat, ~16 B). */
            size_t target = base_msg_size;
            if (target > sizeof(msg) - 1) target = sizeof(msg) - 1;
            if (target < 2) target = 2;
            int written = snprintf(msg, target + 1, "R%d", round);
            size_t hdr_len = (written < 0) ? 0
                            : ((size_t)written < target ? (size_t)written : target);
            if (hdr_len < target) memset(msg + hdr_len, '.', target - hdr_len);
            msg_len = target;
            msg[msg_len] = '\0';
        }
        if (send_encrypted_payload(g, msg, msg_len) < 0) return -1;
        risk_report_tx(g->sess.session_id, 1, (long)msg_len);

        uint8_t req_buf[sizeof(msg_rekey_request_t)];
        size_t  req_len = 0;
        int rc = recv_encrypted_payload(g, req_buf, sizeof(req_buf), &req_len);
        if (rc == 1) {
            if (handle_rekey_request(g, req_buf, req_len) < 0) return -1;
        } else if (rc < 0) {
            return -1;
        }
        risk_report_tx(g->sess.session_id, 1, (long)req_len);

        if (maybe_trigger_risk_rekey(g) < 0) return -1;

        RiskDecision rscore;
        if (risk_get_session_score(g->sess.session_id, &rscore) == 0) {
            printf("\n  [round %d] %s", round, g_fast_mode ? "[FAST MODE] " : "");
            log_risk_score(&rscore);
        }

        /* Fast mode (SIGUSR1): 50 rounds/s, overrides envelope pacing for
         * anomaly injection. Otherwise pace at base_interval_us (envelope-
         * derived, or the old fixed 2s default) — nanosleep, not usleep,
         * since envelope-derived intervals can exceed usleep's ~1s limit
         * (e.g. a near-zero-rate one-shot type paces at 60s). */
        if (g_fast_mode) {
            usleep(20000);
        } else {
            struct timespec ts = { .tv_sec  = base_interval_us / 1000000,
                                    .tv_nsec = (base_interval_us % 1000000) * 1000 };
            nanosleep(&ts, NULL);
        }
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Top-level handshake
 * ══════════════════════════════════════════════════════════════════════ */
static int run_handshake(gw_ctx_t *g) {
    g->session_created = time(NULL);
    {
        char ts_buf[32];
        struct tm *local = localtime(&g->session_created);
        if (local && strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S", local) > 0)
            printf("  [GW]  Session created at %s\n", ts_buf);
        else
            printf("  [GW]  Session created at %lld\n", (long long)g->session_created);
    }
    g->trust_boundary = TB2;
    printf("  [GW]  Trust boundary: %s\n", g->trust_boundary == TB2 ? "Cloud" : "IoT");

    if (step1_recv_gateway_hello(g) < 0) return -1;
    step2_evaluate_risk(g);
    /* Phase 3: register this session's socket so the risk engine can read
     * per-connection TCP_INFO instead of falling back to host-wide
     * /proc/net/snmp. session_id only exists from this point on. */
    risk_register_socket(g->sess.session_id, g->conn_fd);
    {
        RiskDecision rscore;
        if (risk_get_session_score(g->sess.session_id, &rscore) == 0)
            log_risk_score(&rscore);
    }
    if (step3_send_server_hello(g)  < 0) return -1;
    if (step4_recv_confirm_mode(g)  < 0) return -1;

    /* Mode is locked now — g_identity[g->sig_mode] and the baked-in cert of
     * that mode are the ones used for the agreed signature algorithm. */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    if (gateway_authenticate(g)    < 0) return -1;
    if (step14_recv_finished(g)    < 0) return -1;
    if (step15_send_finished(g)    < 0) return -1;

    printf("\n  ╔══════════════════════════════════════╗\n");
    printf("  ║   HANDSHAKE COMPLETE ✓               ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Entry point
 * ══════════════════════════════════════════════════════════════════════ */
int main(int argc, char *argv[]) {
    const char *host = DEFAULT_HOST;
    int         port = DEFAULT_PORT;
    int         risk_running = 0;
    int         rc = 0;
    /* Phase 4 demo: session types declared locally via argv (no wire field
     * carries these yet — see risk_evaluate_ex2()'s doc comment). Both are
     * optional; omitting them reproduces the pre-Phase-4 fixed behavior
     * exactly. */
    const char *device_session_type = NULL;
    const char *server_session_type = NULL;
    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay live when redirected to a file / pipe */
    if (argc > 1) host = argv[1];
    if (argc > 2) port = atoi(argv[2]);
    if (argc > 3 && argv[3][0]) device_session_type = argv[3];
    if (argc > 4 && argv[4][0]) server_session_type = argv[4];
    signal(SIGUSR1,    handle_sigusr1);
    signal(SIGUSR2,    handle_sigusr2);
    signal(SIGRTMIN,   handle_sigrtmin);
    signal(SIGRTMIN+1, handle_sigrtmin1);

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY  –  TCP client             ║\n");
    printf("╚══════════════════════════════════════╝\n");

    /* Load the Gateway's secret keys BEFORE connecting, so a missing or
     * mismatched identity fails fast instead of after the TCP connect. */
    if (gw_load_all_identities() < 0) return 1;
    trust_set_trace(stdout);   /* from here on, narrate every certificate check in the handshake log */
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);   /* skip the full key / PEM dumps (PQ certs are ~5.4 KB) */

    printf("  Connecting to %s:%d ...\n", host, port);

    int conn_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (conn_fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid address: %s\n", host);
        return 1;
    }

    if (connect(conn_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        return 1;
    }
    printf("  Connected ✓\n\n");

    gw_ctx_t g;
    memset(&g, 0, sizeof(g));
    g.conn_fd = conn_fd;
    g.state   = GW_STATE_WAIT_GATEWAY_HELLO;
    strncpy(g.device_ip, host, sizeof(g.device_ip) - 1);
    snprintf(g.device_id, sizeof(g.device_id), "server-%s", host);
    if (device_session_type)
        strncpy(g.device_session_type, device_session_type, sizeof(g.device_session_type) - 1);
    if (server_session_type)
        strncpy(g.server_session_type, server_session_type, sizeof(g.server_session_type) - 1);

    /* PQ_RISK_CONFIG lets a demo point at a dss_enabled config without
     * touching the default used by ordinary `make server`/`make gateway`
     * runs (which keep dss_enabled=0 — see risk_config.c's default). */
    const char *risk_config_path = getenv("PQ_RISK_CONFIG");
    if (!risk_config_path || !risk_config_path[0])
        risk_config_path = "risk_engine/config/risk_config.json";
    if (risk_engine_init(risk_config_path) != 0) {
        log_err("risk_engine_init failed"); rc = 1; goto cleanup;
    }
    {
        risk_mode_t modes[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
        risk_set_available_modes(modes, 2);
    }
    risk_register_rekey_callback(on_risk_rekey);
    if (risk_engine_start() != 0) {
        log_err("risk_engine_start failed"); rc = 1; goto cleanup;
    }
    risk_running = 1;

    if (run_handshake(&g) < 0) {
        log_err("Handshake failed – closing"); rc = 1; goto cleanup;
    }

    if (data_loop(&g) < 0) {
        log_err("Data loop error"); rc = 1;
    }

cleanup:
    risk_session_close(g.sess.session_id);
    if (risk_running) risk_engine_stop();
    sodium_memzero(g_identity, sizeof(g_identity));
    session_destroy(&g.sess);
    close(conn_fd);
    printf("\n  [GW] Session ended.\n");
    return rc;
}