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
 * Data phase: one full-duplex session. After the handshake either side may send
 * at any time (session-management/data_channel.h); only the Gateway starts
 * rekeys, because only it runs the risk engine. The TCP roles can be swapped at
 * startup (--listen) and a dropped session can be re-established (--reconnect).
 *
 * Usage:
 *   ./gateway <server_ip> [port] [device_session_type] [server_session_type]
 *   ./gateway --listen <port> [device_session_type] [server_session_type]
 *   options: --reconnect (re-dial / re-accept after a session ends),
 *            --console   (send each stdin line to the server as a record;
 *                         "/renegotiate" instead sends a HelloRequest and runs a new handshake;
 *                         "/rekey [pq|classical]" starts the short rekey)
 *   ./gateway --router --l2 <iface | unix:OWN> --servers FILE [--console] [...]
 *            many devices (layer 2) and many servers (TCP) at once, messages relayed hop by
 *            hop by name -- see "Router mode" below and `./gateway --router` for the options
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
#include <poll.h>
#include <sodium.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "Crypto/include/crypto_api.h"
#ifdef USE_KECCAK_HW
#include "hal_keccak/oqs_sha3_hw.h"
#include "hal_keccak/hal_keccak.h"
#endif
#include "hal/hal.h"
#include "hal/fpga_state.h"
#include "hal/fpga_personality.h"
#include "ca/include/ca.h"
#include "session-management/net_utils.h"
#include "session-management/data_channel.h"
#include "session-management/conn_utils.h"
#include "session-management/l2_link.h"
#include "session-management/gateway_negotiate.h"
#include "session-management/route.h"
#include "session-management/idle_timeout.h"
#include "session-management/l2_discover.h"
#include "session-management/outbox.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/cert_verify.h"
#include "trust/include/der_min.h"
#include "risk_engine/include/risk_engine.h"
#ifdef RISK_V2
#include "risk_v2/include/risk_v2.h"
#include "risk_v2/include/rv2_wire.h"
#include "risk_v2/optional/manifest_verify_cryptoapi.h"
#endif

/* ── Anomaly simulation flags ─────────────────────────────────────────── */
/* SIGUSR1  / SIGUSR2    → high TX rate on/off  (50 pps vs 1 pps)         */
/* SIGRTMIN / SIGRTMIN+1 → large packet mode on/off (1400 B vs 64 B)      */
#define MAX_PAYLOAD 1500

static volatile int g_fast_mode  = 0;
static volatile int g_large_mode = 0;
static int          g_console    = 0;   /* --console: send stdin lines as records */
static const char  *g_peer_cn    = TRUST_ROLE_SERVER; /* names the peer's cert may carry; --l2 peers are devices (TRUST_ROLE_DEVICE) */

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

    /* What the peer offered in its GatewayHello (WIRE_KEM_CAP_* / WIRE_SIG_CAP_* bits).
     * Kept for the whole session; refreshed by each (re)negotiation's hello. */
    uint8_t         peer_kem_caps;
    uint8_t         peer_sig_caps;

    /* The modes we put in our ServerHello; the peer's ConfirmMode must repeat them exactly */
    wire_kem_mode_t proposed_kem;
    wire_sig_mode_t proposed_sig;

    /* Last handshake error (gw_err_t), 0 if none; set where a specific reason is known */
    int             hs_error;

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
#ifdef RISK_V2
    rv2_wire        rv2w;               /* Risk v2 stream layer */
    int             rv2_on, rv2_esc_pending, rv2_in_rekey;
    uint32_t        rv2_trigger;
#endif

    /* Router mode (--router) sets these per session; zero / NULL keeps the single-peer behaviour. */
    const char     *peer_cn;            /* names the peer's cert may carry (NULL: g_peer_cn) */
    int             force_modes;        /* 1: use force_kem / force_sig instead of the risk engine's pick */
    wire_kem_mode_t force_kem;
    wire_sig_mode_t force_sig;
    int             random_sid;         /* 1: a random session id (many sessions at once) */
    int             boundary_set;       /* 1: trust_boundary was chosen by the caller */
    char            peer_name[64];      /* the peer's certificate name, once verified */
    void           *router_peer;        /* router mode: the rt_peer_t this session belongs to */
} gw_ctx_t;

static int rt_route_record(void *peer, const uint8_t *pt, size_t len);   /* router mode, below */

/* ── Risk rekey callback (called from risk engine background thread) ─────── */
static volatile int g_rekey_pending    = 0;
static uint8_t      g_rekey_session_id[16];
static int          g_rekey_new_mode   = 0;

static int  g_router_mode;              /* router mode: each session has its own rekey request (rt_on_risk_rekey) */
static void rt_on_risk_rekey(const uint8_t *session_id, int new_kem_mode);

static void on_risk_rekey(const uint8_t *session_id, int new_kem_mode)
{
    if (g_router_mode) { rt_on_risk_rekey(session_id, new_kem_mode); return; }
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

    /* Remember what the peer offers; the modes themselves are chosen from the risk
     * engine's recommendation, limited to these capabilities (gateway_negotiate.h). */
    g->peer_kem_caps = hello.supported_kem;
    g->peer_sig_caps = hello.supported_sig;
    /* save peer (server) nonce from GatewayHello */
    memcpy(g->nonce_peer, hello.nonce, NONCE_SIZE);
    log_info("Server nonce received");
    hex_dump("Server nonce", g->nonce_peer, NONCE_SIZE);
    fflush(stdout);
    transcript_update(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello));
    return 0;
}

/*
 * Apply the negotiation policy (gateway_negotiate.h) for this session: the recommended modes
 * are mandatory, so a peer that did not offer them is rejected, never downgraded. On success
 * the modes to use are returned in *kem / *sig (the caller assigns them); on rejection
 * g->hs_error is set, one line is logged, and (notify_peer) a MSG_ERROR carrying the reason
 * is sent best-effort before the caller closes the session. Returns 0 or a gw_err_t (< 0).
 */
static int negotiate_modes(gw_ctx_t *g, wire_kem_mode_t rec_kem, wire_sig_mode_t rec_sig,
                           int notify_peer, wire_kem_mode_t *kem, wire_sig_mode_t *sig) {
    int rc = gw_negotiate_modes(rec_kem, rec_sig, g->peer_kem_caps, g->peer_sig_caps, kem, sig);
    if (rc == GW_OK) return GW_OK;

    g->hs_error = rc;
    char line[256];
    snprintf(line, sizeof(line),
             "%s: peer %s (%s) cannot satisfy the required mode — recommended KEM=%s SIG=%s, "
             "peer offers KEM caps 0x%02x SIG caps 0x%02x — rejecting the session",
             gw_err_name(rc), g->device_id, g->device_ip,
             rec_kem == KEM_PQ ? "PQ" : "Classical", rec_sig == SIG_PQ ? "PQ" : "Classical",
             g->peer_kem_caps, g->peer_sig_caps);
    log_err(line);
    if (notify_peer) {
        msg_error_t err;
        memset(&err, 0, sizeof(err));
        err.code = (uint8_t)(-rc);
        snprintf(err.message, sizeof(err.message), "%s", gw_err_name(rc));
        (void)NET_SEND(g->conn_fd, MSG_ERROR, &err);
    }
    return rc;
}

static int step2_evaluate_risk(gw_ctx_t *g) {
    log_step(2, "Evaluate gateway identity & risk  [Internal]");

    /* Pre-generate session_id here so risk_evaluate can register the session.
     * step3_send_server_hello reads g->sess.session_id directly, so it picks
     * up this value and passes it to session_init unchanged. */
    if (g->random_sid)
        randombytes_buf(g->sess.session_id, STUB_SESSION_ID_SIZE);
    else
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

    wire_kem_mode_t kem;
    wire_sig_mode_t sig;
    wire_kem_mode_t rec_kem = (wire_kem_mode_t)recommended_kem;
    wire_sig_mode_t rec_sig = (wire_sig_mode_t)recommended_kem;
    if (g->force_modes) {               /* router: this connection's type is fixed by design */
        rec_kem = g->force_kem;
        rec_sig = g->force_sig;
    }
    if (negotiate_modes(g, rec_kem, rec_sig, 1, &kem, &sig) < 0)
        return -1;
    g->kem_mode = kem;
    g->sig_mode = sig;

    if (device_type || server_type) {
        printf("  [GW]  Declared session types — device: %s   server: %s\n",
               device_type ? device_type : "(none)",
               server_type ? server_type : "(none)");
    }
    printf("  [GW]  Risk engine recommends KEM=%s\n",
           recommended_kem == 1 ? "PQ" : "Classical");
    return 0;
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
    g->proposed_kem = g->kem_mode;
    g->proposed_sig = g->sig_mode;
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

    /* The peer must confirm exactly what we proposed. Check BEFORE anything below touches
     * g->kem_mode / g->sig_mode / g->sess, so a mismatch derives no keys. */
    if (msg.kem_mode != g->proposed_kem || msg.sig_mode != g->proposed_sig) {
        int is_kem = (msg.kem_mode != g->proposed_kem);
        g->hs_error = is_kem ? GW_ERR_CONFIRM_KEM_MISMATCH : GW_ERR_CONFIRM_SIG_MISMATCH;
        char line[200];
        snprintf(line, sizeof(line),
                 "%s: peer %s (%s) confirmed KEM=%s SIG=%s but we proposed KEM=%s SIG=%s — aborting",
                 gw_err_name(g->hs_error), g->device_id, g->device_ip,
                 msg.kem_mode == KEM_PQ ? "PQ" : "Classical", msg.sig_mode == SIG_PQ ? "PQ" : "Classical",
                 g->proposed_kem == KEM_PQ ? "PQ" : "Classical", g->proposed_sig == SIG_PQ ? "PQ" : "Classical");
        log_err(line);
        return -1;
    }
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
    if (trust_verify_peer_cert(g->sig_mode, msg.cert_der, msg.cert_len, g->peer_cn ? g->peer_cn : g_peer_cn,
                               g->peer_pk, sizeof(g->peer_pk), &g->peer_pk_len) < 0) {
        log_err("Server certificate REJECTED");
        return -1;
    }
    if (der_cert_subject_cn(msg.cert_der, msg.cert_len, g->peer_name, sizeof(g->peer_name)) < 0)
        g->peer_name[0] = '\0';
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

#ifdef RISK_V2
/* ══════════════════════════════════════════════════════════════════════
 * Risk v2 stream layer (Phase 5a) — compiled ONLY with -DRISK_V2, on both ends.
 * Wire: stream_id (4 B LE) is the first thing inside each encrypted record's plaintext; stream 0 carries
 * OPEN/CLOSE/ACCEPT/REFUSE. Frames, AD, keys and the handshake are untouched. Logic lives in risk_v2/src/wire.
 * ══════════════════════════════════════════════════════════════════════ */
static long now_ms(void);

static int rv2_gw_flush(gw_ctx_t *g) {
    for (size_t i = 0; i < rv2_wire_out_count(&g->rv2w); i++) {
        size_t n; const uint8_t *o = rv2_wire_out_get(&g->rv2w, i, &n);
        if (dc_send(g->conn_fd, &g->sess, o, n, NULL) < 0) { rv2_wire_out_clear(&g->rv2w); return -1; }
    }
    rv2_wire_out_clear(&g->rv2w);
    return 0;
}

/* The wire layer asks for an escalation; it runs from data_loop (rv2_gw_step), never nested inside a record handler. */
static int rv2_gw_escalate_cb(void *ctx, uint32_t trigger) {
    gw_ctx_t *g = ctx;
    g->rv2_esc_pending = 1;
    g->rv2_trigger     = trigger;
    return 2;
}

static int rv2_gw_send_data(gw_ctx_t *g, const char *s, size_t n) {
    uint32_t id = rv2_wire_first_open(&g->rv2w);
    if (!id) return 0;                                   /* no stream open: send nothing */
    uint8_t rec[DC_MAX_PLAINTEXT];
    if (n > sizeof(rec) - 4) n = sizeof(rec) - 4;
    size_t rl = rv2_wire_put_record(rec, sizeof(rec), id, (const uint8_t *)s, n);
    uint64_t seq;
    if (!rl || dc_send(g->conn_fd, &g->sess, rec, rl, &seq) < 0) { log_err("send on stream failed"); return -1; }
    printf("\n  [GW] → Sent on stream %u (seq=%llu, %zu B): \"%.*s%s\"\n", id, (unsigned long long)seq, n,
           (int)(n > 40 ? 40 : n), s, n > 40 ? "…" : "");
    return 0;
}

static int rv2_gw_deliver(gw_ctx_t *g, const uint8_t *pt, size_t len, uint64_t seq) {
    uint32_t id = 0; const uint8_t *d = NULL; size_t dl = 0;
    rv2_wire_verdict v = rv2_wire_on_plaintext(&g->rv2w, pt, len, (uint64_t)now_ms(), &id, &d, &dl);
    if (v == RV2_WIRE_DELIVER)
        printf("  [GW] ← stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)dl, (const char *)d);
    else if (v == RV2_WIRE_DROP)
        printf("  [GW] ← record on a stream that is not open — dropped (seq=%llu)\n", (unsigned long long)seq);
    /* While our own rekey runs the peer is not reading data: replies stay queued and go out afterwards. */
    if (!g->rv2_in_rekey && rv2_gw_flush(g) < 0) return -1;
    if (v == RV2_WIRE_FATAL) { log_err("RISK_V2: stream-layer protocol violation — closing"); return -1; }
    return 0;
}
#endif

static int send_encrypted_payload(gw_ctx_t *g, const char *plaintext_str, size_t pt_len) {
#ifdef RISK_V2
    if (g->rv2_on) return rv2_gw_send_data(g, plaintext_str, pt_len);
#endif
    uint64_t seq;
    if (dc_send(g->conn_fd, &g->sess, (const uint8_t *)plaintext_str, pt_len, &seq) < 0) {
        log_err("send_encrypted_payload failed");
        return -1;
    }
    printf("\n  [GW] → Sent encrypted payload (seq=%llu, %zu B): \"%.*s%s\"\n",
           (unsigned long long)seq, pt_len,
           (int)(pt_len > 40 ? 40 : pt_len), plaintext_str,
           pt_len > 40 ? "…" : "");
    return 0;
}

/* Verify + decrypt one MSG_ENCRYPTED_PAYLOAD frame payload and log it.
 * A replayed / out-of-order / forged record is fatal for the session. */
static int deliver_payload(gw_ctx_t *g, const uint8_t *frame, size_t len) {
    uint8_t  plaintext[DC_MAX_PLAINTEXT + 1];
    size_t   pt_len;
    uint64_t seq;
    int rc = dc_open(&g->sess, frame, len, plaintext, sizeof(plaintext), &pt_len, &seq);
    if (rc == DC_ERR_REPLAY)    { log_err("record seq != expected (replay / reorder) — closing"); return -1; }
    if (rc == DC_ERR_MALFORMED) { log_err("malformed encrypted record — closing");               return -1; }
    if (rc < 0)                 { log_err("aead_decrypt failed");                                return -1; }
    g->rx_seq = g->sess.seq_num_dec;
    if (g->router_peer) return rt_route_record(g->router_peer, plaintext, pt_len);   /* arrived mid-rekey */
#ifdef RISK_V2
    if (g->rv2_on) return rv2_gw_deliver(g, plaintext, pt_len, seq);
#endif
    printf("  [GW] ← Received encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)seq, plaintext);
    return 0;
}

/*
 * Read ONE frame (the caller has already seen the socket become readable).
 * Returns 0 after delivering a data record, 1 if it was a MSG_REKEY_REQUEST
 * (copied into req_buf for handle_rekey_request), -1 on error / closed peer.
 */
static int recv_encrypted_payload(gw_ctx_t *g,
                                   uint8_t *req_buf, size_t req_buf_size,
                                   size_t *req_len_out)
{
    uint8_t    buf[DC_MAX_RECORD];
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
    return deliver_payload(g, buf, len);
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

    /* The requested modes must also be ones the peer offered in its hello (the rejection is
     * signalled with the existing REKEY_ACK accepted=0, not a MSG_ERROR). */
    wire_kem_mode_t rk;
    wire_sig_mode_t rs;
    if (negotiate_modes(g, req.new_kem_mode, req.new_sig_mode, 0, &rk, &rs) < 0) {
        msg_rekey_ack_t ack = { .accepted = 0x00 };
        (void)NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack);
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
    int pq = g->kem_mode == KEM_PQ || g->sig_mode == SIG_PQ;
    if (pq) fpga_pq_begin();
    int krc = (step6_recv_key_exchange(g) < 0 || step7_send_key_exchange(g) < 0 ||
               step9_derive_keys(g) < 0 || gateway_authenticate(g) < 0) ? -1 : 0;
    if (pq) fpga_pq_end();
    if (krc < 0) return -1;

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    risk_notify_rekeyed(g->sess.session_id);
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

/*
 * Wait for the server's MSG_REKEY_ACK. The link is full duplex now, so data
 * records the server sent BEFORE it saw our request can still be in flight.
 * They were sealed under the old keys, which are still active, so deliver them
 * normally and keep waiting. (After the ACK the server sends no data until the
 * new keys are up.)
 */
static int recv_rekey_ack(gw_ctx_t *g, msg_rekey_ack_t *ack) {
    for (;;) {
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;
        if (type == MSG_ENCRYPTED_PAYLOAD) {
            if (deliver_payload(g, buf, len) < 0) return -1;
            continue;
        }
        if (type == MSG_REKEY_ACK && len == sizeof(*ack)) {
            memcpy(ack, buf, sizeof(*ack));
            return 0;
        }
        if (type == MSG_REKEY_REQUEST) {
            /* The Server asked for a rekey at the same moment. Ours wins: drop theirs; the Server
             * sees our request, yields, and answers it with the ACK we are waiting for. */
            log_info("The Server also asked for a rekey — ours wins, ignoring theirs");
            continue;
        }
        fprintf(stderr, "  [GW] Expected REKEY_ACK, got 0x%02X (%zu B)\n", (unsigned)type, len);
        return -1;
    }
}

static int request_rekey(gw_ctx_t *g,
                          wire_kem_mode_t new_kem, wire_sig_mode_t new_sig,
                          uint8_t reason)
{
    /* Never ask for a mode the peer did not offer: reject (close the session) instead. */
    wire_kem_mode_t rk;
    wire_sig_mode_t rs;
    if (negotiate_modes(g, new_kem, new_sig, 1, &rk, &rs) < 0) return -1;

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
    if (recv_rekey_ack(g, &ack) < 0) return -1;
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
    int pq = g->kem_mode == KEM_PQ || g->sig_mode == SIG_PQ;
    if (pq) fpga_pq_begin();
    int krc = (step6_recv_key_exchange(g) < 0 || step7_send_key_exchange(g) < 0 ||
               step9_derive_keys(g) < 0 || gateway_authenticate(g) < 0) ? -1 : 0;
    if (pq) fpga_pq_end();
    if (krc < 0) return -1;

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

#ifdef RISK_V2
/* ── Risk v2: configuration, session begin/end, escalation step ───────────── */
static const char *g_rv2_policy = "risk_v2/config/policy.json";
static const char *g_rv2_registry = "risk_v2/config/registry/medical_catalogue.json";
static const char *g_rv2_manifest = NULL, *g_rv2_issuer_pk = NULL, *g_rv2_cert_serial = NULL;
static rv2_engine *g_rv2_eng = NULL;
static rv2_cryptoapi_verifier_ctx g_rv2_vctx;

static void rv2_gw_log(void *ctx, const char *line) { (void)ctx; printf("  [RV2] %s\n", line); }

static int rv2_load_issuer_pk(const char *path) {
    char hex[80] = {0};
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(hex, 1, sizeof(hex) - 1, f);
    fclose(f);
    if (n < 64) return -1;
    for (int i = 0; i < 32; i++) {
        unsigned v;
        char b[3] = { hex[2 * i], hex[2 * i + 1], 0 };
        if (sscanf(b, "%2x", &v) != 1) return -1;
        g_rv2_vctx.issuer_pk[i] = (uint8_t)v;
    }
    return 0;
}

/* Fail closed: a RISK_V2 gateway without a verifiable manifest does not run a data phase. */
static int rv2_gw_begin(gw_ctx_t *g) {
    if (!g_rv2_manifest || !g_rv2_issuer_pk || !g_rv2_cert_serial) {
        log_err("RISK_V2 build needs --risk-v2-manifest, --risk-v2-issuer-pk and --risk-v2-cert-serial — closing");
        return -1;
    }
    if (!g_rv2_eng) {
        if (rv2_load_issuer_pk(g_rv2_issuer_pk) < 0) { log_err("RISK_V2: cannot read issuer public key (64 hex chars)"); return -1; }
        rv2_engine_cfg c;
        memset(&c, 0, sizeof(c));
        c.policy_path = g_rv2_policy; c.registry_path = g_rv2_registry;
        c.verifier.verify = rv2_cryptoapi_verify; c.verifier.ctx = &g_rv2_vctx;
        c.log = rv2_gw_log;
        char err[200];
        g_rv2_eng = rv2_engine_create(&c, err, sizeof(err));
        if (!g_rv2_eng) { log_err("RISK_V2: engine create failed"); return -1; }
        if (!rv2_engine_decidable(g_rv2_eng)) log_err("RISK_V2: policy/registry unusable — engine runs undecided (every stream is treated as PQ-required)");
    }
    char *mtxt;
    rv2_manifest m;
    char err[200];
    if (rv2_read_file(g_rv2_manifest, &mtxt, NULL) < 0) { log_err("RISK_V2: cannot read manifest"); return -1; }
    int pr = rv2_manifest_parse(mtxt, &m, err, sizeof(err));
    free(mtxt);
    if (pr < 0) { log_err(err); return -1; }
    int pq_ok = (g->peer_kem_caps & WIRE_KEM_CAP_PQ) != 0;
    rv2_session_req rq;
    memset(&rq, 0, sizeof(rq));
    rq.manifest = &m; rq.presented_cert_serial = g_rv2_cert_serial;
    rq.device_pq = pq_ok; rq.upstream_pq = pq_ok;       /* 5a: one hop exists in this process; the other hop is the relay (5b) */
    rq.start_pq = (g->kem_mode == KEM_PQ);
    rv2_session_result res;
    if (rv2_open_session(g_rv2_eng, &rq, &res) < 0 || res.reason != RV2_OK) {
        log_err("RISK_V2: manifest rejected — closing");
        return -1;
    }
    rv2_wire_init(&g->rv2w, g_rv2_eng, res.session_id,
                  strcmp(g_peer_cn, TRUST_CN_CLIENT) == 0 ? RV2_PEER_DEVICE : RV2_PEER_SERVER, rv2_gw_escalate_cb, g);
    g->rv2_on = 1;
    log_info("RISK_V2 stream layer active");
    return 0;
}

static void rv2_gw_end(gw_ctx_t *g) {
    if (g->rv2_on) { rv2_wire_close(&g->rv2w); g->rv2_on = 0; }
}

static int rv2_gw_step(gw_ctx_t *g) {
    if (!g->rv2_on) return 0;
    if (g->rv2_esc_pending) {
        g->rv2_esc_pending = 0;
        g->rv2_in_rekey = 1;
        log_info("RISK_V2: a stream needs PQ — escalating through the existing rekey flow");
        int rr = request_rekey(g, KEM_PQ, g->sig_mode, 0x03);     /* signature mode unchanged: no certificate change */
        g->rv2_in_rekey = 0;
        rv2_wire_escalation_finished(&g->rv2w, rr == 0, (uint64_t)now_ms());
        if (rr < 0) {                                              /* failure rule: close; keys may be mid-switch, send nothing */
            rv2_wire_out_clear(&g->rv2w);
            log_err("RISK_V2: escalation failed — closing the session");
            return -1;
        }
        if (rv2_gw_flush(g) < 0) return -1;
    }
    if (rv2_wire_poll(&g->rv2w, (uint64_t)now_ms()) > 0 && rv2_gw_flush(g) < 0) return -1;
    if (g->rv2w.fatal) { (void)rv2_gw_flush(g); return -1; }
    return 0;
}
#endif

/*
 * Steps 3-15 of the handshake: everything after the Gateway has chosen the
 * modes. Shared by the first handshake (run_handshake) and a renegotiation.
 */
static int handshake_finish(gw_ctx_t *g) {
    if (step3_send_server_hello(g)  < 0) return -1;
    if (step4_recv_confirm_mode(g)  < 0) return -1;

    /* Mode is locked now — g_identity[g->sig_mode] and the baked-in cert of
     * that mode are the ones used for the agreed signature algorithm.
     * A PQ exchange tells the FPGA switcher (fpga_personality.h) that Keccak would help now. */
    int pq = g->kem_mode == KEM_PQ || g->sig_mode == SIG_PQ;
    if (pq) fpga_pq_begin();
    int rc = (step6_recv_key_exchange(g) < 0 || step7_send_key_exchange(g) < 0 ||
              step9_derive_keys(g) < 0 || gateway_authenticate(g) < 0) ? -1 : 0;
    if (pq) fpga_pq_end();
    if (rc < 0) return -1;
    if (step14_recv_finished(g)    < 0) return -1;
    if (step15_send_finished(g)    < 0) return -1;
    return 0;
}

/*
 * Renegotiation, Gateway-initiated (the TLS HelloRequest pattern).
 *
 * The Gateway sends a bare MSG_HELLO_REQUEST. The Server answers with a fresh
 * GatewayHello and the normal handshake runs again over the live connection:
 * new nonces, new KEM exchange, mutual authentication, Finished. The Gateway
 * chooses the modes (from the risk engine's current score for this session),
 * exactly as it does at connect. The short REKEY_* flow is separate and unchanged.
 *
 * The link is full duplex, so records the Server sent before it saw the poke may
 * still be in flight. They are sealed under the OLD keys, which stay active until
 * step 3 of the new handshake, so they are delivered normally; TCP order puts
 * them ahead of the GatewayHello.
 */
static int request_renegotiation(gw_ctx_t *g) {
    printf("\n  ┌─ RENEGOTIATION (Gateway → HelloRequest) ───────────┐\n");
    if (net_send_frame(g->conn_fd, MSG_HELLO_REQUEST, NULL, 0) < 0) return -1;
    log_info("HelloRequest sent — waiting for the Server's GatewayHello");

    for (;;) {
        msg_type_t next;
        if (net_peek_type(g->conn_fd, &next) < 0) return -1;
        if (next == MSG_GATEWAY_HELLO) break;
        if (next == MSG_REKEY_REQUEST) {
            /* The Server's rekey crossed our poke. The renegotiation supersedes it: drop the request
             * (the Server sees our HelloRequest while waiting for its ACK and gives its rekey up). */
            uint8_t    junk[DC_MAX_RECORD];
            msg_type_t type;
            size_t     len;
            if (net_recv_frame(g->conn_fd, &type, junk, sizeof(junk), &len) < 0) return -1;
            log_info("The Server's rekey request crossed our HelloRequest — ignoring it");
            continue;
        }
        if (next != MSG_ENCRYPTED_PAYLOAD) {
            fprintf(stderr, "  [GW] Unexpected msg 0x%02X while waiting for GatewayHello\n", (unsigned)next);
            return -1;
        }
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;
        if (deliver_payload(g, buf, len) < 0) return -1;
    }

    wire_kem_mode_t cur_kem = g->kem_mode;      /* the modes of the session being renegotiated */
    wire_sig_mode_t cur_sig = g->sig_mode;

    g->transcript_initialized = 0;              /* fresh transcript: this is a new handshake */
    if (step1_recv_gateway_hello(g) < 0) return -1;

    RiskDecision d;
    wire_kem_mode_t rec_kem;
    wire_sig_mode_t rec_sig;
    if (risk_get_session_score(g->sess.session_id, &d) == 0) {
        rec_kem = map_risk_kem_mode(d.recommended_mode);
        rec_sig = map_risk_sig_mode(d.recommended_mode);
        printf("  [GW]  Risk engine recommends KEM=%s\n", rec_kem == KEM_PQ ? "PQ" : "Classical");
    } else {
        rec_kem = cur_kem;                      /* no score available: keep the current modes */
        rec_sig = cur_sig;
        log_info("No risk score available — keeping the current modes");
    }
    if (negotiate_modes(g, rec_kem, rec_sig, 1, &g->kem_mode, &g->sig_mode) < 0) return -1;

    if (handshake_finish(g) < 0) return -1;
    risk_notify_rekeyed(g->sess.session_id);
    log_info("Renegotiation complete — new session keys active ✓");
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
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

    /*
     * Full duplex: one poll() loop over the socket (and, with --console,
     * stdin). Either side may send at any moment; nothing waits for a reply.
     * The gateway still emits its periodic traffic (which the risk engine
     * scores) on a timer, but it no longer blocks on the server's answer, and
     * the server can push records to us whenever it likes.
     */
    int  console_open = g_console;
    long last_send_ms = now_ms() - 1000000;   /* first periodic send fires immediately */
    int  round        = 0;

    for (;;) {
        long interval_ms = g_fast_mode ? 20 : base_interval_us / 1000;
        if (interval_ms < 1) interval_ms = 1;
        long wait = last_send_ms + interval_ms - now_ms();
        if (wait < 0) wait = 0;
        if (wait > 60000) wait = 60000;

        struct pollfd fds[2] = {
            { .fd = g->conn_fd,   .events = POLLIN },
            { .fd = STDIN_FILENO, .events = POLLIN },
        };
        int pr = poll(fds, console_open ? 2 : 1, (int)wait);
        if (pr < 0 && errno != EINTR) { perror("poll"); return -1; }

        if (pr > 0 && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t req_buf[sizeof(msg_rekey_request_t)];
            size_t  req_len = 0;
            int rc = recv_encrypted_payload(g, req_buf, sizeof(req_buf), &req_len);
            if (rc == 1) {
                if (handle_rekey_request(g, req_buf, req_len) < 0) return -1;
            } else if (rc < 0) {
                return -1;
            } else {
                /* Same accounting as the old lockstep loop: one rx packet. */
                risk_report_tx(g->sess.session_id, 1, 0);
            }
        }

        if (pr > 0 && console_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            char    line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line));
            if (n <= 0) {
                console_open = 0;           /* EOF: stop watching stdin */
            } else {
                while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
                if (n == 12 && memcmp(line, "/renegotiate", 12) == 0) {
                    if (request_renegotiation(g) < 0) return -1;     /* reserved console command */
                } else if (n >= 6 && memcmp(line, "/rekey", 6) == 0 && (n == 6 || line[6] == ' ')) {
                    /* reserved console command: /rekey [pq|classical] — omitted = refresh the keys in the current mode */
                    wire_kem_mode_t k = g->kem_mode;
                    wire_sig_mode_t sg = g->sig_mode;
                    if (n >= 9 && memcmp(line + 7, "pq", 2) == 0)             { k = KEM_PQ;        sg = SIG_PQ; }
                    else if (n >= 16 && memcmp(line + 7, "classical", 9) == 0) { k = KEM_CLASSICAL; sg = SIG_CLASSICAL; }
                    if (request_rekey(g, k, sg, 0x02) < 0) return -1;
                } else if (n > 0) {
                    if (send_encrypted_payload(g, line, (size_t)n) < 0) return -1;
                    risk_report_tx(g->sess.session_id, 1, (long)n);
                }
            }
        }

        if (maybe_trigger_risk_rekey(g) < 0) return -1;
#ifdef RISK_V2
        if (rv2_gw_step(g) < 0) return -1;
#endif

        if (now_ms() - last_send_ms >= interval_ms) {
            round++;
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
            last_send_ms = now_ms();

            RiskDecision rscore;
            if (risk_get_session_score(g->sess.session_id, &rscore) == 0) {
                printf("\n  [round %d] %s", round, g_fast_mode ? "[FAST MODE] " : "");
                log_risk_score(&rscore);
            }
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
    if (!g->boundary_set) g->trust_boundary = TB2;
    printf("  [GW]  Trust boundary: %s\n", g->trust_boundary == TB2 ? "Cloud" : "IoT");

    if (step1_recv_gateway_hello(g) < 0) return -1;
    if (step2_evaluate_risk(g) < 0) return -1;
    /* Phase 3: register this session's socket so the risk engine can read
     * per-connection TCP_INFO instead of falling back to host-wide
     * /proc/net/snmp. session_id only exists from this point on. */
    risk_register_socket(g->sess.session_id, g->conn_fd);
    {
        RiskDecision rscore;
        if (risk_get_session_score(g->sess.session_id, &rscore) == 0)
            log_risk_score(&rscore);
    }
    if (handshake_finish(g) < 0) return -1;

    printf("\n  ╔══════════════════════════════════════╗\n");
    printf("  ║   HANDSHAKE COMPLETE ✓               ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Entry point
 * ══════════════════════════════════════════════════════════════════════ */
/*
 * One connection's lifetime: handshake, then the full-duplex data loop.
 * Takes ownership of conn_fd (closes it). Returns 0 if the session ran to a
 * normal end, 1 on handshake or data-loop failure; *handshook is set once the
 * handshake completed (used to reset the reconnect backoff).
 */
static int run_session(int conn_fd, const char *peer_ip,
                       const char *device_session_type,
                       const char *server_session_type,
                       int *handshook)
{
    int rc = 0;
    gw_ctx_t g;
    memset(&g, 0, sizeof(g));
    g.conn_fd = conn_fd;
    g.state   = GW_STATE_WAIT_GATEWAY_HELLO;
    strncpy(g.device_ip, peer_ip, sizeof(g.device_ip) - 1);
    snprintf(g.device_id, sizeof(g.device_id), "server-%s", peer_ip);
    if (device_session_type)
        strncpy(g.device_session_type, device_session_type, sizeof(g.device_session_type) - 1);
    if (server_session_type)
        strncpy(g.server_session_type, server_session_type, sizeof(g.server_session_type) - 1);

    struct timespec hs_wall0, hs_cpu0;
    clock_gettime(CLOCK_MONOTONIC, &hs_wall0);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &hs_cpu0);
#ifdef USE_KECCAK_HW
    hal_keccak_reset_stats();
#endif
    int hs_rc = run_handshake(&g);
    {
        struct timespec w1, c1;
        clock_gettime(CLOCK_MONOTONIC, &w1);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
        double wall_ms = (w1.tv_sec - hs_wall0.tv_sec) * 1e3 + (w1.tv_nsec - hs_wall0.tv_nsec) / 1e6;
        double cpu_ms  = (c1.tv_sec - hs_cpu0.tv_sec)  * 1e3 + (c1.tv_nsec - hs_cpu0.tv_nsec)  / 1e6;
#ifdef USE_KECCAK_HW
        hal_keccak_stats ks;
        hal_keccak_get_stats(&ks);
        printf("  [TIMING] handshake %s: wall=%.1f ms  gateway-cpu=%.1f ms  keccak backend=%s "
               "hw_calls=%lu hw_fail=%lu sw_calls=%lu\n",
               hs_rc < 0 ? "FAILED" : "ok", wall_ms, cpu_ms,
               hal_keccak_backend() == KECCAK_BACKEND_HW ? "FPGA" : "software",
               ks.hw_calls, ks.hw_fail, ks.sw_calls);
#else
        printf("  [TIMING] handshake %s: wall=%.1f ms  gateway-cpu=%.1f ms  keccak backend=liboqs-software\n",
               hs_rc < 0 ? "FAILED" : "ok", wall_ms, cpu_ms);
#endif
    }
    if (hs_rc < 0) {
        if (g.hs_error) {
            char why[96];
            snprintf(why, sizeof(why), "Handshake failed (%s) – closing", gw_err_name(g.hs_error));
            log_err(why);
        } else {
            log_err("Handshake failed – closing");
        }
        rc = 1; goto done;
    }
    *handshook = 1;

#ifdef RISK_V2
    if (rv2_gw_begin(&g) < 0) { rc = 1; goto done; }
#endif
    if (data_loop(&g) < 0) {
        log_err("Data loop error"); rc = 1;
    }

done:
#ifdef RISK_V2
    rv2_gw_end(&g);
#endif
    risk_session_close(g.sess.session_id);
    session_destroy(&g.sess);
    close(conn_fd);
    printf("\n  [GW] Session ended.\n");
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * Router mode (--router): many devices and many servers, hop by hop
 *
 *   devices ══(layer 2, one session each)══ gateway ══(TCP)══ servers
 *
 * Every device has its own session with this gateway (its type chosen by the risk
 * engine and what the device offers). Every server is reached over at most two
 * connections, one fixed CLASSICAL and one fixed PQ, each carrying many devices'
 * messages. A message starts with a route.h label: devices and servers write
 * "to: <name>"; the gateway decrypts, rewrites it to "from: <sender>" (the name the
 * sender's certificate proved, plus how the sender's own hop was protected) and
 * re-encrypts on the destination's session.
 *
 * Server connections are opened when first needed and closed when idle
 * (idle_timeout.h). Routing rule, towards a server:
 *     PQ connection up                -> PQ  (classical data is upgraded, never the reverse)
 *     PQ data, PQ connection down     -> open PQ and queue (never over classical)
 *     classical data, PQ down         -> classical (opened if needed)
 * A server can only reach a device through a connection this gateway opened (it sits
 * behind NAT); --standby keeps the PQ connection to every server open for that.
 * A message for a device that is not connected waits in a short queue while the gateway
 * looks for it: its last known address first, else every station on the AP.
 *
 * One thread per session reads; each session also has an outbox (outbox.h) whose own thread
 * encrypts and writes. Routing only queues the plaintext there, so sessions encrypt in
 * parallel (the FPGA AES / Keccak backends lock themselves) and a slow peer only fills its
 * own outbox (full: that peer is closed). One mutex (R.mu) guards the tables; nothing under
 * it waits for the network. Lock order: R.mu, then an outbox's lock; send_mu is taken by a
 * session's own writers (its outbox thread, its read loop's control replies) only.
 * ══════════════════════════════════════════════════════════════════════ */

#define RT_MAX_SERVERS 64
#define RT_MAX_DEVICES 1024
#define RT_CLS 0
#define RT_PQ  1

typedef struct { uint8_t *buf; size_t len; uint64_t t; int origin_srv; char origin_dev[64]; } rt_item_t;
typedef struct { rt_item_t *v; int n; } rt_queue_t;

typedef struct {
    gw_ctx_t        g;
    pthread_mutex_t send_mu;
    outbox_t        out;                /* records waiting to be encrypted and sent (its own thread) */
    int             out_full;           /* the outbox overflowed: the peer is being closed */
    int             wake[2];            /* pipe: wakes the read loop (a rekey was asked for) */
    _Atomic int     rekey_want;         /* 1: rekey this session to rekey_kem / rekey_sig */
    int             rekey_kem, rekey_sig, rekey_reason;
    int             is_server, srv, type, dialed, idle_closing;
    l2_addr_t       addr;
    char            name[64];
} rt_peer_t;

enum { RT_DOWN, RT_CONNECTING, RT_UP };
typedef struct {
    int          state;
    rt_peer_t   *peer;
    rt_queue_t   q;
    idle_timer_t idle;
    int          idle_set;
    uint64_t     last_use, last_tx, retry_at;
    unsigned     backoff_ms;
    unsigned     keepalives;
} rt_conn_t;

typedef struct { char name[64], host[128]; int port; rt_conn_t c[2]; } rt_server_t;

typedef struct {
    char       name[64];
    rt_peer_t *peer;
    l2_addr_t  addr;
    int        has_addr;
    int        kem, sig;
    rt_queue_t q;
    uint64_t   next_dial;
} rt_device_t;

static struct {
    pthread_mutex_t mu;
    l2_link_t   *link;
    char         stations_cmd[512];
    l2_addr_t    static_peers[64];
    int          nstatic;
    rt_server_t  srv[RT_MAX_SERVERS];
    int          nsrv;
    rt_device_t  dev[RT_MAX_DEVICES];
    int          ndev;
    uint32_t     idle_init, idle_min, idle_max, keepalive;
    double       ratio_fixed, bench_ratio;
    double       hs_ms[2];
    int          hs_n[2];
    int          qmax;
    int          outmax;        /* messages waiting in one session's outbox before it counts as stuck */
    uint32_t     qttl, probe_ms, dial_timeout_ms;
    int          standby;
    int          device_mode;   /* -1: the risk engine picks each device hop; else KEM_CLASSICAL / KEM_PQ */
} R = { .mu = PTHREAD_MUTEX_INITIALIZER, .device_mode = -1 };

static const char *rt_type_name(int t) { return t == RT_PQ ? "PQ" : "classical"; }
static const char *rt_kem_name(int k)  { return k == KEM_PQ ? "PQ" : "classical"; }

static uint64_t rt_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

#define RLOG(...) do { printf("  [ROUTER] " __VA_ARGS__); printf("\n"); } while (0)

static void rt_spawn(void *(*fn)(void *), void *arg)
{
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 1024 * 1024);          /* the handshake keeps PQ messages on the stack */
    if (pthread_create(&th, &a, fn, arg) != 0) RLOG("could not start a thread: %s", strerror(errno));
    pthread_attr_destroy(&a);
}

static void rt_set_timeouts(int fd, uint32_t rcv_ms)
{
    struct timeval r = { .tv_sec = rcv_ms / 1000, .tv_usec = (rcv_ms % 1000) * 1000 };
    struct timeval w = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &r, sizeof(r));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &w, sizeof(w));
}

/* ── queues (R.mu held) ─────────────────────────────────────────────── */

static void rtq_drop(rt_item_t *it) { sodium_memzero(it->buf, it->len); free(it->buf); }

static int rtq_push(rt_queue_t *q, const char *for_whom, const uint8_t *buf, size_t len,
                    int origin_srv, const char *origin_dev)
{
    if (R.qmax <= 0) { RLOG("no queue configured -- message for %s dropped", for_whom); return -1; }
    if (q->n >= R.qmax) {
        RLOG("queue for %s full (%d) -- dropped the oldest message", for_whom, R.qmax);
        rtq_drop(&q->v[0]);
        memmove(q->v, q->v + 1, (size_t)(q->n - 1) * sizeof(*q->v));
        q->n--;
    }
    if (!q->v) q->v = calloc((size_t)R.qmax, sizeof(*q->v));
    rt_item_t *it = q->v ? &q->v[q->n] : NULL;
    if (!it || !(it->buf = malloc(len))) return -1;
    memcpy(it->buf, buf, len);
    it->len = len;
    it->t = rt_now();
    it->origin_srv = origin_srv;
    snprintf(it->origin_dev, sizeof(it->origin_dev), "%s", origin_dev ? origin_dev : "");
    q->n++;
    return 0;
}

/* ── sending (R.mu held) ────────────────────────────────────────────── */

/* The outbox thread: encrypt and write one record. Runs without R.mu. */
static int rt_peer_write(void *arg, const uint8_t *buf, size_t len)
{
    rt_peer_t *p = arg;
    pthread_mutex_lock(&p->send_mu);
    int rc = dc_send(p->g.conn_fd, &p->g.sess, buf, len, NULL);
    pthread_mutex_unlock(&p->send_mu);
    if (rc < 0) shutdown(p->g.conn_fd, SHUT_RDWR);       /* its read loop notices and cleans up */
    return rc;
}

/* Queue a record for p (copied; sent by p's outbox thread). 0 = queued. */
static int rt_send(rt_peer_t *p, const uint8_t *buf, size_t len)
{
    if (outbox_put(&p->out, buf, len) == 0) return 0;
    if (!p->out_full) {
        p->out_full = 1;
        RLOG("%s is not keeping up (%d messages waiting to be sent) -- closing that connection",
             p->name[0] ? p->name : "a peer", R.outmax);
    }
    shutdown(p->g.conn_fd, SHUT_RDWR);
    return -1;
}

/* Start p's outbox and its wake-up pipe (after its handshake, before it is in the tables). */
static int rt_peer_start_out(rt_peer_t *p)
{
    p->g.router_peer = p;
    if (pipe(p->wake) == 0) {
        for (int i = 0; i < 2; i++) {
            fcntl(p->wake[i], F_SETFD, FD_CLOEXEC);
            fcntl(p->wake[i], F_SETFL, O_NONBLOCK);
        }
        if (outbox_start(&p->out, R.outmax, rt_peer_write, p) == 0) return 0;
        close(p->wake[0]);
        close(p->wake[1]);
    }
    RLOG("%s: could not start its sender thread", p->name[0] ? p->name : "a peer");
    return -1;
}

/* Stop p's outbox (after it left the tables, so nothing queues any more or wakes it). */
static void rt_peer_stop_out(rt_peer_t *p)
{
    if (!p->out.running) return;
    int left = outbox_stop(&p->out);
    if (left) RLOG("%s: %d message(s) still waiting to be sent were dropped (connection closed)", p->name, left);
    close(p->wake[0]);
    close(p->wake[1]);
}

/* Ask p's own thread to rekey (R.mu held). Its read loop picks it up. */
static void rt_ask_rekey(rt_peer_t *p, int kem, int sig, int reason)
{
    p->rekey_kem = kem;
    p->rekey_sig = sig;
    p->rekey_reason = reason;
    atomic_store(&p->rekey_want, 1);
    if (write(p->wake[1], "r", 1) < 0) { /* pipe full: a wake-up is already pending */ }
}

static int rt_conn_send(rt_conn_t *c, const uint8_t *buf, size_t len, int is_use)
{
    if (c->state != RT_UP || !c->peer) return -1;
    uint64_t now = rt_now();
    c->last_tx = now;
    if (is_use) c->last_use = now;
    return rt_send(c->peer, buf, len);
}

static size_t rt_label(uint8_t *out, uint8_t kind, const char *name, int kem, int sig, uint8_t code,
                       const void *data, size_t n)
{
    return route_encode(out, DC_MAX_PLAINTEXT, kind, name, (uint8_t)kem, (uint8_t)sig, code, data, n);
}

static rt_server_t *rt_find_server(const char *name)
{
    for (int i = 0; i < R.nsrv; i++) if (!strcmp(R.srv[i].name, name)) return &R.srv[i];
    return NULL;
}

static rt_device_t *rt_find_device(const char *name, int create)
{
    for (int i = 0; i < R.ndev; i++) if (!strcmp(R.dev[i].name, name)) return &R.dev[i];
    if (!create || R.ndev >= RT_MAX_DEVICES) return NULL;
    rt_device_t *d = &R.dev[R.ndev++];
    memset(d, 0, sizeof(*d));
    snprintf(d->name, sizeof(d->name), "%s", name);
    return d;
}

/* Tell a device that its message could not be delivered. */
static void rt_err_to_device(const char *dev_name, const char *dest, uint8_t code)
{
    rt_device_t *d = rt_find_device(dev_name, 0);
    if (!d || !d->peer) return;
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_ERR, dest, 0, 0, code, NULL, 0);
    if (n) rt_send(d->peer, lab, n);
}

static void rtq_push_and_connect(rt_server_t *s, int type, const uint8_t *buf, size_t len);

/* Tell a server that its message could not be delivered: on whichever connection is up, else
 * on a connection opened for it (the server cannot open one itself). */
static void rt_err_to_server(int si, const char *dest, uint8_t code)
{
    if (si < 0 || si >= R.nsrv) return;
    rt_server_t *s = &R.srv[si];
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_ERR, dest, 0, 0, code, NULL, 0);
    if (!n) return;
    if (rt_conn_send(&s->c[RT_PQ], lab, n, 0) == 0 || rt_conn_send(&s->c[RT_CLS], lab, n, 0) == 0) return;
    rtq_push_and_connect(s, RT_CLS, lab, n);
}

/* ── server connections (R.mu held) ─────────────────────────────────── */

static void *rt_server_thread(void *arg);

static double rt_cost_ratio(void)
{
    if (R.ratio_fixed > 0) return R.ratio_fixed;
    if (R.hs_n[RT_CLS] && R.hs_n[RT_PQ]) return idle_cost_ratio(R.hs_ms[RT_CLS], R.hs_ms[RT_PQ]);
    return R.bench_ratio;
}

static void rt_connect(rt_server_t *s, int type)
{
    rt_conn_t *c = &s->c[type];
    if (c->state != RT_DOWN || rt_now() < c->retry_at) return;
    c->state = RT_CONNECTING;
    if (c->idle_set) {
        uint32_t before = c->idle.timeout_ms;
        int ch = idle_on_reopen(&c->idle, rt_now());
        if (ch > 0) RLOG("%s %s connection needed again soon after its idle close -- closed too early: "
                         "idle timeout %.1f s -> %.1f s", s->name, rt_type_name(type),
                         before / 1000.0, c->idle.timeout_ms / 1000.0);
        if (ch < 0) RLOG("%s %s connection idled out twice with nothing following: "
                         "idle timeout %.1f s -> %.1f s", s->name, rt_type_name(type),
                         before / 1000.0, c->idle.timeout_ms / 1000.0);
    }
    rt_spawn(rt_server_thread, (void *)(intptr_t)(((s - R.srv) << 1) | type));
}

static void rtq_push_and_connect(rt_server_t *s, int type, const uint8_t *buf, size_t len)
{
    rtq_push(&s->c[type].q, s->name, buf, len, -1, NULL);
    rt_connect(s, type);
}

/* Send one FROM-labelled message towards server s, following the routing rule. */
static void rt_up(rt_server_t *s, const uint8_t *lab, size_t n, int origin_pq, const char *from)
{
    rt_conn_t *pq = &s->c[RT_PQ], *cl = &s->c[RT_CLS];
    if (pq->state == RT_UP) {
        if (rt_conn_send(pq, lab, n, 1) == 0)
            RLOG("%s -> %s over the PQ connection (device hop %s%s)", from, s->name,
                 origin_pq ? "PQ" : "classical", origin_pq ? "" : "; upgraded to PQ");
    } else if (origin_pq) {
        rtq_push(&pq->q, s->name, lab, n, -1, from);
        RLOG("%s -> %s: PQ connection not up -- queued while it opens (PQ data never goes over classical)", from, s->name);
        rt_connect(s, RT_PQ);
    } else if (cl->state == RT_UP) {
        if (rt_conn_send(cl, lab, n, 1) == 0)
            RLOG("%s -> %s over the classical connection (device hop classical)", from, s->name);
    } else {
        rtq_push(&cl->q, s->name, lab, n, -1, from);
        RLOG("%s -> %s: queued while the classical connection opens", from, s->name);
        rt_connect(s, RT_CLS);
    }
}

static void rt_flush(rt_queue_t *q, rt_conn_t *c, const char *what)
{
    int sent = 0;
    for (int i = 0; i < q->n; i++) {
        if (rt_conn_send(c, q->v[i].buf, q->v[i].len, 1) == 0) sent++;
        rtq_drop(&q->v[i]);
    }
    if (q->n) RLOG("delivered %d queued message(s) %s", sent, what);
    q->n = 0;
}

static void rt_read_loop(rt_peer_t *p);

static void rt_server_failed(int si, int type, const char *why)
{
    pthread_mutex_lock(&R.mu);
    rt_conn_t *c = &R.srv[si].c[type];
    c->state = RT_DOWN;
    c->peer = NULL;
    c->backoff_ms = c->backoff_ms ? (c->backoff_ms * 2 > 30000 ? 30000 : c->backoff_ms * 2) : 1000;
    c->retry_at = rt_now() + c->backoff_ms;
    RLOG("%s %s connection: %s -- retry in %.0f s if still needed", R.srv[si].name, rt_type_name(type),
         why, c->backoff_ms / 1000.0);
    pthread_mutex_unlock(&R.mu);
}

static void *rt_server_thread(void *arg)
{
    int si = (int)((intptr_t)arg >> 1), type = (int)((intptr_t)arg & 1);
    char name[64], host[128];
    int port;
    pthread_mutex_lock(&R.mu);
    snprintf(name, sizeof(name), "%s", R.srv[si].name);
    snprintf(host, sizeof(host), "%s", R.srv[si].host);
    port = R.srv[si].port;
    pthread_mutex_unlock(&R.mu);

    RLOG("opening the %s connection to %s (%s:%d)", rt_type_name(type), name, host, port);
    int fd = conn_dial(host, port);
    if (fd < 0) { rt_server_failed(si, type, "could not connect"); return NULL; }

    rt_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { close(fd); rt_server_failed(si, type, "out of memory"); return NULL; }
    pthread_mutex_init(&p->send_mu, NULL);
    p->is_server = 1; p->srv = si; p->type = type;
    snprintf(p->name, sizeof(p->name), "%s", name);
    gw_ctx_t *g = &p->g;
    g->conn_fd = fd;
    g->state = GW_STATE_WAIT_GATEWAY_HELLO;
    g->peer_cn = TRUST_ROLE_SERVER;
    g->force_modes = 1;
    g->force_kem = type == RT_PQ ? KEM_PQ : KEM_CLASSICAL;
    g->force_sig = type == RT_PQ ? SIG_PQ : SIG_CLASSICAL;
    g->random_sid = 1;
    g->boundary_set = 1;
    g->trust_boundary = TB2;
    snprintf(g->device_id, sizeof(g->device_id), "server-%.56s", name);
    snprintf(g->device_ip, sizeof(g->device_ip), "%.15s", host);

    rt_set_timeouts(fd, 20000);
    uint64_t t0 = rt_now();
    int rc = run_handshake(g);
    double hs_ms = (double)(rt_now() - t0);
    if (rc == 0 && strcmp(g->peer_name, name) != 0) {
        RLOG("%s:%d presented the certificate of '%s', not '%s' -- refusing", host, port, g->peer_name, name);
        rc = -1;
    }
    if (rc < 0) {
        risk_session_close(g->sess.session_id);
        session_destroy(&g->sess);
        close(fd);
        free(p);
        rt_server_failed(si, type, "handshake failed");
        return NULL;
    }
    rt_set_timeouts(fd, 0);
    if (rt_peer_start_out(p) < 0) {
        risk_session_close(g->sess.session_id);
        session_destroy(&g->sess);
        close(fd);
        free(p);
        rt_server_failed(si, type, "no sender thread");
        return NULL;
    }

    pthread_mutex_lock(&R.mu);
    rt_server_t *s = &R.srv[si];
    rt_conn_t *c = &s->c[type];
    R.hs_ms[type] = R.hs_n[type] ? 0.7 * R.hs_ms[type] + 0.3 * hs_ms : hs_ms;
    R.hs_n[type]++;
    c->state = RT_UP;
    c->peer = p;
    c->backoff_ms = 0;
    c->last_use = c->last_tx = rt_now();
    if (!c->idle_set) {
        double ratio = type == RT_PQ ? rt_cost_ratio() : 1.0;
        idle_init(&c->idle, R.idle_init, ratio, R.idle_min, R.idle_max);
        c->idle_set = 1;
        if (type == RT_PQ)
            RLOG("%s PQ connection up (handshake %.0f ms) -- idle timeout %.1f s (%.1f s x %.2f handshake-cost ratio)",
                 name, hs_ms, c->idle.timeout_ms / 1000.0, R.idle_init / 1000.0, ratio);
        else
            RLOG("%s classical connection up (handshake %.0f ms) -- idle timeout %.1f s",
                 name, hs_ms, c->idle.timeout_ms / 1000.0);
    } else {
        RLOG("%s %s connection up again (handshake %.0f ms) -- idle timeout %.1f s",
             name, rt_type_name(type), hs_ms, c->idle.timeout_ms / 1000.0);
    }
    rt_flush(&c->q, c, "to the server");
    if (type == RT_PQ) rt_flush(&s->c[RT_CLS].q, c, "(classical, upgraded) over the new PQ connection");
    pthread_mutex_unlock(&R.mu);

    rt_read_loop(p);

    pthread_mutex_lock(&R.mu);
    c->state = RT_DOWN;
    c->peer = NULL;
    if (p->idle_closing) {
        c->retry_at = 0;
    } else {
        RLOG("%s %s connection lost", name, rt_type_name(type));
        c->backoff_ms = 1000;
        c->retry_at = rt_now() + c->backoff_ms;
    }
    pthread_mutex_unlock(&R.mu);

    rt_peer_stop_out(p);
    risk_session_close(g->sess.session_id);
    session_destroy(&g->sess);
    close(fd);
    pthread_mutex_destroy(&p->send_mu);
    free(p);
    return NULL;
}

/* ── devices ────────────────────────────────────────────────────────── */

static void *rt_device_thread(void *arg)
{
    rt_peer_t *p = arg;
    gw_ctx_t *g = &p->g;
    char where[128];
    l2_format_addr(&p->addr, where, sizeof(where));
    g->state = GW_STATE_WAIT_GATEWAY_HELLO;
    g->peer_cn = TRUST_ROLE_DEVICE;
    g->random_sid = 1;
    g->boundary_set = 1;
    g->trust_boundary = TB1;
    if (R.device_mode >= 0) {                  /* --device-mode: a fixed type for every device hop */
        g->force_modes = 1;
        g->force_kem = R.device_mode == KEM_PQ ? KEM_PQ : KEM_CLASSICAL;
        g->force_sig = R.device_mode == KEM_PQ ? SIG_PQ : SIG_CLASSICAL;
    }
    snprintf(g->device_id, sizeof(g->device_id), "device@%.56s", where);
    snprintf(g->device_ip, sizeof(g->device_ip), "l2");

    rt_set_timeouts(g->conn_fd, p->dialed ? R.dial_timeout_ms : 20000);
    if (run_handshake(g) < 0 || !g->peer_name[0]) {
        RLOG("%s %s", where, p->dialed ? "did not answer / handshake failed (not one of our devices?)"
                                       : "handshake failed");
        risk_session_close(g->sess.session_id);
        session_destroy(&g->sess);
        close(g->conn_fd);
        pthread_mutex_destroy(&p->send_mu);
        free(p);
        return NULL;
    }
    rt_set_timeouts(g->conn_fd, 0);
    snprintf(p->name, sizeof(p->name), "%s", g->peer_name);
    if (rt_peer_start_out(p) < 0) {
        risk_session_close(g->sess.session_id);
        session_destroy(&g->sess);
        close(g->conn_fd);
        pthread_mutex_destroy(&p->send_mu);
        free(p);
        return NULL;
    }

    pthread_mutex_lock(&R.mu);
    rt_device_t *d = rt_find_device(p->name, 1);
    if (d) {
        if (d->peer && d->peer != p) shutdown(d->peer->g.conn_fd, SHUT_RDWR);   /* its new session replaces the old */
        d->peer = p;
        d->addr = p->addr;
        d->has_addr = 1;
        d->kem = (int)g->kem_mode;
        d->sig = (int)g->sig_mode;
        int online = 0;
        for (int i = 0; i < R.ndev; i++) if (R.dev[i].peer) online++;
        RLOG("device %s connected from %s (%s) -- KEM=%s SIG=%s -- %d device(s) online", p->name, where,
             p->dialed ? "we contacted it" : "it contacted us", rt_kem_name(d->kem),
             d->sig == SIG_PQ ? "PQ" : "classical", online);
        int sent = 0;
        for (int i = 0; i < d->q.n; i++) {
            if (rt_send(p, d->q.v[i].buf, d->q.v[i].len) == 0) sent++;
            rtq_drop(&d->q.v[i]);
        }
        if (d->q.n) RLOG("delivered %d queued message(s) to %s", sent, p->name);
        d->q.n = 0;
    }
    pthread_mutex_unlock(&R.mu);

    if (d) rt_read_loop(p);

    pthread_mutex_lock(&R.mu);
    if (d && d->peer == p) {
        d->peer = NULL;
        RLOG("device %s disconnected", p->name);
    }
    pthread_mutex_unlock(&R.mu);

    rt_peer_stop_out(p);
    risk_session_close(g->sess.session_id);
    session_destroy(&g->sess);
    close(g->conn_fd);
    pthread_mutex_destroy(&p->send_mu);
    free(p);
    return NULL;
}

static void rt_start_device(int fd, const l2_addr_t *addr, int dialed)
{
    rt_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { close(fd); return; }
    pthread_mutex_init(&p->send_mu, NULL);
    p->g.conn_fd = fd;
    p->addr = *addr;
    p->dialed = dialed;
    rt_spawn(rt_device_thread, p);
}

static void *rt_accept_thread(void *arg)
{
    (void)arg;
    for (;;) {
        l2_addr_t a;
        int fd = l2_accept_from(R.link, -1, &a);
        if (fd < 0) { usleep(100 * 1000); continue; }
        rt_start_device(fd, &a, 0);
    }
    return NULL;
}

/* ── routing a received message (R.mu held) ─────────────────────────── */

static void rt_from_device(rt_peer_t *p, const route_msg_t *m)
{
    rt_device_t *d = rt_find_device(p->name, 0);
    if (!d || m->kind == ROUTE_KEEPALIVE) return;
    if (m->kind != ROUTE_TO) {
        RLOG("dropped: device %s sent a '%s' label -- only the gateway writes 'from' (spoofing attempt?)",
             p->name, m->kind == ROUTE_FROM ? "from" : "error");
        return;
    }
    if (!strcmp(m->name, trust_node_cn())) {
        RLOG("%s -> this gateway: %.*s", p->name, (int)m->data_len, (const char *)m->data);
        return;
    }
    rt_server_t *s = rt_find_server(m->name);
    if (!s) {
        RLOG("%s -> %s: no such node -- told the sender", p->name, m->name);
        rt_err_to_device(p->name, m->name, ROUTE_ERR_NO_SUCH_NODE);
        return;
    }
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_FROM, p->name, d->kem, d->sig, 0, m->data, m->data_len);
    if (!n) { RLOG("%s -> %s: message too large for a label -- dropped", p->name, m->name); return; }
    rt_up(s, lab, n, d->kem == KEM_PQ, p->name);
}

static void rt_from_server(rt_peer_t *p, const route_msg_t *m)
{
    rt_server_t *s = &R.srv[p->srv];
    rt_conn_t *c = &s->c[p->type];
    if (m->kind == ROUTE_KEEPALIVE) return;                      /* keep-alives are not use */
    if (m->kind != ROUTE_TO) {
        RLOG("dropped: server %s sent a '%s' label", s->name, m->kind == ROUTE_FROM ? "from" : "error");
        return;
    }
    c->last_use = rt_now();
    if (!strcmp(m->name, trust_node_cn())) {                    /* for this gateway itself */
        RLOG("%s -> this gateway: %.*s", s->name, (int)m->data_len, (const char *)m->data);
        return;
    }
    rt_device_t *d = rt_find_device(m->name, 1);
    if (!d) { rt_err_to_server(p->srv, m->name, ROUTE_ERR_NO_SUCH_NODE); return; }
    int pq = p->type == RT_PQ;
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_FROM, s->name, pq ? KEM_PQ : KEM_CLASSICAL, pq ? SIG_PQ : SIG_CLASSICAL,
                        0, m->data, m->data_len);
    if (!n) { RLOG("%s -> %s: message too large for a label -- dropped", s->name, m->name); return; }
    if (d->peer) {
        if (rt_send(d->peer, lab, n) == 0)
            RLOG("%s -> %s (arrived on the %s connection; device hop %s)", s->name, m->name,
                 rt_type_name(p->type), rt_kem_name(d->kem));
    } else {
        rtq_push(&d->q, m->name, lab, n, p->srv, NULL);
        RLOG("%s -> %s: device not connected -- queued; looking for it", s->name, m->name);
        d->next_dial = 0;
    }
}

/* Route one decrypted record from p (its read loop, or deliver_payload during a rekey). 0, or -1 to close. */
static int rt_route_record(void *peer, const uint8_t *pt, size_t n)
{
    rt_peer_t *p = peer;
    route_msg_t m;
    if (route_decode(pt, n, &m) < 0) {
        RLOG("%s: message without an address label -- dropped", p->name);
        return 0;
    }
    pthread_mutex_lock(&R.mu);
    if (p->is_server) rt_from_server(p, &m);
    else              rt_from_device(p, &m);
    pthread_mutex_unlock(&R.mu);
    return 0;
}

/* p's own thread: rekey this session (request_rekey, the same flow as a single session). Its outbox is paused
 * meanwhile, so no record goes out under keys that are being replaced; messages for it keep queueing and go
 * out under the new keys. Records the peer sent before it saw the request are routed as they arrive.
 * 0 = rekeyed (or nothing to do); -1 = failed, the session must close (keys may be half switched). */
static int rt_rekey(rt_peer_t *p, int kem, int sig, int reason)
{
    gw_ctx_t *g = &p->g;
    int old_kem = g->kem_mode, old_sig = g->sig_mode;
    uint8_t kcap = kem == KEM_PQ ? WIRE_KEM_CAP_PQ : WIRE_KEM_CAP_CLASSICAL;
    uint8_t scap = sig == SIG_PQ ? WIRE_SIG_CAP_PQ : WIRE_SIG_CAP_CLASSICAL;
    if (!(g->peer_kem_caps & kcap) || !(g->peer_sig_caps & scap)) {   /* request_rekey would close the session */
        RLOG("%s: cannot rekey to KEM %s / SIG %s -- it did not offer that mode; session unchanged", p->name,
             rt_kem_name(kem), sig == SIG_PQ ? "PQ" : "classical");
        return 0;
    }
    RLOG("%s: rekeying (KEM %s -> %s, SIG %s -> %s)", p->name, rt_kem_name(old_kem), rt_kem_name(kem),
         old_sig == SIG_PQ ? "PQ" : "classical", sig == SIG_PQ ? "PQ" : "classical");
    uint64_t t0 = rt_now();
    outbox_pause(&p->out);
    pthread_mutex_lock(&p->send_mu);
    rt_set_timeouts(g->conn_fd, 20000);                  /* a peer that stops answering must not hang us */
    int rc = request_rekey(g, (wire_kem_mode_t)kem, (wire_sig_mode_t)sig, (uint8_t)reason);
    rt_set_timeouts(g->conn_fd, 0);
    pthread_mutex_unlock(&p->send_mu);
    outbox_resume(&p->out);
    if (rc < 0) { RLOG("%s: rekey FAILED -- closing the session", p->name); return -1; }
    pthread_mutex_lock(&R.mu);
    if (!p->is_server) {
        rt_device_t *d = rt_find_device(p->name, 0);
        if (d && d->peer == p) { d->kem = (int)g->kem_mode; d->sig = (int)g->sig_mode; }
    }
    pthread_mutex_unlock(&R.mu);
    RLOG("%s: rekeyed in %llu ms -- KEM=%s SIG=%s, new keys active", p->name, (unsigned long long)(rt_now() - t0),
         rt_kem_name(g->kem_mode), g->sig_mode == SIG_PQ ? "PQ" : "classical");
    return 0;
}

static void rt_read_loop(rt_peer_t *p)
{
    int fd = p->g.conn_fd;
    for (;;) {
        struct pollfd pf[2] = { { .fd = fd, .events = POLLIN }, { .fd = p->wake[0], .events = POLLIN } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; return; }
        if (pf[1].revents & POLLIN) {
            char drain[16];
            while (read(p->wake[0], drain, sizeof drain) > 0) {}
            if (atomic_exchange(&p->rekey_want, 0) &&
                rt_rekey(p, p->rekey_kem, p->rekey_sig, p->rekey_reason) < 0) return;
        }
        if (!(pf[0].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(fd, &type, buf, sizeof(buf), &len) < 0) return;
        if (type == MSG_REKEY_REQUEST) {                         /* the peer asks: same flow, its side */
            if (len != sizeof(msg_rekey_request_t)) return;
            outbox_pause(&p->out);
            pthread_mutex_lock(&p->send_mu);
            rt_set_timeouts(fd, 20000);
            int rc = handle_rekey_request(&p->g, buf, len);
            rt_set_timeouts(fd, 0);
            pthread_mutex_unlock(&p->send_mu);
            outbox_resume(&p->out);
            if (rc < 0) { RLOG("%s: rekey it asked for FAILED -- closing", p->name); return; }
            RLOG("%s: rekeyed at its request -- KEM=%s", p->name, rt_kem_name(p->g.kem_mode));
            continue;
        }
        if (type == MSG_HELLO_REQUEST) continue;
        if (type != MSG_ENCRYPTED_PAYLOAD) {
            RLOG("%s: unexpected message 0x%02X -- closing", p->name, (unsigned)type);
            return;
        }
        uint8_t pt[DC_MAX_PLAINTEXT + 1];
        size_t  n;
        if (dc_open(&p->g.sess, buf, len, pt, sizeof(pt), &n, NULL) < 0) {
            RLOG("%s: a record failed to decrypt (forged / replayed) -- closing", p->name);
            return;
        }
        rt_route_record(p, pt, n);
    }
}

/* ── housekeeping: idle timeouts, keep-alives, queues, finding devices ── */

static void rt_expire(rt_queue_t *q, const char *dest, int to_device)
{
    uint64_t now = rt_now();
    int kept = 0;
    for (int i = 0; i < q->n; i++) {
        if (now - q->v[i].t < R.qttl) { q->v[kept++] = q->v[i]; continue; }
        RLOG("a message for %s waited %.0f s -- dropped, sender told", dest, R.qttl / 1000.0);
        if (to_device) rt_err_to_server(q->v[i].origin_srv, dest, ROUTE_ERR_UNREACHABLE);
        else           rt_err_to_device(q->v[i].origin_dev, dest, ROUTE_ERR_UNREACHABLE);
        rtq_drop(&q->v[i]);
    }
    q->n = kept;
}

/* Returns how many addresses were put in dial[] and whether a station scan is wanted. */
static int rt_tick(l2_addr_t *dial, int max_dial, int *want_scan)
{
    int nd = 0;
    *want_scan = 0;
    pthread_mutex_lock(&R.mu);
    uint64_t now = rt_now();
    for (int i = 0; i < R.nsrv; i++) {
        rt_server_t *s = &R.srv[i];
        for (int t = 0; t < 2; t++) {
            rt_conn_t *c = &s->c[t];
            if (c->state == RT_UP && c->peer) {
                int pinned = R.standby && t == RT_PQ;
                if (!pinned && idle_expired(&c->idle, c->last_use, now)) {
                    RLOG("%s %s connection idle %.1f s >= timeout %.1f s -- closing (idle timeout; %u keep-alive(s) "
                         "sent meanwhile did not count as use)", s->name, rt_type_name(t),
                         (now - c->last_use) / 1000.0, c->idle.timeout_ms / 1000.0, c->keepalives);
                    idle_on_idle_close(&c->idle, now);
                    c->peer->idle_closing = 1;
                    c->keepalives = 0;
                    shutdown(c->peer->g.conn_fd, SHUT_RDWR);
                } else if (now - c->last_tx >= R.keepalive) {
                    uint8_t lab[16];
                    size_t n = rt_label(lab, ROUTE_KEEPALIVE, NULL, 0, 0, 0, NULL, 0);
                    if (rt_conn_send(c, lab, n, 0) == 0) {
                        c->keepalives++;
                        RLOG("keep-alive -> %s (%s connection)", s->name, rt_type_name(t));
                    }
                }
            }
            if (c->state == RT_DOWN && (c->q.n > 0 || (R.standby && t == RT_PQ)) && now >= c->retry_at)
                rt_connect(s, t);
            rt_expire(&c->q, s->name, 0);
        }
    }
    for (int i = 0; i < R.ndev; i++) {
        rt_device_t *d = &R.dev[i];
        rt_expire(&d->q, d->name, 1);
        if (d->q.n && !d->peer && now >= d->next_dial) {
            if (d->has_addr && nd < max_dial) dial[nd++] = d->addr;
            else *want_scan = 1;
            d->next_dial = now + R.probe_ms;
        }
    }
    pthread_mutex_unlock(&R.mu);
    return nd;
}

/* Contact one station; the device answers by starting the handshake. */
static void rt_dial(const l2_addr_t *a)
{
    int fd = l2_dial_addr(R.link, a);
    if (fd < 0) return;                       /* already in session (or mid-handshake) */
    char s[128];
    l2_format_addr(a, s, sizeof(s));
    RLOG("contacting %s", s);
    rt_start_device(fd, a, 1);
}

/* Contact every station on the AP (and every --l2-peers address). */
static void rt_scan(void)
{
    l2_addr_t st[256];
    int n = 0;
    for (int i = 0; i < R.nstatic && n < 256; i++) st[n++] = R.static_peers[i];
    if (R.stations_cmd[0]) {
        int k = l2_discover_stations(R.stations_cmd, st + n, 256 - n);
        if (k > 0) n += k;
    }
    RLOG("looking for devices: %d station(s) to try", n);
    for (int i = 0; i < n; i++) rt_dial(&st[i]);
}

/* ── console ────────────────────────────────────────────────────────── */

static void rt_list(void)
{
    pthread_mutex_lock(&R.mu);
    uint64_t now = rt_now();
    printf("  ┌─ servers ─────────────────────────────────────────\n");
    for (int i = 0; i < R.nsrv; i++)
        for (int t = 0; t < 2; t++) {
            rt_conn_t *c = &R.srv[i].c[t];
            printf("  │  %-16s %-9s %-10s", R.srv[i].name, rt_type_name(t),
                   c->state == RT_UP ? "up" : c->state == RT_CONNECTING ? "connecting" : "down");
            if (c->idle_set) printf(" idle timeout %.1f s", c->idle.timeout_ms / 1000.0);
            if (c->state == RT_UP) printf(", idle for %.1f s", (now - c->last_use) / 1000.0);
            printf(", queue %d\n", c->q.n);
        }
    printf("  ├─ devices ─────────────────────────────────────────\n");
    for (int i = 0; i < R.ndev; i++) {
        rt_device_t *d = &R.dev[i];
        char a[128] = "?";
        if (d->has_addr) l2_format_addr(&d->addr, a, sizeof(a));
        printf("  │  %-16s %-8s KEM=%-9s %s, queue %d\n", d->name, d->peer ? "online" : "offline",
               d->peer ? rt_kem_name(d->kem) : "-", a, d->q.n);
    }
    printf("  └───────────────────────────────────────────────────\n");
    pthread_mutex_unlock(&R.mu);
}

/* The risk engine wants session `session_id` in another mode (its background thread). Only device hops change
 * mode: a server connection's type is fixed (one classical, one PQ per server), so it is never re-moded. */
static void rt_on_risk_rekey(const uint8_t *session_id, int new_kem_mode)
{
    int kem = map_risk_kem_mode((risk_kem_mode_t)new_kem_mode), sig = map_risk_sig_mode((risk_kem_mode_t)new_kem_mode);
    if (R.device_mode >= 0) return;                 /* --device-mode fixes every device hop's type */
    pthread_mutex_lock(&R.mu);
    for (int i = 0; i < R.ndev; i++) {
        rt_peer_t *p = R.dev[i].peer;
        if (!p || memcmp(p->g.sess.session_id, session_id, 16) != 0) continue;
        if ((int)p->g.kem_mode != kem || (int)p->g.sig_mode != sig) {
            RLOG("risk engine: device %s should be %s -- asking its session to rekey", p->name, rt_kem_name(kem));
            rt_ask_rekey(p, kem, sig, 0x01);
        }
        break;
    }
    pthread_mutex_unlock(&R.mu);
}

/* /rekey NAME [pq|classical]: a device hop (to that mode; default: same mode, fresh keys) or both connections
 * to a server (always their own type: fresh keys). */
static void rt_console_rekey(char *arg)
{
    char *mode = strchr(arg, ' ');
    if (mode) *mode++ = '\0';
    int want = -1;
    if (mode && !strcmp(mode, "pq")) want = KEM_PQ;
    else if (mode && !strcmp(mode, "classical")) want = KEM_CLASSICAL;
    else if (mode && *mode) { RLOG("usage: /rekey NAME [pq|classical]"); return; }
    pthread_mutex_lock(&R.mu);
    rt_device_t *d = rt_find_device(arg, 0);
    rt_server_t *s = rt_find_server(arg);
    int n = 0;
    if (d && d->peer) {
        int k = want >= 0 ? want : (int)d->peer->g.kem_mode;
        int g = want >= 0 ? (want == KEM_PQ ? SIG_PQ : SIG_CLASSICAL) : (int)d->peer->g.sig_mode;
        rt_ask_rekey(d->peer, k, g, 0x02);
        n++;
    } else if (s) {
        if (want >= 0) RLOG("/rekey: a server connection keeps its type -- refreshing its keys");
        for (int t = 0; t < 2; t++)
            if (s->c[t].state == RT_UP && s->c[t].peer) {
                rt_ask_rekey(s->c[t].peer, (int)s->c[t].peer->g.kem_mode, (int)s->c[t].peer->g.sig_mode, 0x02);
                n++;
            }
    }
    pthread_mutex_unlock(&R.mu);
    if (!n) RLOG("/rekey: nothing connected called %s", arg);
}

static void rt_stats(void);

static void rt_console_line(char *line)
{
    if (!strncmp(line, "/list", 5)) { rt_list(); return; }
    if (!strncmp(line, "/stats", 6)) { rt_stats(); return; }
    if (!strncmp(line, "/rekey ", 7)) { rt_console_rekey(line + 7); return; }
    if (!strncmp(line, "/fpga", 5)) {
        const char *a = line[5] == ' ' ? line + 6 : "";
        if (!fpga_personality_active()) { RLOG("/fpga: switching is off (start with --fpga-swap)"); return; }
        if (!strcmp(a, "aes"))         { fpga_request(FPGA_AES);    RLOG("FPGA: AES-GCM requested (manual until /fpga auto)"); }
        else if (!strcmp(a, "keccak")) { fpga_request(FPGA_KECCAK); RLOG("FPGA: Keccak requested (manual until /fpga auto)"); }
        else if (!strcmp(a, "auto"))   { fpga_request(FPGA_NONE);   RLOG("FPGA: automatic switching"); }
        else rt_stats();
        return;
    }
    if (!strncmp(line, "/dial", 5)) { rt_scan(); return; }
    if (!strncmp(line, "/close ", 7)) {
        const char *name = line + 7;
        pthread_mutex_lock(&R.mu);
        rt_device_t *d = rt_find_device(name, 0);
        rt_server_t *s = rt_find_server(name);
        if (d && d->peer) shutdown(d->peer->g.conn_fd, SHUT_RDWR);
        if (s) for (int t = 0; t < 2; t++) if (s->c[t].peer) shutdown(s->c[t].peer->g.conn_fd, SHUT_RDWR);
        if (!(d && d->peer) && !s) RLOG("/close: nothing open called %s", name);
        pthread_mutex_unlock(&R.mu);
        return;
    }
    if (!strncmp(line, "/send ", 6)) {
        char *name = line + 6, *text = strchr(name, ' ');
        if (!text) { RLOG("usage: /send NAME TEXT"); return; }
        *text++ = '\0';
        const char *me = trust_node_cn();
        uint8_t lab[DC_MAX_PLAINTEXT];
        pthread_mutex_lock(&R.mu);
        rt_server_t *s = rt_find_server(name);
        rt_device_t *d = s ? NULL : rt_find_device(name, 0);
        if (s) {
            size_t n = rt_label(lab, ROUTE_FROM, me, KEM_PQ, SIG_PQ, 0, text, strlen(text));
            if (n) rt_up(s, lab, n, 1, me);
        } else if (d && d->peer) {
            size_t n = rt_label(lab, ROUTE_FROM, me, KEM_PQ, SIG_PQ, 0, text, strlen(text));
            if (n && rt_send(d->peer, lab, n) == 0) RLOG("%s -> %s", me, name);
        } else {
            RLOG("/send: %s is neither a configured server nor a connected device", name);
        }
        pthread_mutex_unlock(&R.mu);
        return;
    }
    RLOG("commands: /list  /send NAME TEXT  /close NAME  /dial  /rekey NAME [pq|classical]  /stats  /fpga [aes|keccak|auto]");
}

/* ── setup ──────────────────────────────────────────────────────────── */

static int rt_load_servers(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "  [ROUTER] cannot open %s: %s\n", path, strerror(errno)); return -1; }
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char name[64], hp[200];
        if (line[0] == '#' || sscanf(line, "%63s %199s", name, hp) != 2) continue;
        char *colon = strrchr(hp, ':');
        if (!colon || R.nsrv >= RT_MAX_SERVERS) { fprintf(stderr, "  [ROUTER] bad line in %s: %s", path, line); continue; }
        *colon = '\0';
        rt_server_t *s = &R.srv[R.nsrv++];
        memset(s, 0, sizeof(*s));
        snprintf(s->name, sizeof(s->name), "%s", name);
        snprintf(s->host, sizeof(s->host), "%.127s", hp);
        s->port = atoi(colon + 1);
    }
    fclose(f);
    return 0;
}

/* Handshake crypto cost on this machine (KEM + one signature + its check), per mode, in ms. */
static double rt_bench_ms(int mode)
{
    session_ctx_t sess;
    uint8_t sid[STUB_SESSION_ID_SIZE] = {0};
    if (session_init(&sess, (kem_mode_t)mode, (sig_mode_t)mode, sid) != CRYPTO_OK) return 0;
    static uint8_t pk[STUB_PK_SIZE], sk[STUB_SK_SIZE], ct[STUB_CT_SIZE], ss[STUB_SHARED_SIZE], ss2[STUB_SHARED_SIZE];
    uint8_t th[32];
    memset(th, 7, sizeof(th));
    msg_cert_verify_t cv;
    uint64_t t0 = rt_now();
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    const int N = 10;
    for (int i = 0; i < N; i++) {
        kem_keypair(&sess, pk, sk);
        kem_encapsulate(&sess, pk, ct, ss);
        kem_decapsulate(&sess, ct, sk, ss2);
        cert_verify_make(&sess, "bench", th, g_identity[mode].sk, &cv);
        cert_verify_check(&sess, "bench", th, g_identity[mode].pk, &cv);
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    (void)t0;
    session_destroy(&sess);
    return ((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6) / N;
}

/* ── FPGA: AES-GCM for records, Keccak switched in for PQ handshakes (fpga_personality.h) ── */

static int         g_aes_hw;                    /* --aes-hw: sessions encrypt records on the AES-GCM accelerator */
static int         g_aes_locked;                /* gw_quiesce_aes holds the AES hardware lock */
static const char *g_swap_cmd = "scripts/fpga_swap.sh";

static int gw_quiesce_aes(void)
{
    for (int i = 0; i < 1000; i++) {            /* a call in progress finishes first (~1 s at most) */
        int lk = hal_hw_lock_try();
        if (lk == 0) { g_aes_locked = 1; hal_aes_gcm_hw_detach_locked(); return 0; }
        if (lk == HAL_LOCK_UNAVAIL) {           /* no lock file: every hardware call already goes to software */
            g_aes_locked = 0;
            hal_aes_gcm_hw_detach_locked();
            return 0;
        }
        usleep(1000);
    }
    return -1;
}
static void gw_release_aes(void) { if (g_aes_locked) { g_aes_locked = 0; hal_hw_unlock(); } }
static int  gw_attach_aes(void)  { return (!g_aes_hw || hal_aes_gcm_hw_probe() == CRYPTO_OK) ? 0 : -1; }
static void gw_suspend_keccak(void)
{
#ifdef USE_KECCAK_HW
    hal_keccak_hw_suspend();
#endif
}
static int gw_attach_keccak(void)
{
#ifdef USE_KECCAK_HW
    return hal_keccak_hw_resume() == 0 ? 0 : -1;
#else
    return 0;
#endif
}

/* Run the loader: <cmd> aes|keccak. It loads the bitstream (+ u-dma-buf setup) and records the design in
 * the state file (fpga_state.h). 0 = exit status 0. */
static int gw_load(fpga_design_t d)
{
    extern char **environ;
    char *argv[] = { (char *)g_swap_cmd, (char *)(d == FPGA_KECCAK ? "keccak" : "aes"), NULL };
    pid_t pid;
    if (posix_spawn(&pid, g_swap_cmd, NULL, NULL, argv, environ) != 0) {
        RLOG("cannot run the FPGA loader %s: %s", g_swap_cmd, strerror(errno));
        return -1;
    }
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

/* --aes-hw / --fpga-swap set-up, before any session. */
static int rt_fpga_setup(int fpga_swap, const char *loaded_opt, const fpga_policy_t *pol)
{
    int st_aes = fpga_state_is("aes"), st_kec = fpga_state_is("keccak");
    fpga_design_t initial = st_aes == 1 ? FPGA_AES : st_kec == 1 ? FPGA_KECCAK : FPGA_NONE;
    if (st_aes < 0 && loaded_opt) initial = !strcmp(loaded_opt, "keccak") ? FPGA_KECCAK : !strcmp(loaded_opt, "aes") ? FPGA_AES : FPGA_NONE;
    if (st_aes < 0 && !loaded_opt && (g_aes_hw || fpga_swap))
        RLOG("FPGA: no record of which design is loaded (%s missing): assuming none -- "
             "run scripts/fpga_swap.sh aes, or pass --fpga-loaded aes|keccak", fpga_state_path());
    if (g_aes_hw) crypto_set_default_backend(BACKEND_HW);   /* the HAL serves in software while detached */
    if (initial == FPGA_AES && g_aes_hw) gw_attach_aes();
    else if (g_aes_hw) {
        if (hal_hw_lock_try() == 0) { hal_aes_gcm_hw_detach_locked(); hal_hw_unlock(); }
        else hal_aes_gcm_hw_detach_locked();
    }
    if (initial != FPGA_KECCAK && (fpga_swap || initial == FPGA_AES)) gw_suspend_keccak();
    RLOG("FPGA: %s loaded; records on %s; PQ handshakes' SHA-3 on %s", fpga_design_name(initial),
         g_aes_hw && hal_aes_gcm_hw_attached() ? "the AES-GCM accelerator" : g_aes_hw ? "software until AES-GCM is loaded" : "software (no --aes-hw)",
         initial == FPGA_KECCAK ? "the Keccak accelerator" : fpga_swap ? "Keccak once switched in" : "software");
    if (!fpga_swap) return 0;
    fpga_ops_t ops = { gw_quiesce_aes, gw_release_aes, gw_attach_aes, gw_suspend_keccak, gw_attach_keccak, gw_load };
    if (fpga_personality_start(&ops, pol, initial) < 0) { RLOG("FPGA: cannot start the switcher"); return -1; }
    RLOG("FPGA switching on (%s): AES-GCM by default, Keccak for pending PQ handshakes; at least %.1f s between "
         "switches, back to AES-GCM %.1f s after the last one%s", g_swap_cmd, pol->dwell_ms / 1000.0, pol->grace_ms / 1000.0,
         pol->wait_ms ? "; a PQ handshake waits for Keccak" : "");
    return 0;
}

static void rt_stats(void)
{
    hal_stats_t h;
    hal_get_stats(&h);
    printf("  ┌─ crypto paths ────────────────────────────────────\n");
    printf("  │  AES-GCM  on the FPGA: AXI-Lite enc %llu dec %llu, DMA enc %llu dec %llu\n",
           (unsigned long long)h.axi_enc, (unsigned long long)h.axi_dec, (unsigned long long)h.dma_enc, (unsigned long long)h.dma_dec);
    printf("  │           in software: %llu enc %llu dec (HW sessions: %llu, %llu of them accelerator busy in this process, "
           "%llu elsewhere); SW sessions %llu enc %llu dec\n",
           (unsigned long long)h.sw_fallback_enc, (unsigned long long)h.sw_fallback_dec,
           (unsigned long long)(h.sw_fallback_enc + h.sw_fallback_dec), (unsigned long long)h.hw_busy_fallbacks,
           (unsigned long long)h.xproc_busy_fallbacks, (unsigned long long)h.sw_enc, (unsigned long long)h.sw_dec);
#ifdef USE_KECCAK_HW
    hal_keccak_stats k;
    hal_keccak_get_stats(&k);
    printf("  │  SHA-3    on the FPGA: %lu calls (%lu bytes), %lu failed; in software %lu (%lu accelerator busy)\n",
           k.hw_calls, k.hw_bytes_in, k.hw_fail, k.sw_calls, k.hw_busy);
#endif
    if (fpga_personality_active()) {
        fpga_stats_t f;
        fpga_get_stats(&f);
        printf("  │  FPGA     %s%s, %d PQ handshake(s) pending; %lu switch(es) (last %.0f ms, max %.0f ms, %lu failed)\n",
               f.switching ? "switching" : fpga_design_name(f.current), f.manual ? " (manual)" : "",
               f.pq_pending, f.swaps, f.last_swap_ms, f.max_swap_ms, f.swap_failures);
        printf("  │           time loaded: AES-GCM %.1f s, Keccak %.1f s, none/switching %.1f s\n",
               f.ms_in[FPGA_AES] / 1000.0, f.ms_in[FPGA_KECCAK] / 1000.0, f.ms_in[FPGA_NONE] / 1000.0);
    }
    printf("  └───────────────────────────────────────────────────\n");
}

static uint32_t rt_secs(const char *v) { return (uint32_t)(atof(v) * 1000.0); }

static int router_main(int argc, char *argv[])
{
    const char *l2_spec = NULL, *servers = NULL;
    R.idle_init = IDLE_DEFAULT_INIT_MS;
    R.idle_min  = IDLE_DEFAULT_MIN_MS;
    R.idle_max  = IDLE_DEFAULT_MAX_MS;
    R.keepalive = IDLE_DEFAULT_KEEPALIVE_MS;
    R.qmax = 16;
    R.outmax = 256;
    R.qttl = 30000;
    R.probe_ms = 2000;
    R.dial_timeout_ms = 3000;
    int console = 0, have_cmd = 0, fpga_swap = 0;
    const char *fpga_loaded = NULL;
    fpga_policy_t fpol = { .dwell_ms = 2000, .grace_ms = 500, .wait_ms = 0 };

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if      (!strcmp(a, "--router"))  continue;
        else if (!strcmp(a, "--console")) console = 1;
        else if (!strcmp(a, "--standby")) R.standby = 1;
        else if (!strcmp(a, "--aes-hw"))   g_aes_hw = 1;
        else if (!strcmp(a, "--fpga-swap")) fpga_swap = 1;
        else if (!v) { fprintf(stderr, "option %s needs a value\n", a); return 2; }
        else if (!strcmp(a, "--l2"))              { l2_spec = v; i++; }
        else if (!strcmp(a, "--servers"))         { servers = v; i++; }
        else if (!strcmp(a, "--l2-stations-cmd")) { snprintf(R.stations_cmd, sizeof(R.stations_cmd), "%s", v); have_cmd = 1; i++; }
        else if (!strcmp(a, "--l2-peers")) {
            char buf[2048];
            snprintf(buf, sizeof(buf), "%s", v);
            for (char *t = strtok(buf, ","); t && R.nstatic < 64; t = strtok(NULL, ","))
                if (l2_parse_addr(t, &R.static_peers[R.nstatic]) == 0) R.nstatic++;
            i++;
        }
        else if (!strcmp(a, "--idle-init"))    { R.idle_init = rt_secs(v); i++; }
        else if (!strcmp(a, "--idle-min"))     { R.idle_min = rt_secs(v); i++; }
        else if (!strcmp(a, "--idle-max"))     { R.idle_max = rt_secs(v); i++; }
        else if (!strcmp(a, "--keepalive"))    { R.keepalive = rt_secs(v); i++; }
        else if (!strcmp(a, "--pq-ratio"))     { R.ratio_fixed = atof(v); i++; }
        else if (!strcmp(a, "--queue"))        { R.qmax = atoi(v); i++; }
        else if (!strcmp(a, "--outbox"))       { R.outmax = atoi(v) > 0 ? atoi(v) : 1; i++; }
        else if (!strcmp(a, "--fpga-loaded"))  { fpga_loaded = v; i++; }
        else if (!strcmp(a, "--fpga-cmd"))     { g_swap_cmd = v; i++; }
        else if (!strcmp(a, "--fpga-dwell"))   { fpol.dwell_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--fpga-grace"))   { fpol.grace_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--fpga-wait"))    { fpol.wait_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--queue-ttl"))    { R.qttl = rt_secs(v); i++; }
        else if (!strcmp(a, "--probe"))        { R.probe_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--dial-timeout")) { R.dial_timeout_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--device-mode")) {
            if      (!strcmp(v, "pq"))        R.device_mode = KEM_PQ;
            else if (!strcmp(v, "classical")) R.device_mode = KEM_CLASSICAL;
            else if (!strcmp(v, "risk"))      R.device_mode = -1;
            else { fprintf(stderr, "--device-mode pq | classical | risk\n"); return 2; }
            i++;
        }
        else { fprintf(stderr, "unknown router option %s\n", a); return 2; }
    }
    if (!l2_spec) {
        fprintf(stderr, "usage: gateway --router --l2 <iface | unix:OWN> [--servers FILE] [--console] [--standby]\n"
                        "         [--l2-stations-cmd CMD] [--l2-peers ADDR,...] [--idle-init S] [--idle-min S]\n"
                        "         [--idle-max S] [--keepalive S] [--pq-ratio R] [--queue N] [--queue-ttl S] [--outbox N]\n"
                        "         [--probe S] [--dial-timeout S] [--device-mode pq|classical|risk]\n"
                        "         [--aes-hw] [--fpga-swap] [--fpga-loaded aes|keccak] [--fpga-cmd PATH]\n"
                        "         [--fpga-dwell S] [--fpga-grace S] [--fpga-wait S]\n");
        return 2;
    }
    if (!have_cmd && strncmp(l2_spec, "unix:", 5) != 0)
        snprintf(R.stations_cmd, sizeof(R.stations_cmd), "iw dev %s station dump 2>/dev/null", l2_spec);
    if (servers && rt_load_servers(servers) < 0) return 1;
    if (R.idle_min > R.idle_max) R.idle_min = R.idle_max;

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY  –  router                 ║\n");
    printf("╚══════════════════════════════════════╝\n");
    signal(SIGPIPE, SIG_IGN);
    if (gw_load_all_identities() < 0) return 1;
    trust_set_trace(stdout);
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);

    const char *risk_config_path = getenv("PQ_RISK_CONFIG");
    if (!risk_config_path || !risk_config_path[0]) risk_config_path = "risk_engine/config/risk_config.json";
    if (risk_engine_init(risk_config_path) != 0) { log_err("risk_engine_init failed"); return 1; }
    risk_mode_t modes[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
    risk_set_available_modes(modes, 2);
    g_router_mode = 1;
    risk_register_rekey_callback(on_risk_rekey);
    if (risk_engine_start() != 0) { log_err("risk_engine_start failed"); return 1; }
    if ((g_aes_hw || fpga_swap) && rt_fpga_setup(fpga_swap, fpga_loaded, &fpol) < 0) return 1;

    if (R.ratio_fixed <= 0) {
        double cls = rt_bench_ms(SIG_CLASSICAL), pq = rt_bench_ms(SIG_PQ);
        R.bench_ratio = idle_cost_ratio(cls, pq);
        RLOG("handshake crypto on this machine: classical %.3f ms, PQ %.3f ms -> PQ idle timeout = %.2f x classical "
             "(replaced by measured handshake times once both kinds have run)", cls, pq, R.bench_ratio);
    } else {
        RLOG("PQ idle timeout = %.2f x classical (--pq-ratio)", R.ratio_fixed);
    }
    RLOG("idle timeout: start %.1f s, floor %.1f s, cap %.1f s; keep-alive every %.1f s; queue %d x %.0f s",
         R.idle_init / 1000.0, R.idle_min / 1000.0, R.idle_max / 1000.0, R.keepalive / 1000.0, R.qmax, R.qttl / 1000.0);
    RLOG("device hops: %s", R.device_mode < 0 ? "chosen per device by the risk engine"
                            : R.device_mode == KEM_PQ ? "PQ required (--device-mode pq)" : "classical (--device-mode classical)");
    for (int i = 0; i < R.nsrv; i++)
        RLOG("server %s at %s:%d (connections opened when first needed%s)", R.srv[i].name, R.srv[i].host,
             R.srv[i].port, R.standby ? "; PQ kept open: --standby" : "");

    R.link = l2_open(l2_spec);
    if (!R.link) return 1;
    rt_spawn(rt_accept_thread, NULL);
    RLOG("listening for devices on %s", l2_spec);

    int console_open = console;
    for (;;) {
        struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
        int pr = poll(&p, console_open ? 1 : 0, 200);
        if (pr > 0 && (p.revents & (POLLIN | POLLHUP))) {
            char line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line) - 1);
            if (n <= 0) console_open = 0;
            else {
                line[n] = '\0';
                for (char *t = strtok(line, "\n"); t; t = strtok(NULL, "\n")) {
                    size_t k = strlen(t);
                    while (k && (t[k - 1] == '\r' || t[k - 1] == ' ')) t[--k] = '\0';
                    if (k) rt_console_line(t);
                }
            }
        }
        l2_addr_t dial[64];
        int want_scan = 0;
        int nd = rt_tick(dial, 64, &want_scan);
        for (int i = 0; i < nd; i++) rt_dial(&dial[i]);
        if (want_scan) rt_scan();
    }
    return 0;
}

/*
 * Usage:
 *   gateway <server_ip> [port] [device_session_type] [server_session_type]   (dial the server — default)
 *   gateway --listen <port> [device_session_type] [server_session_type]      (wait for the server to dial us)
 * Options (anywhere on the line):
 *   --listen PORT   accept the TCP connection instead of dialing it
 *   --reconnect     after a dropped / failed session, wait and connect (or accept) again
 *   --console       send each line typed on stdin to the server as an encrypted record
 */
int main(int argc, char *argv[]) {
    const char *host = DEFAULT_HOST;
    int         port = DEFAULT_PORT;
    int         listen_port = 0;      /* >0: accept instead of dial */
    const char *l2_spec = NULL;       /* --l2: accept the peer over layer 2 (raw frames), no TCP */
    l2_link_t  *l2 = NULL;
    int         reconnect   = 0;
    int         risk_running = 0;
    int         rc = 0;
    /* Phase 4 demo: session types declared locally via argv (no wire field
     * carries these yet — see risk_evaluate_ex2()'s doc comment). Both are
     * optional; omitting them reproduces the pre-Phase-4 fixed behavior
     * exactly. */
    const char *device_session_type = NULL;
    const char *server_session_type = NULL;
#ifdef USE_KECCAK_HW
    /* route liboqs SHA-3/SHAKE (ML-KEM, ML-DSA) through the FPGA; must precede any OQS_* call */
    oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
#endif
    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay live when redirected to a file / pipe */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--router")) return router_main(argc, argv);

    /* Pull the options out; what is left is the positional list. */
    const char *pos[8];
    int npos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--listen") && i + 1 < argc) listen_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--l2") && i + 1 < argc) { l2_spec = argv[++i]; g_peer_cn = TRUST_ROLE_DEVICE; }
        else if (!strcmp(argv[i], "--reconnect"))          reconnect = 1;
        else if (!strcmp(argv[i], "--console"))            g_console = 1;
#ifdef RISK_V2
        else if (!strcmp(argv[i], "--risk-v2-policy") && i + 1 < argc)      g_rv2_policy = argv[++i];
        else if (!strcmp(argv[i], "--risk-v2-registry") && i + 1 < argc)    g_rv2_registry = argv[++i];
        else if (!strcmp(argv[i], "--risk-v2-manifest") && i + 1 < argc)    g_rv2_manifest = argv[++i];
        else if (!strcmp(argv[i], "--risk-v2-issuer-pk") && i + 1 < argc)   g_rv2_issuer_pk = argv[++i];
        else if (!strcmp(argv[i], "--risk-v2-cert-serial") && i + 1 < argc) g_rv2_cert_serial = argv[++i];
#endif
        else if (npos < 8)                                 pos[npos++] = argv[i];
    }
    int p = 0;
    if (!listen_port && !l2_spec) {
        if (p < npos) host = pos[p++];
        if (p < npos) port = atoi(pos[p++]);
    }
    if (p < npos && pos[p][0]) device_session_type = pos[p];
    p++;
    if (p < npos && pos[p][0]) server_session_type = pos[p];

    signal(SIGUSR1,    handle_sigusr1);
    signal(SIGUSR2,    handle_sigusr2);
    signal(SIGRTMIN,   handle_sigrtmin);
    signal(SIGRTMIN+1, handle_sigrtmin1);
    signal(SIGPIPE,    SIG_IGN);   /* a dead peer must surface as EPIPE, not kill us (reconnect) */

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY  –  %-22s ║\n", l2_spec ? "layer 2 (accepts)" : listen_port ? "TCP server (accepts)" : "TCP client (dials)");
    printf("╚══════════════════════════════════════╝\n");

    /* Load the Gateway's secret keys BEFORE connecting, so a missing or
     * mismatched identity fails fast instead of after the TCP connect. */
    if (gw_load_all_identities() < 0) return 1;
    trust_set_trace(stdout);   /* from here on, narrate every certificate check in the handshake log */
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);   /* skip the full key / PEM dumps (PQ certs are ~5.4 KB) */

    int listen_fd = -1;
    if (l2_spec) {
        l2 = l2_open(l2_spec);
        if (!l2) return 1;
        printf("  Waiting for a peer on layer 2 (%s) ...\n", l2_spec);
    } else if (listen_port) {
        listen_fd = conn_listen(listen_port);
        if (listen_fd < 0) return 1;
        printf("  Listening on port %d ...\n", listen_port);
    }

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

    unsigned backoff_s = 1;
    for (;;) {
        int  conn_fd;
        char peer_ip[INET_ADDRSTRLEN];

        if (l2) {
            conn_fd = l2_accept(l2, -1);
            snprintf(peer_ip, sizeof(peer_ip), "l2");
            if (conn_fd >= 0) printf("  Layer-2 peer connected\n\n");
        } else if (listen_port) {
            unsigned peer_port = 0;
            conn_fd = conn_accept(listen_fd, peer_ip, &peer_port);
            if (conn_fd >= 0) printf("  Connection from %s:%u\n\n", peer_ip, peer_port);
        } else {
            printf("  Connecting to %s:%d ...\n", host, port);
            conn_fd = conn_dial(host, port);
            if (conn_fd >= 0) printf("  Connected ✓\n\n");
            snprintf(peer_ip, sizeof(peer_ip), "%s", host);
        }

        int handshook = 0;
        if (conn_fd < 0) rc = 1;
        else             rc = run_session(conn_fd, peer_ip, device_session_type,
                                          server_session_type, &handshook);

        if (!reconnect) break;
        if (handshook) backoff_s = 1;
        printf("  [GW] Reconnecting in %u s ...\n", backoff_s);
        sleep(backoff_s);
        if (backoff_s < 30) backoff_s *= 2;
    }

cleanup:
    if (risk_running) risk_engine_stop();
    if (listen_fd >= 0) close(listen_fd);
    if (l2) l2_close(l2);
    sodium_memzero(g_identity, sizeof(g_identity));
    return rc;
}
