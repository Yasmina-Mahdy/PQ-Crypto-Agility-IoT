/*
 * gateway.c — Gateway / Local-CA node
 *
 * Implements the Gateway side of the Gateway ↔ Server handshake.
 * The Gateway is the ONLY node that calls into ca.h — it is the Local
 * Certificate Authority, and it issues a cert for the Server from a CSR the
 * Server submits. The Server itself has zero ca.h/X.509 dependency; see
 * server.c's header comment and ca/include/ca.h.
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
 *  Step 10  : [Server → GW]  CSR (Server's raw public key, not a self-issued cert)
 *  Step 12a : [GW → Server]  CA root cert (self-signed X.509, built once at startup)
 *  Step 12b : [GW → Server]  Signed Certificate  (issued by Local CA, for the Server's CSR)
 *  Step 13  : [Server]       Verify the CA root cert's self-signature — a small hand-rolled
 *                            DER reader (not ca.h) pulls out the TBS bytes + signature, then
 *                            crypto_api verify() checks it against a pre-provisioned CA
 *                            public key. No ca.h/X.509 library on the Server side at all.
 *  Step 14  : [Server → GW]  Finished with HMAC proof
 *  Step 15  : [GW → Server]  Finished with HMAC proof
 *  Loop     :                Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                Risk escalation → rekey
 *
 * Build:
 *   gcc -Wall -Wextra -o gateway gateway.c -I. -I./session-management -I./ca/include -I./risk_engine/include -I./Crypto/include -Iextern/liboqs/build/include
 *
 * Usage:
 *   ./gateway <server_ip> [port]
 *   e.g.  ./gateway 34.201.xx.xx 9000        (AWS server)
 *         ./gateway 127.0.0.1 9000           (same-machine testing)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#ifndef _BSD_SOURCE
#  define _BSD_SOURCE
#endif
#include <sodium.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "Crypto/include/crypto_api.h"
#include "ca/include/ca.h"
#include "session-management/net_utils.h"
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

    /* Session creation timestamp (UTC epoch seconds) */
    time_t          session_created;

    /* Trust boundary: 0 = IoT boundary, 1 = Cloud boundary */
    BoundaryID      trust_boundary;

    /* Risk engine session tracking */
    char            device_id[64];
    char            device_ip[INET_ADDRSTRLEN];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /* Public key extracted from the Server's CSR in step 10 (see
     * gw_persistent_identity_t / g_identity[] below for the Gateway's own
     * long-lived CA + identity keys, which are process-lifetime, not
     * per-connection). */
    uint8_t         peer_pk[CA_PEER_PK_MAX];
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
 * Persistent (process-lifetime) Local CA + Gateway identity
 *
 * One pair per sig_mode, set up once in main() before any connection.
 * raw_pk/raw_sk (persisted to disk, load-or-generate) ARE the CA's actual
 * key material — ca_id is reconstructed from them via ca_import_identity()
 * every startup, rather than freshly generated, precisely so the CA has a
 * stable, provable identity across restarts: the Server pre-provisions
 * raw_pk as its out-of-band trust anchor (see server.c) and verifies a
 * self-signed root cert built from this same ca_id (root_cert_der below),
 * so a regenerated-per-run CA would make that trust anchor go stale on
 * every Gateway restart.
 * ══════════════════════════════════════════════════════════════════════ */
static void log_err(const char *msg); /* defined below, in Logging helpers */

typedef struct {
    ca_identity_t *ca_id;                     /* CA identity, imported from raw_pk/raw_sk (ca.h) */
    uint8_t        raw_pk[STUB_SIG_PK_SIZE];  /* the CA's raw public key (== ca_id's) */
    uint8_t        raw_sk[STUB_SIG_SK_SIZE];  /* ...and its raw secret key */
    size_t         raw_pk_len;
    size_t         raw_sk_len;
    uint8_t        root_cert_der[MAX_CERT_DER_SIZE]; /* self-signed root cert, built once */
    size_t         root_cert_der_len;
} gw_persistent_identity_t;

/* Indexed by sig_mode_t (SIG_CLASSICAL=0, SIG_PQ=1). */
static gw_persistent_identity_t g_identity[2];

#define GW_IDENTITY_FILE_CLASSICAL "gw_identity_classical.key"
#define GW_IDENTITY_FILE_PQ        "gw_identity_pq.key"
#define GW_PUBKEY_FILE_CLASSICAL   "gateway_pubkey_classical.pub"
#define GW_PUBKEY_FILE_PQ          "gateway_pubkey_pq.pub"

static size_t sig_mode_pk_len(sig_mode_t m) { return (m == SIG_PQ) ? DILITHIUM_PK_SIZE : 32; }
static size_t sig_mode_sk_len(sig_mode_t m) { return (m == SIG_PQ) ? DILITHIUM_SK_SIZE : 64; }

static int load_file(const char *path, uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}

static int save_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(buf, 1, len, f);
    fclose(f);
    return 0;
}

/* Loads the persistent identity for `mode` from disk if present, else
 * generates a fresh one via sig_keygen() (crypto_api.c — liboqs/libsodium,
 * no ca.h) and saves it, plus a separate public-key-only file the Server
 * reads at its own startup as its out-of-band trust anchor. The raw keypair
 * is then imported into a full ca_identity_t (ca_import_identity()) — this
 * IS the CA's identity now, reconstructed identically every run rather than
 * freshly generated — and used to build a self-signed root cert once,
 * cached in root_cert_der for every connection/rekey to send as-is. */
static int gw_setup_persistent_identity(sig_mode_t mode, const char *key_path, const char *pub_path) {
    gw_persistent_identity_t *id = &g_identity[mode];
    size_t pk_len = sig_mode_pk_len(mode), sk_len = sig_mode_sk_len(mode);
    id->raw_pk_len = pk_len;
    id->raw_sk_len = sk_len;

    uint8_t combined[STUB_SIG_PK_SIZE + STUB_SIG_SK_SIZE];
    if (load_file(key_path, combined, pk_len + sk_len) == 0) {
        memcpy(id->raw_pk, combined, pk_len);
        memcpy(id->raw_sk, combined + pk_len, sk_len);
        printf("  [GW]  Loaded persistent %s identity from %s\n",
               mode == SIG_PQ ? "ML-DSA-65" : "Ed25519", key_path);
    } else {
        session_ctx_t tmp_ctx;
        memset(&tmp_ctx, 0, sizeof(tmp_ctx));
        tmp_ctx.sig_mode = mode;
        if (sig_keygen(&tmp_ctx, id->raw_pk, id->raw_sk) != CRYPTO_OK) {
            log_err("sig_keygen failed for persistent gateway identity");
            return -1;
        }
        memcpy(combined, id->raw_pk, pk_len);
        memcpy(combined + pk_len, id->raw_sk, sk_len);
        save_file(key_path, combined, pk_len + sk_len);
        save_file(pub_path, id->raw_pk, pk_len);
        printf("  [GW]  Generated new persistent %s identity → %s / %s\n",
               mode == SIG_PQ ? "ML-DSA-65" : "Ed25519", key_path, pub_path);
    }

    session_ctx_t ca_ctx;
    memset(&ca_ctx, 0, sizeof(ca_ctx));
    ca_ctx.sig_mode = mode;
    if (ca_import_identity(&ca_ctx, mode, id->raw_pk, pk_len, id->raw_sk, sk_len, &id->ca_id) != CRYPTO_OK) {
        log_err("ca_import_identity failed for Local CA");
        return -1;
    }

    /* Self-signed root cert (issuer == subject == the CA itself), built once
     * and reused for every connection/rekey under this mode. */
    if (ca_issue_cert(&ca_ctx, id->ca_id, ca_identity_pkey(id->ca_id),
                      CA_CN_LOCAL_CA, CA_CN_LOCAL_CA,
                      id->root_cert_der, sizeof(id->root_cert_der),
                      &id->root_cert_der_len) != CRYPTO_OK) {
        log_err("ca_issue_cert failed for CA's self-signed root");
        ca_free_identity(id->ca_id); id->ca_id = NULL;
        return -1;
    }
    printf("  [GW]  Local CA root cert ready (%zu bytes DER)\n", id->root_cert_der_len);
    return 0;
}

static int gw_setup_all_persistent_identities(void) {
    if (gw_setup_persistent_identity(SIG_CLASSICAL, GW_IDENTITY_FILE_CLASSICAL, GW_PUBKEY_FILE_CLASSICAL) < 0)
        return -1;
    if (gw_setup_persistent_identity(SIG_PQ, GW_IDENTITY_FILE_PQ, GW_PUBKEY_FILE_PQ) < 0)
        return -1;
    return 0;
}

static void gw_free_all_persistent_identities(void) {
    ca_free_identity(g_identity[SIG_CLASSICAL].ca_id);
    ca_free_identity(g_identity[SIG_PQ].ca_id);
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
    printf("  │  Session age : %5.1f  (w=0.25)\n", d->component_session_age);
    printf("  │  Anomaly     : %5.1f  (w=0.40)\n", d->component_anomaly);
    printf("  │  TX pattern  : %5.1f  (w=0.35)\n", d->component_tx_pattern);
    printf("  │  Boundary wt : %5.2f\n",           d->boundary_weight_applied);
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

    int recommended_kem = risk_evaluate(
        g->sess.session_id,
        (int)g->trust_boundary,
        g->session_created,
        g->device_ip
    );

    g->kem_mode = (wire_kem_mode_t)recommended_kem;
    g->sig_mode = (wire_sig_mode_t)recommended_kem;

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
    if (kdf_derive(&g->sess, g->shared_secret, STUB_SHARED_SIZE,
                   g->nonce_gw, g->nonce_peer, PARTY_GATEWAY) != CRYPTO_OK) {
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

/*
 * step10-12: CSR flow. The Local CA + Gateway identity are process-lifetime
 * (see g_identity[], set up once in main()) — nothing to regenerate here on
 * mode lock or rekey; g->sig_mode just selects which of the two persistent
 * identities (Classical / PQ) is active for this connection.
 */

static int step10_recv_csr(gw_ctx_t *g, msg_csr_t *csr) {
    log_step(10, "Receive CSR  [Server → Gateway]");
    if (!csr) return -1;
    size_t len = 0;
    if (recv_expect(g, MSG_CSR, csr, sizeof(*csr), &len) < 0) return -1;
    if (len != sizeof(*csr) || csr->pubkey_len > sizeof(csr->pubkey)) {
        log_err("Malformed CSR message");
        return -1;
    }
    printf("    subject CN : %s\n", csr->subject_cn);
    printf("    pubkey len : %u bytes\n", csr->pubkey_len);
    hex_dump("Server CSR pubkey", csr->pubkey, csr->pubkey_len);
    transcript_update(g, MSG_CSR, csr, sizeof(*csr));

    /* No separate verification step: the Gateway is about to certify
     * whatever key the Server submitted — there's no prior identity to
     * check this against yet. Proof-of-possession is a separate, still-open
     * item (see ca.h's doc comment / CHANGES_PLAN.md step 5d), unchanged
     * from before this refactor. */
    memcpy(g->peer_pk, csr->pubkey, csr->pubkey_len);
    g->peer_pk_len = csr->pubkey_len;
    return 0;
}

static int step12a_send_ca_root_cert(gw_ctx_t *g) {
    log_step(12, "Send CA root cert  [Gateway → Server]  (self-signed X.509)");
    gw_persistent_identity_t *id = &g_identity[g->sig_mode];

    msg_signed_certificate_t msg;
    memcpy(msg.cert_der, id->root_cert_der, id->root_cert_der_len);
    msg.cert_len = (uint32_t)id->root_cert_der_len;

    if (net_send_cert(g->conn_fd, MSG_CA_ROOT_CERT, &msg) < 0) return -1;
    printf("    issuer     : CN=%s\n", CA_CN_LOCAL_CA);
    printf("    subject    : CN=%s\n", CA_CN_LOCAL_CA);
    printf("    DER length : %zu bytes\n", id->root_cert_der_len);
    log_info("CA root cert sent (built once at startup, cached)");
    transcript_update(g, MSG_CA_ROOT_CERT, &msg, cert_msg_wire_size(&msg));
    return 0;
}

static int step12b_send_csr_response(gw_ctx_t *g, const msg_csr_t *csr) {
    log_step(12, "Send CSR response (issued cert)  [Gateway → Server]");
    gw_persistent_identity_t *id = &g_identity[g->sig_mode];

    msg_signed_certificate_t msg;
    size_t der_len = 0;
    if (ca_import_and_issue_cert(&g->sess, id->ca_id, (sig_mode_t)g->sig_mode,
                                 csr->pubkey, csr->pubkey_len,
                                 CA_CN_LOCAL_CA, csr->subject_cn,
                                 msg.cert_der, sizeof(msg.cert_der), &der_len) != CRYPTO_OK) {
        log_err("ca_import_and_issue_cert failed");
        return -1;
    }
    msg.cert_len = (uint32_t)der_len;

    if (net_send_cert(g->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    printf("    issuer     : CN=%s\n", CA_CN_LOCAL_CA);
    printf("    subject    : CN=%s\n", csr->subject_cn);
    printf("    DER length : %zu bytes\n", der_len);
    hex_dump("Server certificate (DER, issued by Gateway)", msg.cert_der, der_len);
    log_info("Certificate issued by Local CA for Server's CSR");
    transcript_update(g, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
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

    /* sig_mode may have flipped classical↔PQ — g_identity[g->sig_mode] below
     * just selects the already-persistent identity pair for the new mode. */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    {
        msg_csr_t csr;
        if (step10_recv_csr(g, &csr)         < 0) return -1;
        if (step12a_send_ca_root_cert(g)         < 0) return -1;
        if (step12b_send_csr_response(g, &csr) < 0) return -1;
    }

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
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

    /* sig_mode may have flipped classical↔PQ — g_identity[g->sig_mode] below
     * just selects the already-persistent identity pair for the new mode. */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    {
        msg_csr_t csr;
        if (step10_recv_csr(g, &csr)         < 0) return -1;
        if (step12a_send_ca_root_cert(g)         < 0) return -1;
        if (step12b_send_csr_response(g, &csr) < 0) return -1;
    }

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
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
            msg_len = (size_t)snprintf(msg, 64,
                          "Gateway sensor data — round %d", round);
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

        /* Normal: 1 round/2s = 1 pps baseline. Fast mode: 50 rounds/s = 50 pps anomaly */
        if (g_fast_mode) usleep(20000);
        else sleep(2);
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
    {
        RiskDecision rscore;
        if (risk_get_session_score(g->sess.session_id, &rscore) == 0)
            log_risk_score(&rscore);
    }
    if (step3_send_server_hello(g)  < 0) return -1;
    if (step4_recv_confirm_mode(g)  < 0) return -1;

    /* Mode is locked now — g_identity[g->sig_mode] selects the persistent
     * Local CA + Gateway identity pair for the agreed signature algorithm
     * (both are already generated/loaded once in main(), not here). */
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    {
        msg_csr_t csr;
        if (step10_recv_csr(g, &csr)         < 0) return -1;
        if (step12a_send_ca_root_cert(g)         < 0) return -1;
        if (step12b_send_csr_response(g, &csr) < 0) return -1;
    }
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
    int         ca_running   = 0;
    int         rc = 0;
    if (argc > 1) host = argv[1];
    if (argc > 2) port = atoi(argv[2]);
    signal(SIGUSR1,    handle_sigusr1);
    signal(SIGUSR2,    handle_sigusr2);
    signal(SIGRTMIN,   handle_sigrtmin);
    signal(SIGRTMIN+1, handle_sigrtmin1);

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY (Local CA)  –  TCP client  ║\n");
    printf("╚══════════════════════════════════════╝\n");

    /* Set up (load from disk, or generate + write out) the Gateway's
     * persistent identity BEFORE attempting to connect — the Server reads
     * GW_PUBKEY_FILE_CLASSICAL/PQ at its own startup as pre-provisioned
     * trust anchors, so those files must exist independent of whether a
     * Server happens to be reachable yet. Doing this after connect() would
     * deadlock a from-scratch setup: the Server can't start listening
     * without these files, and the Gateway can't get past connect() without
     * a listening Server. */
    if (ca_global_init() != CRYPTO_OK) {
        log_err("ca_global_init failed"); return 1;
    }
    if (gw_setup_all_persistent_identities() < 0) {
        log_err("gw_setup_all_persistent_identities failed");
        ca_global_cleanup();
        return 1;
    }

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

    ca_running = 1; /* ca_global_init() already succeeded above, before connect() */

    if (risk_engine_init("risk_engine/config/risk_config.json") != 0) {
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
    gw_free_all_persistent_identities();
    if (ca_running) ca_global_cleanup();
    session_destroy(&g.sess);
    close(conn_fd);
    printf("\n  [GW] Session ended.\n");
    return rc;
}