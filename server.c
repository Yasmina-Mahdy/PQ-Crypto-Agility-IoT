/*
 * server.c — Remote Server node
 *
 * Implements the Server side of the Gateway <-> Server handshake.
 * The Server drives steps 1, 4, 6, 8, 10, 13, 14 of the sequence diagram.
 *
 * The Server has NO ca.h/X.509 library dependency at all. Trust is fixed at
 * build time (trust/include/trust_anchor.h): the CA's PUBLIC key and the
 * Server's OWN CA-issued certificate are compiled in (written by
 * `ca_tool embed --node server`, after a human approved the Server's request
 * on the CA machine — see ca/tools/ca_tool.c). The Server's secret key is a
 * 0600 file, generated on this machine, never baked in and never sent to the
 * CA. There is no runtime CSR and no CA root cert on the wire.
 *
 * At handshake time the Server sends its baked cert, and checks the
 * Gateway's cert with a small hand-rolled DER reader (trust/src/der_min.c —
 * not a real ASN.1 library) plus one crypto_api verify() call against the
 * baked CA public key. Each side then proves possession of its cert's key
 * with MSG_CERT_VERIFY (a signature over the handshake transcript).
 *
 * Connection setup: the Server is the TCP LISTENER — it has a routable
 * public IP (e.g. a cloud VM) and waits for the Gateway to dial in. The
 * Gateway is the one that initiates, since it typically sits behind
 * NAT/CGNAT (home, campus, mobile, or eventually an embedded board) with no
 * way to be reached inbound. Only the TCP connect/accept roles are swapped
 * from what the "Server initiates" naming below might suggest — the
 * PROTOCOL roles (who sends which message) are unaffected: the Server still
 * sends GatewayHello first, same as always.
 *
 * Sequence diagram reference:
 *
 *  Step  1  : [Server → GW]     GatewayHello         (server proposes modes)
 *  Step  2  : [GW internal]     Evaluate identity & risk
 *  Step  3  : [GW → Server]     ServerHello
 *  Step  4  : [Server → GW]     Confirm mode selection
 *  Step  5  : [GW → Server]     Acknowledge mode locked
 *  Step  6  : [Server → GW]     Key exchange  (server sends its PK)
 *  Step  7  : [GW → Server]     Key exchange  (gateway PK + ciphertext)
 *  Step  8  : [Server internal] Derive session keys via HKDF
 *  Step  9  : [GW internal]     Derive session keys via HKDF
 *  Step 10  : [Server → GW]     Certificate (Server's own baked-in, CA-issued cert)
 *  Step 12  : [GW → Server]     Certificate (Gateway's own baked-in, CA-issued cert)
 *  Step 13  : [Server internal] Verify Gateway cert against the baked-in CA public key
 *                                (DER reader + crypto_api verify(), no ca.h/X.509 library)
 *  Step 13b : [Server → GW]     CertVerify (signature over the transcript: Server holds its key)
 *  Step 13c : [GW → Server]     CertVerify (same, from the Gateway)
 *  Step 14  : [Server → GW]     Finished with HMAC proof
 *  Step 15  : [GW → Server]     Finished with HMAC proof
 *  Loop     :                   Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                   Risk escalation → rekey
 *
 * Build: `make server` (needs the generated trust headers — see README).
 *
 * Usage:
 *   ./server [port]
 *   e.g.  ./server 9000
 * Reads its secret key from $PQ_PKI_DIR (default ./pki)/server_identity_*.key.
 *
 * Run this first — the Gateway connects to whatever public address this
 * process ends up listening on (e.g. an EC2 instance's public IP).
 */

/* Must precede every include: getaddrinfo()/usleep() are hidden under -std=c11
 * otherwise (the enrollment transport in enroll_net_posix.h needs them). */
#ifndef _DEFAULT_SOURCE
#  define _DEFAULT_SOURCE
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

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "Crypto/include/crypto_api.h"
#ifdef USE_KECCAK_HW
#include "hal_keccak/oqs_sha3_hw.h"
#endif
#include "session-management/net_utils.h"
#include "session-management/data_channel.h"
#include "session-management/conn_utils.h"
#include "session-management/l2_link.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/cert_verify.h"
#ifdef RISK_V2
#include "risk_v2/include/rv2_wire.h"
#endif
#ifdef TRUST_NODE_CERT_STORE
#  include "client_console.h"
#  include "trust/port/posix/enroll_net_posix.h"
#endif

/* ── Stub helpers ────────────────────────────────────────────────────── */
static int stub_supports_pq(void) {
    return (STUB_PK_SIZE     >= KYBER768_PK_SIZE)  &&
           (STUB_CT_SIZE     >= KYBER768_CT_SIZE)  &&
           (STUB_SIG_PK_SIZE >= DILITHIUM_PK_SIZE) &&
           (STUB_SIG_SK_SIZE >= DILITHIUM_SK_SIZE);
}

/* ── Configuration ───────────────────────────────────────────────────── */
#define DEFAULT_PORT  9000
#define BACKLOG       1
#define MAX_PAYLOAD   1500

static int g_console = 0;   /* --console: send stdin lines as records */
#ifdef RISK_V2
static const char *g_rv2_types[4];   /* --open-stream <type>, up to 4 */
static int         g_rv2_ntypes = 0;
static int         g_rv2_device = 0;  /* --l2: this peer plays the device */
#endif

/* ── Internal state machine ──────────────────────────────────────────── */
typedef enum {
    SRV_STATE_SEND_GATEWAY_HELLO,
    SRV_STATE_WAIT_SERVER_HELLO,
    SRV_STATE_SEND_CONFIRM_MODE,
    SRV_STATE_WAIT_ACK_MODE,
    SRV_STATE_SEND_KEY_EXCHANGE,
    SRV_STATE_WAIT_KEY_EXCHANGE,
    SRV_STATE_DERIVE_KEYS,
    SRV_STATE_SEND_CERT,
    SRV_STATE_WAIT_CERT,
    SRV_STATE_SEND_FINISHED,
    SRV_STATE_WAIT_FINISHED,
    SRV_STATE_SESSION_ACTIVE,
    SRV_STATE_REKEY,
    SRV_STATE_DONE,
    SRV_STATE_ERROR,
} srv_state_t;

/* ── Server context ──────────────────────────────────────────────────── */
typedef struct {
    session_ctx_t   sess;

    /* Local ephemeral KEM keys */
    uint8_t         local_pk[STUB_PK_SIZE];

    /* Gateway's kem_ct as received (bound into the KDF) */
    uint8_t         gw_kem_ct[STUB_CT_SIZE];
    uint8_t         local_sk[STUB_SK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /*
     * The Server's own long-term identity, one keypair per sig_mode (indexed
     * by sig_mode_t). The secret halves come from the 0600 key files loaded at
     * startup (trust_load_node_identity), and each public half is checked to
     * be exactly the key bound by the baked-in cert of that mode. Static for
     * the process lifetime: the baked cert cannot change, so neither can the key.
     */
    uint8_t         id_pk[2][STUB_SIG_PK_SIZE];
    uint8_t         id_sk[2][STUB_SIG_SK_SIZE];

    /* Public key extracted from the Gateway's cert once it verified against
     * the baked-in CA public key (step 13). Used to check its CertVerify. */
    uint8_t         peer_pk[STUB_SIG_PK_SIZE];
    size_t          peer_pk_len;

    /* Session ID (assigned by gateway in step 3) */
    uint8_t         session_id[STUB_SESSION_ID_SIZE];

    char            device_ip[INET_ADDRSTRLEN];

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
    srv_state_t     state;
#ifdef RISK_V2
    rv2_wire_peer   rv2p;               /* which of our streams the gateway accepted */
    int             rv2_on, rv2_ctl;    /* stream layer active; last record was a control message */
    uint32_t        rv2_cur;            /* stream the last data record arrived on */
#endif
} srv_ctx_t;

/* ── Logging helpers ─────────────────────────────────────────────────── */
static void log_step(int step, const char *desc) {
    printf("\n══════════════════════════════════════\n");
    printf("  SERVER   Step %-3d : %s\n", step, desc);
    printf("══════════════════════════════════════\n");
}
static void log_info(const char *msg) { printf("  [SRV]  %s\n", msg); }
static void log_err(const char *msg)  { fprintf(stderr, "  [SRV ERROR]  %s\n", msg); }

/* ── Handshake transcript helpers ───────────────────────────────────── */
static void transcript_init(srv_ctx_t *s) {
    crypto_hash_sha256_init(&s->transcript);
    s->transcript_initialized = 1;
}

static void transcript_update(srv_ctx_t *s, msg_type_t type, const void *payload, size_t len) {
    if (!s->transcript_initialized) {
        transcript_init(s);
    }
    uint8_t t = (uint8_t)type;
    uint8_t len_le[4] = {
        (uint8_t)(len & 0xFF),
        (uint8_t)((len >> 8) & 0xFF),
        (uint8_t)((len >> 16) & 0xFF),
        (uint8_t)((len >> 24) & 0xFF)
    };
    crypto_hash_sha256_update(&s->transcript, &t, sizeof(t));
    crypto_hash_sha256_update(&s->transcript, len_le, sizeof(len_le));
    crypto_hash_sha256_update(&s->transcript, (const unsigned char *)payload, len);
}

static void transcript_hash(srv_ctx_t *s, uint8_t out[crypto_hash_sha256_BYTES]) {
    crypto_hash_sha256_state st = s->transcript;
    crypto_hash_sha256_final(&st, out);
}

static void log_transcript(srv_ctx_t *s, const char *when) {
    uint8_t h[crypto_hash_sha256_BYTES];
    char hex[2 * crypto_hash_sha256_BYTES + 1];
    transcript_hash(s, h);
    trust_hex(h, sizeof(h), hex);
    printf("    transcript SHA-256 (%s): %s\n", when, hex);
}

/* ── Recv helper with type check ─────────────────────────────────────── */
static int recv_expect(srv_ctx_t *s, msg_type_t expected,
                        void *buf, size_t buf_size, size_t *len_out)
{
    msg_type_t got;
    size_t     len;
    if (net_recv_frame(s->conn_fd, &got, buf, buf_size, &len) < 0) return -1;
    if (got != expected) {
        fprintf(stderr, "  [SRV] Expected msg 0x%02X, got 0x%02X\n",
                (unsigned)expected, (unsigned)got);
        return -1;
    }
    if (len_out) *len_out = len;
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Handshake steps
 * ════════════════════════════════════════════════════════════════════════ */

static int step1_send_gateway_hello(srv_ctx_t *s) {
    log_step(1, "Send GatewayHello  [Server → Gateway]");
    /* Advertise both Classical and PQ — the risk engine on the gateway side
     * selects the active mode; the server accepts whichever is proposed. */
    uint8_t kem_cap = WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ;
    uint8_t sig_cap = WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ;

    /* Server's initial preferred mode (overridden by gateway's step-3 proposal). */
    s->kem_mode = KEM_CLASSICAL;
    s->sig_mode = SIG_CLASSICAL;

    msg_gateway_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version       = PROTO_VERSION;
    hello.supported_kem = kem_cap;
    hello.supported_sig = sig_cap;
    /* generate server's (peer) handshake nonce and include it */
    if (generate_nonce(s->nonce_peer) != CRYPTO_OK) return -1;
    memcpy(hello.nonce, s->nonce_peer, NONCE_SIZE);
    log_info("Server nonce generated");
    hex_dump("Server nonce", s->nonce_peer, NONCE_SIZE);
    fflush(stdout);

    if (NET_SEND(s->conn_fd, MSG_GATEWAY_HELLO, &hello) < 0) return -1;
    log_info("GatewayHello (supported algorithms) sent");
    printf("    version        : %u\n", hello.version);
    printf("    supported KEM  :%s%s\n",
           (kem_cap & WIRE_KEM_CAP_CLASSICAL) ? "  Classical (X25519)" : "",
           (kem_cap & WIRE_KEM_CAP_PQ)        ? "  PQ (Kyber-768)"     : "");
    printf("    supported SIG  :%s%s\n",
           (sig_cap & WIRE_SIG_CAP_CLASSICAL) ? "  Classical (ECDSA)"  : "",
           (sig_cap & WIRE_SIG_CAP_PQ)        ? "  PQ (Dilithium)"     : "");
    transcript_update(s, MSG_GATEWAY_HELLO, &hello, sizeof(hello));
    return 0;
}

static int step3_recv_server_hello(srv_ctx_t *s) {
    log_step(3, "Receive ServerHello  [Gateway → Server]");

    msg_server_hello_t hello;
    size_t len;
    if (recv_expect(s, MSG_SERVER_HELLO, &hello, sizeof(hello), &len) < 0) return -1;

    log_info("ServerHello received");
    printf("    session_id    : "); hex_dump("session_id", hello.session_id, STUB_SESSION_ID_SIZE);
    printf("    proposed KEM  : %s\n", hello.proposed_kem == KEM_PQ ? "PQ (Kyber-768)" : "Classical (X25519)");
    printf("    proposed SIG  : %s\n", hello.proposed_sig == SIG_PQ ? "PQ (Dilithium)"  : "Classical (ECDSA)");

    s->kem_mode = hello.proposed_kem;
    s->sig_mode = hello.proposed_sig;

    /* save gateway's nonce (sent in ServerHello) */
    memcpy(s->nonce_gw, hello.nonce, NONCE_SIZE);
    log_info("Gateway nonce received");
    hex_dump("Gateway nonce", s->nonce_gw, NONCE_SIZE);
    fflush(stdout);

    transcript_update(s, MSG_SERVER_HELLO, &hello, sizeof(hello));

    if (session_init(&s->sess,
                     (kem_mode_t)hello.proposed_kem,
                     (sig_mode_t)hello.proposed_sig,
                     hello.session_id) != CRYPTO_OK) {
        log_err("session_init failed");
        return -1;
    }
    return 0;
}

static int step4_send_confirm_mode(srv_ctx_t *s) {
    log_step(4, "Send ConfirmMode  [Server → Gateway]");
    msg_confirm_mode_t msg;
    msg.kem_mode = s->kem_mode;
    msg.sig_mode = s->sig_mode;
    if (NET_SEND(s->conn_fd, MSG_CONFIRM_MODE, &msg) < 0) return -1;
    log_info("Mode selection confirmed");
    printf("    locked KEM : %s\n", msg.kem_mode == KEM_PQ ? "PQ" : "Classical");
    printf("    locked SIG : %s\n", msg.sig_mode == SIG_PQ ? "PQ" : "Classical");
    transcript_update(s, MSG_CONFIRM_MODE, &msg, sizeof(msg));
    return 0;
}

static int step6_send_key_exchange(srv_ctx_t *s) {
    log_step(6, "Send KeyExchange  [Server → Gateway]");

    if (kem_keypair(&s->sess, s->local_pk, s->local_sk) != CRYPTO_OK) {
        log_err("kem_keypair failed");
        return -1;
    }

    msg_key_exchange_t msg;
    memset(&msg, 0, sizeof(msg));
    memcpy(msg.public_key, s->local_pk, STUB_PK_SIZE);

    if (NET_SEND(s->conn_fd, MSG_KEY_EXCHANGE, &msg) < 0) return -1;
    hex_dump("Server PK sent", s->local_pk, STUB_PK_SIZE);
    transcript_update(s, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step7_recv_key_exchange(srv_ctx_t *s) {
    log_step(7, "Receive KeyExchange  [Gateway → Server]");

    msg_key_exchange_t msg;
    if (recv_expect(s, MSG_KEY_EXCHANGE, &msg, sizeof(msg), NULL) < 0) return -1;
    hex_dump("Gateway ciphertext/PK received", msg.ciphertext, STUB_CT_SIZE);

    /*
     * Decapsulate: msg.ciphertext holds the gateway's ephemeral public key
     * (for X25519) or the KEM ciphertext (for Kyber).
     * Our local_sk was generated in step 6.
     */
    memcpy(s->gw_kem_ct, msg.ciphertext, STUB_CT_SIZE);
    if (kem_decapsulate(&s->sess, msg.ciphertext, s->local_sk, s->shared_secret) != CRYPTO_OK) {
        log_err("kem_decapsulate failed");
        return -1;
    }
    hex_dump("Shared secret (derived)", s->shared_secret, STUB_SHARED_SIZE);
    transcript_update(s, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step8_derive_keys(srv_ctx_t *s) {
    log_step(8, "Derive session keys via HKDF  [Internal]");

    int pq = (s->sess.kem_mode == KEM_PQ);
    if (kdf_derive(&s->sess, s->shared_secret, STUB_SHARED_SIZE,
                   s->nonce_gw, s->nonce_peer,
                   s->gw_kem_ct, pq ? KYBER768_CT_SIZE : X25519_CT_SIZE,
                   s->local_pk,  pq ? KYBER768_PK_SIZE : X25519_PK_SIZE,
                   PARTY_PEER) != CRYPTO_OK) {
        log_err("kdf_derive failed");
        return -1;
    }
    hex_dump("AES key (enc)", s->sess.aes_key_enc, 32);
    hex_dump("AES key (dec)", s->sess.aes_key_dec, 32);
    hex_dump("IV seed (enc)", s->sess.iv_seed_enc, 12);
    hex_dump("IV seed (dec)", s->sess.iv_seed_dec, 12);
    /* Reset both TX and RX sequence counters after key derivation */
    s->sess.seq_num_enc = 0;
    s->sess.seq_num_dec = 0;
    s->rx_seq           = 0;
    log_info("Session keys ready");
    return 0;
}

static int step10_send_cert(srv_ctx_t *s) {
    log_step(10, "Send own certificate  [Server → Gateway]  (baked-in, CA-issued)");

    size_t len = 0;
    const uint8_t *der = trust_node_cert(s->sig_mode, &len);
    msg_signed_certificate_t msg;
    if (!der || len == 0 || len > sizeof(msg.cert_der)) {
        log_err("Baked-in Server certificate is missing or too large");
        return -1;
    }
    memcpy(msg.cert_der, der, len);
    msg.cert_len = (uint32_t)len;

    printf("    presenting the baked-in %s certificate (the one matching the negotiated mode);\n"
           "    it was issued by the CA at enrollment — the CA is not contacted now\n",
           trust_mode_name(s->sig_mode));
    trust_print_cert_info(stdout, "    ", der, len);

    if (net_send_cert(s->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    printf("    → sent MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, cert_msg_wire_size(&msg), FRAME_HEADER_SIZE,
           cert_msg_wire_size(&msg) + FRAME_HEADER_SIZE);
    transcript_update(s, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(s, "after Server certificate");
    return 0;
}

static int step12_recv_verify_gateway_cert(srv_ctx_t *s) {
    log_step(12, "Receive Gateway certificate  [Gateway → Server]");
    msg_signed_certificate_t msg;
    size_t len = 0;
    if (recv_expect(s, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg), &len) < 0) return -1;
    if (cert_msg_validate(&msg, len) < 0) {
        log_err("Malformed Gateway certificate message");
        return -1;
    }
    printf("    ← received MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload (cert_len field = %u) + %d B frame header\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, len, msg.cert_len, FRAME_HEADER_SIZE);
    printf("    what the Gateway claims to be (nothing below is trusted yet):\n");
    trust_print_cert_info(stdout, "    ", msg.cert_der, msg.cert_len);
    transcript_update(s, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(s, "after Gateway certificate");

    log_step(13, "Verify Gateway certificate against baked-in CA public key  [Internal]");
    if (trust_verify_peer_cert(s->sig_mode, msg.cert_der, msg.cert_len, TRUST_CN_GATEWAY,
                               s->peer_pk, sizeof(s->peer_pk), &s->peer_pk_len) < 0) {
        log_err("Gateway certificate REJECTED");
        return -1;
    }
    char fp[65];
    trust_fingerprint_hex(s->peer_pk, s->peer_pk_len, fp);
    log_info("Gateway certificate verified against baked-in CA public key ✓");
    printf("    Gateway's public key (%zu bytes, SHA-256 %s) is now the key its CertVerify must match\n",
           s->peer_pk_len, fp);
    return 0;
}

static int step13b_send_cert_verify(srv_ctx_t *s) {
    log_step(13, "Send CertVerify (proof of key possession)  [Server → Gateway]");
    printf("    why: a certificate is public; this signature shows we hold the matching secret key\n");
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(s, thash);

    msg_cert_verify_t cv;
    if (cert_verify_make(&s->sess, CERT_VERIFY_LABEL_SERVER, thash, s->id_sk[s->sig_mode], &cv) < 0) {
        log_err("Could not sign the transcript with the Server's key");
        return -1;
    }
    if (net_send_cert_verify(s->conn_fd, &cv) < 0) return -1;
    printf("    → sent MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_CERT_VERIFY, cert_verify_msg_wire_size(&cv), FRAME_HEADER_SIZE,
           cert_verify_msg_wire_size(&cv) + FRAME_HEADER_SIZE);
    transcript_update(s, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(s, "after Server CertVerify");
    return 0;
}

static int step13c_recv_cert_verify(srv_ctx_t *s) {
    log_step(13, "Receive CertVerify (proof of key possession)  [Gateway → Server]");
    msg_cert_verify_t cv;
    size_t len = 0;
    if (recv_expect(s, MSG_CERT_VERIFY, &cv, sizeof(cv), &len) < 0) return -1;
    if (cert_verify_msg_validate(&cv, len) < 0) {
        log_err("Malformed CertVerify message");
        return -1;
    }
    printf("    ← received MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header\n",
           (unsigned)MSG_CERT_VERIFY, len, FRAME_HEADER_SIZE);
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(s, thash);
    if (cert_verify_check(&s->sess, CERT_VERIFY_LABEL_GATEWAY, thash, s->peer_pk, &cv) < 0) {
        log_err("Gateway CertVerify FAILED — peer does not hold its certificate's key");
        return -1;
    }
    log_info("Gateway proved possession of its certificate's key ✓");
    transcript_update(s, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(s, "after Gateway CertVerify — feeds the Finished HMACs");
    return 0;
}

/* Steps 10-13c: mutual authentication from the baked-in trust. Runs after
 * key derivation, on the initial handshake and again on every rekey (the
 * sig_mode may have flipped, so the other mode's cert and key are used). */
static int server_authenticate(srv_ctx_t *s) {
    size_t ca_len = 0;
    const uint8_t *ca = trust_ca_pk(s->sig_mode, &ca_len);
    char ca_fp[65], own_fp[65];
    trust_fingerprint_hex(ca, ca_len, ca_fp);
    trust_fingerprint_hex(s->id_pk[s->sig_mode], trust_sig_pk_len(s->sig_mode), own_fp);
    printf("\n  ┌── CERTIFICATE EXCHANGE (mutual authentication) ──────────────────────\n");
    printf("  │  signature mode : %s\n", trust_mode_name(s->sig_mode));
    printf("  │  trust anchor   : baked-in CA public key, %zu B, SHA-256 %s\n", ca_len, ca_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", ca, ca_len);
    printf("  │  own identity   : CN=%s, public key SHA-256 %s\n", trust_node_cn(), own_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", s->id_pk[s->sig_mode], trust_sig_pk_len(s->sig_mode));
    printf("  │  own secret key : %zu B, loaded from its 0600 file — NOT logged, never leaves this node\n",
           trust_sig_sk_len(s->sig_mode));
    printf("  │  message order  : Server cert → Gateway cert → verify → Server CertVerify → Gateway CertVerify\n");
    printf("  └───────────────────────────────────────────────────────────────────────\n");

    if (step10_send_cert(s)                 < 0) return -1;
    if (step12_recv_verify_gateway_cert(s)  < 0) return -1;
    if (step13b_send_cert_verify(s)         < 0) return -1;
    if (step13c_recv_cert_verify(s)         < 0) return -1;
    log_info("Mutual authentication complete ✓ — both sides proved identity from the same CA");
    return 0;
}

static int step14_send_finished(srv_ctx_t *s) {
    log_step(14, "Send Finished (HMAC proof)  [Server → Gateway]");
    msg_finished_t msg;
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(s, thash);
    if (hmac_sha256(s->sess.aes_key_enc, sizeof(s->sess.aes_key_enc),
                    thash, sizeof(thash), msg.hmac) != CRYPTO_OK) {
        log_err("hmac_compute failed");
        return -1;
    }
    if (NET_SEND(s->conn_fd, MSG_FINISHED, &msg) < 0) return -1;
    log_info("Server HMAC proof sent");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

static int step15_recv_finished(srv_ctx_t *s) {
    log_step(15, "Receive Finished (HMAC proof)  [Gateway → Server]");
    msg_finished_t msg;
    if (recv_expect(s, MSG_FINISHED, &msg, sizeof(msg), NULL) < 0) return -1;
    uint8_t thash[crypto_hash_sha256_BYTES];
    uint8_t expected[STUB_HMAC_SIZE];
    transcript_hash(s, thash);
    if (hmac_sha256(s->sess.aes_key_dec, sizeof(s->sess.aes_key_dec),
                    thash, sizeof(thash), expected) != CRYPTO_OK ||
        sodium_memcmp(expected, msg.hmac, STUB_HMAC_SIZE) != 0) {
        log_err("Gateway HMAC proof FAILED");
        return -1;
    }
    log_info("Gateway HMAC proof verified ✓");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Data phase
 * ════════════════════════════════════════════════════════════════════════ */

#ifdef RISK_V2
/* ══════════════════════════════════════════════════════════════════════
 * Risk v2 stream layer (Phase 5a) — compiled ONLY with -DRISK_V2, on both ends.
 * This peer opens streams (--open-stream <type>, repeatable) and sends every record on an accepted stream.
 * In --l2 mode the peer is the "device" (opens device-initiated streams); otherwise it is the Server
 * (opens server-initiated streams). Logic lives in risk_v2/src/wire.
 * ══════════════════════════════════════════════════════════════════════ */
static int rv2_srv_open_streams(srv_ctx_t *s) {
    for (int i = 0; i < g_rv2_ntypes; i++) {
        uint32_t id = (g_rv2_device ? 0u : RV2_STREAM_SERVER_BIT) | (uint32_t)(i + 1);
        uint8_t rec[RV2_WIRE_CTL_MAX];
        size_t n = rv2_wire_build_open(rec, sizeof(rec), id, !g_rv2_device, g_rv2_types[i]);
        if (!n) { log_err("RISK_V2: --open-stream type is not a valid stream name"); return -1; }
        if (dc_send(s->conn_fd, &s->sess, rec, n, NULL) < 0) { log_err("RISK_V2: STREAM_OPEN send failed"); return -1; }
        rv2_wire_peer_note_request(&s->rv2p, id);
        printf("  [SRV] → STREAM_OPEN id=%u type=%s\n", id, g_rv2_types[i]);
    }
    return 0;
}

static int rv2_srv_send_data(srv_ctx_t *s, const char *str, size_t n) {
    uint32_t id = s->rv2_cur && rv2_wire_peer_accepted(&s->rv2p, s->rv2_cur) ? s->rv2_cur : rv2_wire_peer_first_accepted(&s->rv2p);
    if (!id) return 0;                                   /* no accepted stream yet: send nothing */
    uint8_t rec[DC_MAX_PLAINTEXT];
    if (n > sizeof(rec) - 4) n = sizeof(rec) - 4;
    size_t rl = rv2_wire_put_record(rec, sizeof(rec), id, (const uint8_t *)str, n);
    uint64_t seq;
    if (!rl || dc_send(s->conn_fd, &s->sess, rec, rl, &seq) < 0) { log_err("send on stream failed"); return -1; }
    printf("\n  [SRV] →  Sent on stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)(n > 60 ? 60 : n), str);
    return 0;
}

static int rv2_srv_deliver(srv_ctx_t *s, const uint8_t *pt, size_t len, uint64_t seq) {
    uint32_t id; const uint8_t *d; size_t dl;
    if (rv2_wire_get_record(pt, len, &id, &d, &dl) < 0) { log_err("RISK_V2: record shorter than a stream id — closing"); return -1; }
    if (id != 0) {
        s->rv2_ctl = 0; s->rv2_cur = id;
        printf("  [SRV] ←  stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)dl, (const char *)d);
        return 0;
    }
    s->rv2_ctl = 1;
    rv2_wire_ctl c;
    int op = rv2_wire_peer_on_ctl(&s->rv2p, d, dl, &c);
    if (op < 0) { log_err("RISK_V2: malformed or unsolicited control message — closing"); return -1; }
    if (op == RV2_OP_ACCEPT) printf("  [SRV] ←  STREAM_ACCEPT id=%u\n", c.id);
    else if (op == RV2_OP_REFUSE) printf("  [SRV] ←  STREAM_REFUSE id=%u reason=%s\n", c.id, rv2_wire_reason_name(c.reason));
    return 0;
}
#endif

static int send_encrypted_payload(srv_ctx_t *s, const char *plaintext_str, size_t pt_len) {
#ifdef RISK_V2
    if (s->rv2_on) return rv2_srv_send_data(s, plaintext_str, pt_len);
#endif
    uint64_t seq;
    if (dc_send(s->conn_fd, &s->sess, (const uint8_t *)plaintext_str, pt_len, &seq) < 0) {
        log_err("send_encrypted_payload failed");
        return -1;
    }
    printf("\n  [SRV] →  Sent encrypted payload (seq=%llu): \"%.*s\"\n",
           (unsigned long long)seq, (int)(pt_len > 60 ? 60 : pt_len), plaintext_str);
    return 0;
}

/* Verify + decrypt one MSG_ENCRYPTED_PAYLOAD frame payload and log it. Sends nothing back:
 * callers that reply (the data loop's ACK) do so themselves. A replayed / out-of-order /
 * forged record is fatal for the session. */
static int deliver_payload(srv_ctx_t *s, const uint8_t *frame, size_t len) {
    uint8_t  plaintext[DC_MAX_PLAINTEXT + 1];
    size_t   pt_len;
    uint64_t seq;
    int rc = dc_open(&s->sess, frame, len, plaintext, sizeof(plaintext), &pt_len, &seq);
    if (rc == DC_ERR_REPLAY)    { log_err("record seq != expected (replay / reorder) — closing"); return -1; }
    if (rc == DC_ERR_MALFORMED) { log_err("malformed encrypted record — closing");               return -1; }
    if (rc < 0)                 { log_err("aead_decrypt failed");                                return -1; }
    s->rx_seq = s->sess.seq_num_dec;
#ifdef RISK_V2
    if (s->rv2_on) return rv2_srv_deliver(s, plaintext, pt_len, seq);
#endif

    printf("  [SRV] ←  Received encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)seq, plaintext);
    return 0;
}

/*
 * Read ONE frame (the caller has already seen the socket become readable).
 * Returns 0 after delivering a data record, 1 if it was a MSG_REKEY_REQUEST
 * (copied into req_buf for handle_rekey_request), 2 if it was a MSG_HELLO_REQUEST
 * (the caller then renegotiates), -1 on error / closed peer.
 * A replayed / out-of-order / forged record is fatal for the session.
 */
static int recv_encrypted_payload(srv_ctx_t *s,
                                   uint8_t *req_buf, size_t req_buf_size,
                                   size_t *req_len_out)
{
    uint8_t    buf[DC_MAX_RECORD];
    msg_type_t type;
    size_t     len;

    if (net_recv_frame(s->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;

    if (type == MSG_REKEY_REQUEST) {
        log_info("← Rekey request received during data phase");
        if (req_buf && req_len_out) {
            size_t copy_len = len < req_buf_size ? len : req_buf_size;
            memcpy(req_buf, buf, copy_len);
            *req_len_out = len;
        }
        return 1;
    }

    if (type == MSG_HELLO_REQUEST) {
        log_info("← HelloRequest received from the Gateway");
        return 2;
    }

    if (type != MSG_ENCRYPTED_PAYLOAD) {
        fprintf(stderr, "  [SRV] Unexpected msg 0x%02X in data phase\n", (unsigned)type);
        return -1;
    }

    return deliver_payload(s, buf, len);
}

/* ── Rekey sub-flow (opt 7.*) ─────────────────────────────────────────── */

static int handle_rekey_request(srv_ctx_t *s, const uint8_t *req_buf, size_t req_len) {
    (void)req_len;
    msg_rekey_request_t req;
    memcpy(&req, req_buf, sizeof(req));

    printf("\n  ┌─  REKEY FLOW (risk escalation) ──────────────────────┐\n");
    log_info("Escalating modes due to risk trigger...");

    msg_rekey_ack_t ack = { .accepted = 0x01 };
    if (NET_SEND(s->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
    log_info("Rekey acknowledged by server");

    if (session_rekey(&s->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    s->kem_mode = req.new_kem_mode;
    s->sig_mode = req.new_sig_mode;

    /* sig_mode may have flipped classical↔PQ — server_authenticate() below
     * presents/verifies the certs and keys of the new mode. */
    if (step6_send_key_exchange(s)                 < 0) return -1;
    if (step7_recv_key_exchange(s)                 < 0) return -1;
    if (step8_derive_keys(s)                       < 0) return -1;
    if (server_authenticate(s)                     < 0) return -1;

    msg_rekey_done_t done = { .active = 0x01 };
    if (NET_SEND(s->conn_fd, MSG_REKEY_DONE, &done) < 0) return -1;
    log_info("New session keys active ✓");
    printf("  └──────────────────────────────────────────────────────┘\n");
    return 0;
}

/*
 * Wait for the Gateway's MSG_REKEY_ACK after we sent a REKEY_REQUEST. The link is full duplex,
 * so data records the Gateway sent before it saw our request can still be in flight; they are
 * sealed under the old keys (still active), so deliver them — WITHOUT replying: nothing may be
 * sent to the Gateway until the rekey is done.
 *
 * Returns 0 with *ack set; 1 if the Gateway's own REKEY_REQUEST crossed ours (the Gateway wins:
 * its request is copied to req_buf and we answer it instead); 2 if the Gateway sent a
 * HelloRequest (its renegotiation supersedes our rekey); -1 on error.
 */
static int recv_rekey_ack(srv_ctx_t *s, msg_rekey_ack_t *ack,
                          uint8_t *req_buf, size_t req_cap, size_t *req_len)
{
    for (;;) {
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(s->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;
        if (type == MSG_ENCRYPTED_PAYLOAD) {
            if (deliver_payload(s, buf, len) < 0) return -1;
            continue;
        }
        if (type == MSG_REKEY_ACK && len == sizeof(*ack)) {
            memcpy(ack, buf, sizeof(*ack));
            return 0;
        }
        if (type == MSG_REKEY_REQUEST) {
            size_t n = len < req_cap ? len : req_cap;
            memcpy(req_buf, buf, n);
            *req_len = len;
            return 1;
        }
        if (type == MSG_HELLO_REQUEST) return 2;
        fprintf(stderr, "  [SRV] Expected REKEY_ACK, got 0x%02X (%zu B)\n", (unsigned)type, len);
        return -1;
    }
}

static int request_rekey(srv_ctx_t *s,
                          wire_kem_mode_t new_kem, wire_sig_mode_t new_sig,
                          uint8_t reason)
{
    printf("\n  ┌─  REKEY FLOW (requested by the Server) ────────────────┐\n");
    log_info("Requesting a rekey from this side...");

    if ((new_kem == KEM_PQ || new_sig == SIG_PQ) && !stub_supports_pq()) {
        log_err("Rekey request skipped: PQ modes not supported in stub build");
        return -1;
    }

    msg_rekey_request_t req;
    req.new_kem_mode = new_kem;
    req.new_sig_mode = new_sig;
    req.reason       = reason;
    if (NET_SEND(s->conn_fd, MSG_REKEY_REQUEST, &req) < 0) return -1;
    printf("  │  Rekey request sent → KEM=%s, SIG=%s\n",
           req.new_kem_mode == KEM_PQ ? "PQ" : "Classical",
           req.new_sig_mode == SIG_PQ ? "PQ" : "Classical");

    msg_rekey_ack_t ack;
    uint8_t crossed[sizeof(msg_rekey_request_t)] = {0};
    size_t  crossed_len = 0;
    int ar = recv_rekey_ack(s, &ack, crossed, sizeof(crossed), &crossed_len);
    if (ar < 0) return -1;
    if (ar == 1) {      /* both of us asked at once: the Gateway's request wins */
        log_info("The Gateway asked for a rekey at the same moment — yielding to it");
        return handle_rekey_request(s, crossed, crossed_len);
    }
    if (ar == 2) {      /* the Gateway wants a full renegotiation instead */
        log_info("The Gateway sent a HelloRequest — dropping our rekey for the renegotiation");
        return 2;
    }
    if (ack.accepted != 0x01) { log_err("Gateway rejected rekey"); return -1; }
    log_info("Rekey acknowledged by gateway");

    if (session_rekey(&s->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    s->kem_mode = req.new_kem_mode;
    s->sig_mode = req.new_sig_mode;

    /* sig_mode may have flipped classical↔PQ — server_authenticate() below
     * presents/verifies the certs and keys of the new mode. */
    if (step6_send_key_exchange(s)                 < 0) return -1;
    if (step7_recv_key_exchange(s)                 < 0) return -1;
    if (step8_derive_keys(s)                       < 0) return -1;
    if (server_authenticate(s)                     < 0) return -1;

    msg_rekey_done_t done = { .active = 0x01 };
    if (NET_SEND(s->conn_fd, MSG_REKEY_DONE, &done) < 0) return -1;
    log_info("New session keys active ✓");
    printf("  └──────────────────────────────────────────────────────┘\n");
    return 0;
}

static int run_handshake(srv_ctx_t *s);   /* defined below; renegotiation reruns it */

/*
 * Renegotiation: the Gateway poked us with MSG_HELLO_REQUEST (the TLS HelloRequest
 * pattern). We do what we do at connect — send a fresh GatewayHello — and the whole
 * handshake runs again over the live connection. We sent no application data after
 * seeing the poke; anything sent before it reached the Gateway ahead of the hello,
 * under the old keys, which stay active until step 3 replaces them.
 */
static int renegotiate(srv_ctx_t *s) {
    printf("\n  ┌─ RENEGOTIATION (Gateway asked for a new handshake) ─┐\n");
    s->transcript_initialized = 0;              /* fresh transcript: this is a new handshake */
    if (run_handshake(s) < 0) return -1;
    log_info("Renegotiation complete — new session keys active ✓");
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

/*
 * Full duplex: one poll() loop over the socket (and, with --console, stdin).
 * The server answers every data record with an ACK as before, but it is no
 * longer limited to answering: lines typed on its console go out as soon as
 * they are entered, whether or not the gateway has said anything.
 */
static int data_loop(srv_ctx_t *s) {
    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop — Ctrl-C to stop)\n");
    if (g_console) printf("  Type a line + Enter to push it to the gateway\n");
    printf("══════════════════════════════════════\n");

    int console_open = g_console;
    int round = 0;
#ifdef RISK_V2
    s->rv2_on = 1;
    if (rv2_srv_open_streams(s) < 0) return -1;
#endif

    for (;;) {
        struct pollfd fds[2] = {
            { .fd = s->conn_fd,   .events = POLLIN },
            { .fd = STDIN_FILENO, .events = POLLIN },
        };
        int pr = poll(fds, console_open ? 2 : 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            return -1;
        }

        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t req_buf[sizeof(msg_rekey_request_t)];
            size_t  req_len = 0;
            int rc = recv_encrypted_payload(s, req_buf, sizeof(req_buf), &req_len);
            if (rc == 1) {
                if (handle_rekey_request(s, req_buf, req_len) < 0) return -1;
            } else if (rc == 2) {
                if (renegotiate(s) < 0) return -1;
            } else if (rc < 0) {
                return -1;
            } else {
#ifdef RISK_V2
                if (s->rv2_ctl) continue;      /* control message: no data ACK */
#endif
                char reply[64];
                round++;
                snprintf(reply, sizeof(reply), "Server ACK — round %d", round);
                if (send_encrypted_payload(s, reply, strlen(reply)) < 0) return -1;
            }
        }

        if (console_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            char    line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line));
            if (n <= 0) {
                console_open = 0;           /* EOF: stop watching stdin */
            } else {
                while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
                if (n >= 6 && memcmp(line, "/rekey", 6) == 0 && (n == 6 || line[6] == ' ')) {
                    /* reserved console command: /rekey [pq|classical] — omitted = refresh the keys in the current mode */
                    wire_kem_mode_t k = s->kem_mode;
                    wire_sig_mode_t g = s->sig_mode;
                    if (n >= 9 && memcmp(line + 7, "pq", 2) == 0)             { k = KEM_PQ;        g = SIG_PQ; }
                    else if (n >= 16 && memcmp(line + 7, "classical", 9) == 0) { k = KEM_CLASSICAL; g = SIG_CLASSICAL; }
                    int rr = request_rekey(s, k, g, 0x02);
                    if (rr == 2) { if (renegotiate(s) < 0) return -1; }
                    else if (rr < 0) return -1;
                } else if (n > 0 && send_encrypted_payload(s, line, (size_t)n) < 0) return -1;
            }
        }
    }
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Top-level handshake
 * ════════════════════════════════════════════════════════════════════════ */
static int run_handshake(srv_ctx_t *s) {
    if (step1_send_gateway_hello(s) < 0) return -1;
    if (step3_recv_server_hello(s)  < 0) return -1;

    if (step4_send_confirm_mode(s)              < 0) return -1;
    if (step6_send_key_exchange(s)              < 0) return -1;
    if (step7_recv_key_exchange(s)              < 0) return -1;
    if (step8_derive_keys(s)                    < 0) return -1;
    if (server_authenticate(s)                  < 0) return -1;
    if (step14_send_finished(s)                 < 0) return -1;
    if (step15_recv_finished(s)           < 0) return -1;

    printf("\n  ╔══════════════════════════════════════╗\n");
    printf("  ║    HANDSHAKE COMPLETE ✓                ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */
/*
 * One connection's lifetime: per-connection state reset (the long-term
 * identity in s is kept), handshake, then the full-duplex data loop.
 * Takes ownership of conn_fd. Returns 0 on a normal end, 1 on failure;
 * *handshook is set once the handshake completed.
 */
static int run_session(srv_ctx_t *s, int conn_fd, const char *peer_ip, int *handshook) {
    int rc = 0;

#ifdef USE_KECCAK_HW
    /* route liboqs SHA-3/SHAKE (ML-KEM, ML-DSA) through the FPGA; must precede any OQS_* call */
    oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
#endif
    if (argc > 1) host = argv[1];
    if (argc > 2) port = atoi(argv[2]);

    s->conn_fd = conn_fd;
    s->state   = SRV_STATE_SEND_GATEWAY_HELLO;
    strncpy(s->device_ip, peer_ip, sizeof(s->device_ip) - 1);

    if (run_handshake(s) < 0) {
        log_err("Handshake failed — closing"); rc = 1; goto done;
    }
    *handshook = 1;

    if (data_loop(s) < 0) {
        log_err("Data loop error"); rc = 1;
    }

done:
    session_destroy(&s->sess);
    close(conn_fd);
    printf("\n  [SRV] Session ended.\n");
    return rc;
}

#ifdef TRUST_NODE_CERT_STORE
/*
 * Self-provisioning build (make server_store): the Server holds no baked-in
 * certificate. It makes its own keys, sends the certificate request to the
 * enrollment service (ca/tools/enroll_server.py), waits for the CA operator to
 * approve it, and keeps the issued certs under $PQ_PKI_DIR. This reuses the
 * client's console (client_console.c), so the commands are identical.
 */
static const char *g_script;
static int script_getch(void) { return (g_script && *g_script) ? (unsigned char)*g_script++ : -1; }
static int stdin_getch(void)  { return getchar(); }

/* hostport: "HOST" or "HOST:PORT" of the enrollment service to dial (NULL = rely on
 * $PQ_ENROLL_HOST / $PQ_ENROLL_PORT). listen_port > 0 instead makes THIS side the listener: the
 * enrollment service dials in (enroll_server.py --dial), so only the server needs a public address.
 * interactive: run the full console on stdin; otherwise just `enroll`.
 * Returns 0 when both certificates are installed afterwards, 1 otherwise. */
static int run_enrollment(const char *hostport, int listen_port, int interactive)
{
    if (hostport && *hostport) {
        char host[128];
        const char *colon = strrchr(hostport, ':');
        size_t hl = colon ? (size_t)(colon - hostport) : strlen(hostport);
        if (hl == 0 || hl >= sizeof(host)) { fprintf(stderr, "bad enrollment address '%s'\n", hostport); return 1; }
        memcpy(host, hostport, hl);
        host[hl] = '\0';
        setenv("PQ_ENROLL_HOST", host, 1);
        if (colon && colon[1]) setenv("PQ_ENROLL_PORT", colon + 1, 1);
    }
    g_script = interactive ? NULL : "enroll\nquit\n";
    client_io_t io = { interactive ? stdin_getch : script_getch, 0, posix_net_exchange, host_wait_ms };
    if (listen_port > 0) {
        if (enroll_listen(listen_port) != 0) return 1;
        io.net_exchange = posix_net_exchange_inbound;
        printf("waiting for the CA side to connect on port %d  (run: enroll_server.py --dial <this-host>:%d)\n",
               listen_port, listen_port);
    }
    trust_set_trace(stdout);
    trust_set_dump(0);
    client_console_run(&io);
    return (trust_check_baked_cert(SIG_CLASSICAL) == 0 && trust_check_baked_cert(SIG_PQ) == 0) ? 0 : 1;
}
#endif

/*
 * Usage:
 *   server [port]                    listen and accept the gateway's connection (default)
 *   server --connect <host>:<port>   dial the gateway instead (it runs `gateway --listen <port>`)
 * Options (anywhere on the line):
 *   --enroll <host>[:<port>]   get this server's certificate from the enrollment service
 *                              (self-provisioning build only: make server_store), then exit
 *   --enroll-listen <port>     enroll the other way round: wait here while the enrollment service dials
 *                              in (enroll_server.py --dial). Use when only this server has a public address.
 *   --provision                the same commands as the client console (info, keygen, csr, enroll, ...)
 *   --reconnect   after a session ends or fails, accept (or dial) again instead of exiting
 *   --console     send each line typed on stdin to the gateway as an encrypted record;
 *                 "/rekey [pq|classical]" instead starts the short rekey from this side
 * Which side opens the TCP connection does not change the handshake: the Server
 * still sends GatewayHello first and generates the KEM key pair.
 */
int main(int argc, char *argv[]) {
    int         port = DEFAULT_PORT;
    int         rc = 0;
    int         reconnect = 0;
    const char *l2_spec = NULL;       /* --l2: dial the gateway over layer 2 (raw frames), no TCP */
    l2_link_t  *l2 = NULL;
    char        dial_host[64] = "";
    int         dial_port = 0;
    const char *enroll_addr = NULL;
    int         enroll_listen_port = 0;
    int         enroll_mode = 0;      /* 1 = --enroll / --enroll-listen, 2 = --provision */

    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay live when redirected to a file / pipe */

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--connect") && i + 1 < argc) {
            const char *hp = argv[++i];
            const char *colon = strrchr(hp, ':');
            if (!colon || colon == hp || (size_t)(colon - hp) >= sizeof(dial_host) || atoi(colon + 1) <= 0) {
                fprintf(stderr, "Usage: --connect <host>:<port>\n");
                return 1;
            }
            memcpy(dial_host, hp, (size_t)(colon - hp));
            dial_host[colon - hp] = '\0';
            dial_port = atoi(colon + 1);
        }
        else if (!strcmp(argv[i], "--enroll") && i + 1 < argc) { if (!enroll_mode) enroll_mode = 1; enroll_addr = argv[++i]; }
        else if (!strcmp(argv[i], "--enroll-listen") && i + 1 < argc) { if (!enroll_mode) enroll_mode = 1; enroll_listen_port = atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--provision")) enroll_mode = 2;   /* wins over --enroll* */
        else if (!strcmp(argv[i], "--l2") && i + 1 < argc) l2_spec = argv[++i];
        else if (!strcmp(argv[i], "--reconnect")) reconnect = 1;
        else if (!strcmp(argv[i], "--console"))   g_console = 1;
#ifdef RISK_V2
        else if (!strcmp(argv[i], "--open-stream") && i + 1 < argc && g_rv2_ntypes < 4) g_rv2_types[g_rv2_ntypes++] = argv[++i];
#endif
        else                                      port = atoi(argv[i]);
    }
#ifdef RISK_V2
    g_rv2_device = (l2_spec != NULL);   /* --l2: this peer plays the device */
#endif
    signal(SIGPIPE, SIG_IGN);   /* a dead peer must surface as EPIPE, not kill us (reconnect) */

    if (enroll_mode) {
#ifdef TRUST_NODE_CERT_STORE
        return run_enrollment(enroll_addr, enroll_listen_port, enroll_mode == 2);
#else
        (void)enroll_addr; (void)enroll_listen_port;
        fprintf(stderr, "This server has its certificate compiled in, so it cannot enroll itself.\n"
                        "Build the self-provisioning one:  make server_store\n");
        return 2;
#endif
    }

    printf("╔══════════════════════════════════════╗\n");
    printf("║    SERVER  —  %-22s ║\n", l2_spec ? "layer 2 (dials)" : dial_port ? "TCP client (dials)" : "TCP server (accepts)");
    printf("╚══════════════════════════════════════╝\n");

    /* Load this node's secret keys before doing anything else, and check
     * them against the certs baked into this binary (which are themselves
     * verified against the baked-in CA public key). Fail fast rather than
     * accept a connection we could never authenticate on. */
    srv_ctx_t s;
    memset(&s, 0, sizeof(s));
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        if (trust_load_node_identity((sig_mode_t)m, s.id_pk[m], s.id_sk[m]) < 0) {
            fprintf(stderr, "  [SRV ERROR]  Could not load the Server identity (%s) — "
                            "see the messages above / README.\n",
                    m == SIG_PQ ? "PQ" : "Classical");
#ifdef TRUST_NODE_CERT_STORE
            fprintf(stderr, "  Not enrolled yet?  %s --enroll <enrollment-host>[:port]\n", argv[0]);
#endif
            return 1;
        }
    }
    printf("  Loaded Server identity (Classical + PQ); baked-in CA trust anchor ✓\n");
    trust_set_trace(stdout);   /* from here on, narrate every certificate check in the handshake log */
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);   /* skip the full key / PEM dumps (PQ certs are ~5.4 KB) */

    int listen_fd = -1;
    if (l2_spec) {
        l2 = l2_open(l2_spec);
        if (!l2) return 1;
    } else if (!dial_port) {
        printf("  Listening on port %d ...\n", port);
        listen_fd = conn_listen(port);
        if (listen_fd < 0) return 1;
    }

    unsigned backoff_s = 1;
    for (;;) {
        int  conn_fd;
        char peer_ip[64];           /* >= INET_ADDRSTRLEN; also holds the --connect host */

        if (l2) {
            printf("  Dialing the gateway over layer 2 (%s) ...\n", l2_spec);
            conn_fd = l2_dial(l2);
            snprintf(peer_ip, sizeof(peer_ip), "l2");
        } else if (dial_port) {
            printf("  Connecting to %s:%d ...\n", dial_host, dial_port);
            conn_fd = conn_dial(dial_host, dial_port);
            if (conn_fd >= 0) printf("  Connected ✓\n\n");
            snprintf(peer_ip, sizeof(peer_ip), "%s", dial_host);
        } else {
            unsigned peer_port = 0;
            conn_fd = conn_accept(listen_fd, peer_ip, &peer_port);
            if (conn_fd >= 0) printf("  Connection from %s:%u\n\n", peer_ip, peer_port);
            if (!reconnect) { close(listen_fd); listen_fd = -1; }   /* single-shot, as before */
        }

        int handshook = 0;
        if (conn_fd < 0) rc = 1;
        else             rc = run_session(&s, conn_fd, peer_ip, &handshook);

        if (!reconnect) break;
        if (handshook) backoff_s = 1;
        printf("  [SRV] %s again in %u s ...\n", dial_port ? "Reconnecting" : "Waiting for a connection", backoff_s);
        sleep(backoff_s);
        if (backoff_s < 30) backoff_s *= 2;
    }

    if (listen_fd >= 0) close(listen_fd);
    if (l2) l2_close(l2);
    sodium_memzero(s.id_sk, sizeof(s.id_sk));
    return rc;
}
