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
 *   ./server [port] [--open-stream TYPE]... [--console]
 *   ./server --l2 <iface | unix:OWN,PEER> [--open-stream TYPE]... [--open-undefined NAME:DEVICE:FIELD,FIELD:DEPT]...
 *            (--l2: this process plays the DEVICE; build it with the device's trust, see scripts/test_risk_e2e.sh)
 *   e.g.  ./server 9000
 * Synthetic demo data: --synth [--synth-seed N] [--synth-episode S] [--synth-speed X]. Each stream, once the gateway has
 * accepted it, carries generated records of its type (ECG waveform, SpO2 pleth, vitals, pump status, alarms, ...) at the
 * type's own cadence; --synth-episode S makes the patient deteriorate S seconds in (raises physiological alarms),
 * --synth-speed X sends X times as often. See session-management/synth_data.h and tools/synth_demo.c.
 * Risk v2 stream layer: on in every single session (WIRE_CAP_STREAMS in the hello); --no-streams turns it off
 * (behaves like device firmware without the stream layer). --router sessions never use it.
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
#include "risk_v2/include/rv2_wire.h"
#include "risk_v2/include/rv2_wear.h"
#include "risk_v2/include/rv2_core.h"
#include "trust/include/der_min.h"
#include "session-management/route.h"
#include "session-management/outbox.h"
#include "session-management/synth_data.h"
#include "session-management/synth_data.c"   /* demo data generator, compiled in so every build line of server.c keeps working */
#include <pthread.h>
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
/* Risk v2 stream layer (single sessions; --router sessions relay route-labelled records instead). */
static int         g_rv2_streams = 1;   /* offer WIRE_CAP_STREAMS in the hello and run the stream layer */
static const char *g_rv2_types[4];      /* --open-stream <type> / --open-undefined <spec>, up to 4 */
static int         g_rv2_undef[4];      /* 1: g_rv2_types[i] is an --open-undefined spec */
static int         g_rv2_ntypes = 0;
static const char *g_srv_policy = "risk_v2/config/policy.json";   /* --policy FILE: only its wear limits are read here (P0-4) */
static const char *g_route_to;          /* --route-to NAME: every data record carries a route.h "to: NAME" label, so a router gateway can relay it */
static int         g_rv2_device = 0;    /* --l2: this peer plays the device */
/* --synth: once a stream is accepted, generate synthetic data for its type and send it at the type's own cadence. */
static int         g_synth = 0;
static uint64_t    g_synth_seed = 1;
static int         g_synth_episode = -1;   /* --synth-episode S: a patient deterioration S seconds into the session */
static double      g_synth_speed = 1.0;    /* --synth-speed X: send X times as often (wear and load demos) */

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
    rv2_wire_peer   rv2p;               /* which of our streams the gateway accepted */
    int             rv2_on, rv2_ctl;    /* stream layer active; last record was a control message */
    uint32_t        rv2_cur;            /* stream the last data record arrived on */

    /* --synth: one generator per opened stream slot (a single one when the stream layer is off) */
    synth_patient_t synth_pt;
    synth_stream_t  synth_st[4];
    int             synth_live[4], synth_n;
    uint64_t        synth_sent[4], synth_bytes[4], synth_report_ms;

    char            peer_name[64];      /* the gateway's certificate name, once verified */
    rv2_wear        wear;               /* bytes/records this side protected under the current key, both directions (P0-4) */
    int             wear_init, wear_rekey;   /* limits loaded; a wear rekey is due */
    double          key_age_s;          /* policy wear.key_age_seconds (0 = off) */
    uint64_t        key_since_ms;       /* when the current keys were installed (monotonic) */
    uint64_t        open_ms[8];         /* device role: monotonic ms at which our stream i+1 was opened (for "time to ACCEPT") */
} srv_ctx_t;
static void srv_wear(srv_ctx_t *s, size_t bytes);
static uint64_t srv_mono_ms(void);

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
    if (g_rv2_streams) kem_cap |= WIRE_CAP_STREAMS;   /* we speak the risk-v2 stream layer */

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
    if (trust_verify_peer_cert(s->sig_mode, msg.cert_der, msg.cert_len, TRUST_ROLE_GATEWAY,
                               s->peer_pk, sizeof(s->peer_pk), &s->peer_pk_len) < 0) {
        log_err("Gateway certificate REJECTED");
        return -1;
    }
    if (der_cert_subject_cn(msg.cert_der, msg.cert_len, s->peer_name, sizeof(s->peer_name)) < 0)
        s->peer_name[0] = '\0';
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

/* ══════════════════════════════════════════════════════════════════════
 * Risk v2 stream layer — on in every single session (we offer WIRE_CAP_STREAMS; the gateway runs it).
 * This peer opens streams (--open-stream <type>, repeatable) and sends every record on an accepted stream.
 * In --l2 mode the peer is the "device" (opens device-initiated streams, and may open the reserved type
 * "undefined" with a declaration: --open-undefined NAME:DEVICE:FIELD,FIELD:DEPARTMENT, which the gateway
 * has JEV label); otherwise it is the Server (opens server-initiated streams). Logic lives in risk_v2/src/wire.
 * ══════════════════════════════════════════════════════════════════════ */
/* "name:device:field,field:department" -> name + declaration. 0 ok, -1 malformed. */
#define rv2_parse_undefined rv2_wire_parse_undefined_spec

static int rv2_srv_open_streams(srv_ctx_t *s) {
    for (int i = 0; i < g_rv2_ntypes; i++) {
        uint32_t id = (g_rv2_device ? 0u : RV2_STREAM_SERVER_BIT) | (uint32_t)(i + 1);
        uint8_t rec[RV2_WIRE_CTL_MAX];
        size_t n;
        if (g_rv2_undef[i]) {
            char name[RV2_WIRE_MAX_TYPE + 1];
            rv2_wire_desc d;
            if (!g_rv2_device) { log_err("risk: --open-undefined is for the device role (--l2)"); return -1; }
            if (rv2_parse_undefined(g_rv2_types[i], name, sizeof(name), &d) < 0 ||
                !(n = rv2_wire_build_open_undefined(rec, sizeof(rec), id, name, &d))) {
                log_err("risk: --open-undefined wants NAME:DEVICE:FIELD,FIELD:DEPARTMENT (name [a-z0-9-], text [A-Za-z0-9 _-/&])");
                return -1;
            }
            printf("  [SRV] → STREAM_OPEN id=%u type=undefined (proposed '%s', %zu field(s), declaration attached)\n", id, name, d.n_fields);
        } else {
            n = rv2_wire_build_open(rec, sizeof(rec), id, !g_rv2_device, g_rv2_types[i]);
            if (!n) { log_err("risk: --open-stream type is not a valid stream name"); return -1; }
            printf("  [SRV] → STREAM_OPEN id=%u type=%s\n", id, g_rv2_types[i]);
        }
        if (dc_send(s->conn_fd, &s->sess, rec, n, NULL) < 0) { log_err("risk: STREAM_OPEN send failed"); return -1; }
        srv_wear(s, n);
        if (g_rv2_device && i < 8) s->open_ms[i] = srv_mono_ms();
        rv2_wire_peer_note_request(&s->rv2p, id);
    }
    return 0;
}

/* P0-4: wear accounting for this side's keys. Both directions count (a key protects what it seals AND what it opens). Limits come from the
 * policy's wear section (defaults: 2^32 bytes, 2^20 records, request at 0.9). It only ever asks for a SAME-MODE rekey (reason 0x04). */
static void srv_wear(srv_ctx_t *s, size_t bytes) {
    if (!s->wear_init) {
        rv2_policy pol; char err[200];
        if (rv2_policy_load(g_srv_policy, &pol, err, sizeof err) == 0) { rv2_wear_init(&s->wear, pol.wear_bytes_limit, pol.wear_records_limit, pol.wear_request_fraction); s->key_age_s = pol.wear_key_age_seconds; }
        else rv2_wear_init(&s->wear, RV2_WEAR_DEFAULT_BYTES, RV2_WEAR_DEFAULT_RECORDS, RV2_WEAR_DEFAULT_FRACTION);
        s->wear_init = 1;
    }
    rv2_wear_state st = rv2_wear_add(&s->wear, bytes, 1);
    if (st == RV2_WEAR_REQUEST || st == RV2_WEAR_AT_LIMIT) s->wear_rekey = 1;
}
static uint64_t srv_mono_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u; }
static void srv_wear_rekeyed(srv_ctx_t *s) { rv2_wear_reset(&s->wear); s->wear_rekey = 0; s->key_since_ms = srv_mono_ms(); }

static int rv2_srv_send_data(srv_ctx_t *s, const char *str, size_t n) {
    uint32_t id = s->rv2_cur && rv2_wire_peer_accepted(&s->rv2p, s->rv2_cur) ? s->rv2_cur : rv2_wire_peer_first_accepted(&s->rv2p);
    if (!id) return 0;                                   /* no accepted stream yet: send nothing */
    uint8_t rec[DC_MAX_PLAINTEXT];
    if (n > sizeof(rec) - 4) n = sizeof(rec) - 4;
    size_t rl = rv2_wire_put_record(rec, sizeof(rec), id, (const uint8_t *)str, n);
    uint64_t seq;
    if (!rl || dc_send(s->conn_fd, &s->sess, rec, rl, &seq) < 0) { log_err("send on stream failed"); return -1; }
    srv_wear(s, rl);
    printf("\n  [SRV] →  Sent on stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)(n > 60 ? 60 : n), str);
    return 0;
}

/* ── --synth: synthetic data for the opened streams ─────────────────────────────────────────────────── */
static uint64_t synth_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Stream type and (for --open-undefined) the declared field list of slot i. With the stream layer off there is one
 * slot: the first --open-stream type, else the vitals. */
static void synth_slot_type(int i, char *name, size_t ncap, char *fields, size_t fcap) {
    fields[0] = '\0';
    snprintf(name, ncap, "%s", "patient-vitals-numerics");
    if (i >= g_rv2_ntypes) return;
    if (!g_rv2_undef[i]) { snprintf(name, ncap, "%s", g_rv2_types[i]); return; }
    rv2_wire_desc d;
    char proposed[RV2_WIRE_MAX_TYPE + 1];
    if (rv2_parse_undefined(g_rv2_types[i], proposed, sizeof(proposed), &d) < 0) return;
    snprintf(name, ncap, "%s", proposed);
    size_t o = 0;
    for (size_t k = 0; k < d.n_fields && o + 1 < fcap; k++) o += (size_t)snprintf(fields + o, fcap - o, "%s%s", k ? "," : "", d.fields[k]);
}

static void synth_begin(srv_ctx_t *s) {
    uint64_t now = synth_now();
    memset(s->synth_live, 0, sizeof(s->synth_live));
    memset(s->synth_sent, 0, sizeof(s->synth_sent));
    memset(s->synth_bytes, 0, sizeof(s->synth_bytes));
    s->synth_n = s->rv2_on ? g_rv2_ntypes : 1;
    s->synth_report_ms = now;
    synth_patient_init(&s->synth_pt, g_synth_seed);
    if (g_synth_episode >= 0) synth_patient_episode(&s->synth_pt, now + (uint64_t)g_synth_episode * 1000u);
    printf("  [SYNTH] synthetic data on (seed %llu, speed x%.1f%s)\n", (unsigned long long)g_synth_seed, g_synth_speed,
           g_synth_episode >= 0 ? ", patient deterioration scheduled" : "");
}

/* Send what is due on every accepted stream. A stream starts generating when the gateway accepts it. */
static int synth_pump(srv_ctx_t *s) {
    uint64_t now = synth_now();
    for (int i = 0; i < s->synth_n; i++) {
        uint32_t id = (g_rv2_device ? 0u : RV2_STREAM_SERVER_BIT) | (uint32_t)(i + 1);
        if (s->rv2_on && !rv2_wire_peer_accepted(&s->rv2p, id)) continue;
        synth_stream_t *st = &s->synth_st[i];
        if (!s->synth_live[i]) {
            char name[64], fields[256];
            synth_slot_type(i, name, sizeof(name), fields, sizeof(fields));
            int known = synth_stream_init(st, &s->synth_pt, name, fields, 0, g_synth_seed * 31u + (uint64_t)i + 1u, now);
            if (g_synth_speed > 0.0 && g_synth_speed != 1.0) {
                uint32_t p = (uint32_t)((double)st->period_ms / g_synth_speed);
                st->period_ms = p ? p : 1; st->next_ms = now + st->period_ms;
            }
            s->synth_live[i] = 1;
            printf("  [SYNTH] stream %u (%s): generating %s data, one record every %u ms\n", id, name, known ? "modelled" : "generic", st->period_ms);
        }
        if (now < synth_due_ms(st)) continue;
        uint8_t data[SYNTH_MAX_RECORD + 1], rec[DC_MAX_PLAINTEXT];
        size_t n = synth_next(st, now, data, sizeof(data));
        if (!n) continue;                                   /* nothing to report (e.g. no alarm) */
        const uint8_t *out = data; size_t ol = n;
        uint8_t lab[DC_MAX_PLAINTEXT];
        if (g_route_to) {                                   /* P1-1: [stream id][route label][payload] */
            size_t ll = route_encode(lab, sizeof(lab) - 4, ROUTE_TO, g_route_to, 0, 0, 0, data, n);
            if (!ll) { log_err("synth: record does not fit with a route label"); return -1; }
            out = lab; ol = ll;
        }
        if (s->rv2_on) {
            ol = rv2_wire_put_record(rec, sizeof(rec), id, out, ol);
            out = rec;
            if (!ol) { log_err("synth: record does not fit"); return -1; }
        }
        uint64_t seq;
        if (dc_send(s->conn_fd, &s->sess, out, ol, &seq) < 0) { log_err("synth: send failed"); return -1; }
        srv_wear(s, ol);
        s->synth_sent[i]++; s->synth_bytes[i] += ol;
        if (s->synth_sent[i] <= 2)
            printf("  [SYNTH] → stream %u seq=%llu: %.*s%s\n", id, (unsigned long long)seq, n > 110 ? 110 : (int)n, (const char *)data, n > 110 ? " ..." : "");
    }
    if (now >= s->synth_report_ms + 5000) {                 /* a quiet running total instead of a line per record */
        s->synth_report_ms = now;
        for (int i = 0; i < s->synth_n; i++)
            if (s->synth_live[i]) printf("  [SYNTH] %-34s sent %llu records, %llu bytes\n", s->synth_st[i].type,
                                         (unsigned long long)s->synth_sent[i], (unsigned long long)s->synth_bytes[i]);
    }
    return 0;
}

/* poll() timeout until the next stream is due (at most 250 ms so a late STREAM_ACCEPT starts a stream promptly). */
static int synth_poll_ms(const srv_ctx_t *s) {
    if (!g_synth) return -1;
    uint64_t now = synth_now();
    int best = 250;
    for (int i = 0; i < s->synth_n; i++) {
        if (!s->synth_live[i]) continue;
        uint64_t due = synth_due_ms(&s->synth_st[i]);
        int w = due <= now ? 0 : (int)(due - now);
        if (w < best) best = w;
    }
    return best;
}

static int rv2_srv_deliver(srv_ctx_t *s, const uint8_t *pt, size_t len, uint64_t seq) {
    uint32_t id; const uint8_t *d; size_t dl;
    if (rv2_wire_get_record(pt, len, &id, &d, &dl) < 0) { log_err("risk: record shorter than a stream id — closing"); return -1; }
    if (id != 0) {
        s->rv2_ctl = 0; s->rv2_cur = id;
        route_msg_t rm;
        if (dl && d[0] == ROUTE_MAGIC && route_decode(d, dl, &rm) == 0 && rm.kind == ROUTE_FROM)   /* behind a router gateway: [stream][route label][payload] */
            printf("  [SRV] ←  stream %u (seq=%llu) from %s (their hop %s): \"%.*s\"\n", id, (unsigned long long)seq, rm.name, rm.kem == KEM_PQ ? "PQ" : "classical",
                   (int)rm.data_len, (const char *)rm.data);
        else
            printf("  [SRV] ←  stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)dl, (const char *)d);
        return 0;
    }
    s->rv2_ctl = 1;
    rv2_wire_ctl c;
    int op = rv2_wire_peer_on_ctl(&s->rv2p, d, dl, &c);
    if (op < 0) { log_err("risk: malformed or unsolicited control message — closing"); return -1; }
    if (op == RV2_OP_ACCEPT) {
        if (g_rv2_device && c.id >= 1 && c.id <= 8 && s->open_ms[c.id - 1])
            printf("  [SRV] ←  STREAM_ACCEPT id=%u (%llu ms after OPEN)\n", c.id, (unsigned long long)(srv_mono_ms() - s->open_ms[c.id - 1]));
        else printf("  [SRV] ←  STREAM_ACCEPT id=%u\n", c.id);
    }
    else if (op == RV2_OP_REFUSE) printf("  [SRV] ←  STREAM_REFUSE id=%u reason=%s\n", c.id, rv2_wire_reason_name(c.reason));
    return 0;
}

static int send_encrypted_payload(srv_ctx_t *s, const char *plaintext_str, size_t pt_len) {
    if (s->rv2_on) return rv2_srv_send_data(s, plaintext_str, pt_len);
    uint64_t seq;
    if (dc_send(s->conn_fd, &s->sess, (const uint8_t *)plaintext_str, pt_len, &seq) < 0) {
        log_err("send_encrypted_payload failed");
        return -1;
    }
    srv_wear(s, pt_len);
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
    srv_wear(s, pt_len);
    if (s->rv2_on) return rv2_srv_deliver(s, plaintext, pt_len, seq);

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
    srv_wear_rekeyed(s);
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
    srv_wear_rekeyed(s);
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
    srv_wear_rekeyed(s);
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
    s->rv2_on = g_rv2_streams;          /* we offered WIRE_CAP_STREAMS: the gateway runs the stream layer */
    if (s->rv2_on && rv2_srv_open_streams(s) < 0) return -1;
    if (g_synth) synth_begin(s);

    for (;;) {
        struct pollfd fds[2] = {
            { .fd = s->conn_fd,   .events = POLLIN },
            { .fd = STDIN_FILENO, .events = POLLIN },
        };
        int pr = poll(fds, console_open ? 2 : 1, synth_poll_ms(s));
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
                if (!s->rv2_ctl && !g_synth) {   /* a control message gets no data ACK; with --synth the data stream is the traffic */
                    char reply[64];
                    round++;
                    snprintf(reply, sizeof(reply), "Server ACK — round %d", round);
                    if (send_encrypted_payload(s, reply, strlen(reply)) < 0) return -1;
                }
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

        if (s->wear_init && s->key_age_s > 0 && !s->wear_rekey) {   /* P1-6: this side's key is too old */
            if (!s->key_since_ms) s->key_since_ms = srv_mono_ms();
            if ((double)(srv_mono_ms() - s->key_since_ms) >= s->key_age_s * 1000.0) { log_info("risk: key age limit reached \u2014 rekeying (same modes)"); s->wear_rekey = 1; }
        }
        if (s->wear_rekey) {                                  /* P0-4: this side's own key reached its wear limit: same-mode rekey, reason 0x04 */
            log_info("risk: key wear limit reached — rekeying (same modes)");
            s->wear_rekey = 0;
            int rr = request_rekey(s, s->kem_mode, s->sig_mode, 0x04);
            if (rr == 2) { if (renegotiate(s) < 0) return -1; }
            else if (rr < 0) return -1;
        }

        if (g_synth && synth_pump(s) < 0) return -1;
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

/* ════════════════════════════════════════════════════════════════════════
 * Router mode (--router): this server talks to many devices through gateways
 *
 * Each gateway opens up to two connections here, one CLASSICAL and one PQ (the
 * gateway fixes the type), and every message on them carries a route.h label:
 * "from: <device>" (+ how that device's own hop to its gateway was protected) on the
 * way in, "to: <device>" on the way out. Both connections from one gateway are the
 * same peer; replies follow the gateway's rule: PQ connection if it is up, never the
 * classical one for a device whose own hop is PQ. The server learns which gateway a
 * device sits behind from what that device sends; a device it never heard from is
 * addressed through every connected gateway.
 *
 * The gateway sits behind NAT, so only it can open connections: a reply with no
 * suitable connection up waits in a short queue until one appears.
 * One thread per connection reads; each connection's outbox (outbox.h) has its own thread
 * that encrypts and writes, so routing under SR.mu only queues and never waits for the
 * network (a full outbox closes that one connection). SR.mu guards the tables (then an
 * outbox's lock); send_mu is taken by the connection's own writers only.
 * ════════════════════════════════════════════════════════════════════════ */

#define SR_MAX_CONNS   256
#define SR_MAX_DEVICES 4096

typedef struct {
    srv_ctx_t       s;
    pthread_mutex_t send_mu;
    outbox_t        out;                /* records waiting to be encrypted and sent (its own thread) */
    int             out_full;
    int             pq;                 /* the type the gateway fixed for this connection */
} sr_conn_t;

typedef struct { uint8_t *buf; size_t len; uint64_t t; } sr_item_t;

typedef struct {
    char       name[64];
    char       gw[64];                  /* gateway it was last heard through ("" = never) */
    int        kem, sig;                /* its own hop's protection, from the label */
    sr_item_t *q;
    int        qn;
} sr_dev_t;

static struct {
    pthread_mutex_t mu;
    sr_conn_t *conns[SR_MAX_CONNS];
    sr_dev_t   dev[SR_MAX_DEVICES];
    int        ndev;
    int        echo, qmax, outmax;
    uint32_t   qttl;
    srv_ctx_t  tmpl;                    /* the loaded identity, copied into each connection */
} SR = { .mu = PTHREAD_MUTEX_INITIALIZER, .qmax = 16, .outmax = 256, .qttl = 30000 };

#define SLOG(...) do { printf("  [SRV] " __VA_ARGS__); printf("\n"); } while (0)

static uint64_t sr_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static sr_dev_t *sr_dev(const char *name, int create)
{
    for (int i = 0; i < SR.ndev; i++) if (!strcmp(SR.dev[i].name, name)) return &SR.dev[i];
    if (!create || SR.ndev >= SR_MAX_DEVICES) return NULL;
    sr_dev_t *d = &SR.dev[SR.ndev++];
    memset(d, 0, sizeof(*d));
    snprintf(d->name, sizeof(d->name), "%s", name);
    return d;
}

/* The outbox thread: encrypt and write one record (without SR.mu). */
static int sr_write(void *arg, const uint8_t *buf, size_t len)
{
    sr_conn_t *c = arg;
    pthread_mutex_lock(&c->send_mu);
    int rc = dc_send(c->s.conn_fd, &c->s.sess, buf, len, NULL);
    pthread_mutex_unlock(&c->send_mu);
    if (rc < 0) shutdown(c->s.conn_fd, SHUT_RDWR);
    return rc;
}

/* Queue a record on connection c (SR.mu held). 0 = queued. */
static int sr_send(sr_conn_t *c, const uint8_t *buf, size_t len)
{
    if (outbox_put(&c->out, buf, len) == 0) return 0;
    if (!c->out_full) {
        c->out_full = 1;
        SLOG("gateway %s is not keeping up (%d messages waiting) -- closing that connection", c->s.peer_name, SR.outmax);
    }
    shutdown(c->s.conn_fd, SHUT_RDWR);
    return -1;
}

/* The connection to use towards device d through gateway gw (SR.mu held), or NULL. */
static sr_conn_t *sr_pick(const char *gw, int device_pq)
{
    sr_conn_t *cls = NULL, *pq = NULL;
    for (int i = 0; i < SR_MAX_CONNS; i++) {
        sr_conn_t *c = SR.conns[i];
        if (!c || strcmp(c->s.peer_name, gw) != 0) continue;
        if (c->pq) pq = c; else cls = c;
    }
    if (pq) return pq;
    return device_pq ? NULL : cls;
}

/* Send text to a device (SR.mu held): through its gateway, or every gateway if unknown. */
static void sr_to_device(const char *name, const char *text, size_t len)
{
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = route_encode(lab, sizeof(lab), ROUTE_TO, name, 0, 0, 0, text, len);
    if (!n) { SLOG("message to %s too large -- dropped", name); return; }
    sr_dev_t *d = sr_dev(name, 1);
    if (!d) return;
    if (d->gw[0]) {
        sr_conn_t *c = sr_pick(d->gw, d->kem == KEM_PQ);
        if (c && sr_send(c, lab, n) == 0) {
            SLOG("-> to %s via gateway %s, %s connection: %.*s", name, d->gw, c->pq ? "PQ" : "classical", (int)len, text);
            return;
        }
    } else {
        int sent = 0;
        char seen[SR_MAX_CONNS][64];
        int nseen = 0;
        for (int i = 0; i < SR_MAX_CONNS; i++) {
            sr_conn_t *c = SR.conns[i];
            if (!c) continue;
            int dup = 0;
            for (int k = 0; k < nseen; k++) if (!strcmp(seen[k], c->s.peer_name)) dup = 1;
            if (dup) continue;
            snprintf(seen[nseen++], 64, "%s", c->s.peer_name);
            sr_conn_t *best = sr_pick(c->s.peer_name, 0);
            if (best && sr_send(best, lab, n) == 0) sent++;
        }
        if (sent) {
            SLOG("-> to %s (gateway not known yet: sent through %d gateway(s)): %.*s", name, sent, (int)len, text);
            return;
        }
    }
    if (SR.qmax <= 0) { SLOG("no connection towards %s -- dropped", name); return; }
    if (!d->q) d->q = calloc((size_t)SR.qmax, sizeof(*d->q));
    if (!d->q) return;
    if (d->qn >= SR.qmax) { free(d->q[0].buf); memmove(d->q, d->q + 1, (size_t)(d->qn - 1) * sizeof(*d->q)); d->qn--; }
    sr_item_t *it = &d->q[d->qn];
    if (!(it->buf = malloc(len))) return;
    memcpy(it->buf, text, len);
    it->len = len;
    it->t = sr_now();
    d->qn++;
    SLOG("-> to %s: no suitable connection from its gateway yet -- queued (only the gateway can open one)", name);
}

/* A connection came up: send what was waiting for devices behind its gateway (SR.mu held). */
static void sr_flush_for(const char *gw)
{
    for (int i = 0; i < SR.ndev; i++) {
        sr_dev_t *d = &SR.dev[i];
        if (!d->qn || (d->gw[0] && strcmp(d->gw, gw) != 0)) continue;
        if (d->gw[0] && !sr_pick(d->gw, d->kem == KEM_PQ)) continue;
        int n = d->qn;
        sr_item_t *items = d->q;
        d->q = NULL; d->qn = 0;
        for (int k = 0; k < n; k++) {
            if (sr_now() - items[k].t < SR.qttl) sr_to_device(d->name, (const char *)items[k].buf, items[k].len);
            free(items[k].buf);
        }
        free(items);
    }
}

static void sr_expire(void)
{
    pthread_mutex_lock(&SR.mu);
    uint64_t now = sr_now();
    for (int i = 0; i < SR.ndev; i++) {
        sr_dev_t *d = &SR.dev[i];
        int kept = 0;
        for (int k = 0; k < d->qn; k++) {
            if (now - d->q[k].t < SR.qttl) { d->q[kept++] = d->q[k]; continue; }
            SLOG("a message for %s waited %.0f s with no connection towards it -- dropped", d->name, SR.qttl / 1000.0);
            free(d->q[k].buf);
        }
        d->qn = kept;
    }
    pthread_mutex_unlock(&SR.mu);
}

static void *sr_conn_thread(void *arg)
{
    sr_conn_t *c = arg;
    srv_ctx_t *s = &c->s;
    s->state = SRV_STATE_SEND_GATEWAY_HELLO;
    struct timeval tv = { .tv_sec = 20, .tv_usec = 0 };
    setsockopt(s->conn_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (run_handshake(s) < 0) {
        SLOG("handshake with %s failed -- closing", s->device_ip);
        goto out;
    }
    tv.tv_sec = 0;
    setsockopt(s->conn_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    c->pq = s->kem_mode == KEM_PQ;
    if (outbox_start(&c->out, SR.outmax, sr_write, c) < 0) {
        SLOG("%s: could not start its sender thread -- closing", s->peer_name);
        goto out;
    }

    int slot = -1;
    pthread_mutex_lock(&SR.mu);
    for (int i = 0; i < SR_MAX_CONNS; i++) if (!SR.conns[i]) { SR.conns[i] = c; slot = i; break; }
    if (slot >= 0) {
        SLOG("gateway %s connected (%s connection, from %s)", s->peer_name, c->pq ? "PQ" : "classical", s->device_ip);
        sr_flush_for(s->peer_name);
    }
    pthread_mutex_unlock(&SR.mu);
    if (slot < 0) { SLOG("too many connections -- refusing %s", s->device_ip); goto out; }

    for (;;) {
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(s->conn_fd, &type, buf, sizeof(buf), &len) < 0) break;
        if (type == MSG_REKEY_REQUEST) {             /* the gateway rekeys this connection: answer with this thread */
            if (len != sizeof(msg_rekey_request_t)) break;
            msg_rekey_request_t rq;
            memcpy(&rq, buf, sizeof rq);
            if ((rq.new_kem_mode == KEM_PQ) != c->pq) {   /* a connection keeps the type the gateway fixed */
                msg_rekey_ack_t no = { .accepted = 0 };
                pthread_mutex_lock(&c->send_mu);
                (void)NET_SEND(s->conn_fd, MSG_REKEY_ACK, &no);
                pthread_mutex_unlock(&c->send_mu);
                SLOG("gateway %s asked to change a %s connection's type -- refused", s->peer_name, c->pq ? "PQ" : "classical");
                continue;
            }
            outbox_pause(&c->out);                    /* nothing goes out under keys being replaced */
            pthread_mutex_lock(&c->send_mu);
            struct timeval rt = { .tv_sec = 20 };     /* a gateway that stops answering must not hang us */
            setsockopt(s->conn_fd, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
            int rr = handle_rekey_request(s, buf, len);
            rt.tv_sec = 0;
            setsockopt(s->conn_fd, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
            pthread_mutex_unlock(&c->send_mu);
            outbox_resume(&c->out);
            if (rr < 0) { SLOG("rekey with gateway %s FAILED -- closing", s->peer_name); break; }
            SLOG("gateway %s %s connection rekeyed -- new keys active", s->peer_name, c->pq ? "PQ" : "classical");
            continue;
        }
        if (type != MSG_ENCRYPTED_PAYLOAD) {
            if (type == MSG_HELLO_REQUEST) continue;
            SLOG("unexpected message 0x%02X from %s -- closing", (unsigned)type, s->peer_name);
            break;
        }
        uint8_t pt[DC_MAX_PLAINTEXT + 1];
        size_t  n;
        if (dc_open(&s->sess, buf, len, pt, sizeof(pt), &n, NULL) < 0) {
            SLOG("a record from %s failed to decrypt (forged / replayed) -- closing", s->peer_name);
            break;
        }
        route_msg_t m;
        if (route_decode(pt, n, &m) < 0) { SLOG("<- %s (no label): %s", s->peer_name, pt); continue; }
        if (m.kind == ROUTE_KEEPALIVE) continue;
        pthread_mutex_lock(&SR.mu);
        if (m.kind == ROUTE_ERR) {
            SLOG("<- gateway %s: cannot deliver to %s -- %s", s->peer_name, m.name, route_err_name(m.code));
        } else if (m.kind == ROUTE_FROM) {
            SLOG("<- from %s (device hop %s; via gateway %s, %s connection): %.*s", m.name,
                 m.kem == KEM_PQ ? "PQ" : "classical", s->peer_name, c->pq ? "PQ" : "classical",
                 (int)m.data_len, (const char *)m.data);
            sr_dev_t *d = sr_dev(m.name, 1);
            if (d) {
                snprintf(d->gw, sizeof(d->gw), "%s", s->peer_name);
                d->kem = m.kem;
                d->sig = m.sig;
            }
            if (SR.echo) {
                char reply[DC_MAX_PLAINTEXT];
                int k = snprintf(reply, sizeof(reply), "echo: %.*s", (int)m.data_len, (const char *)m.data);
                if (k > 0) sr_to_device(m.name, reply, (size_t)(k < (int)sizeof(reply) ? k : (int)sizeof(reply) - 1));
            }
        }
        pthread_mutex_unlock(&SR.mu);
    }

    pthread_mutex_lock(&SR.mu);
    SR.conns[slot] = NULL;
    SLOG("gateway %s %s connection closed", s->peer_name, c->pq ? "PQ" : "classical");
    pthread_mutex_unlock(&SR.mu);
out:;
    int left = outbox_stop(&c->out);
    if (left) SLOG("%d message(s) for gateway %s still waiting were dropped (connection closed)", left, s->peer_name);
    session_destroy(&s->sess);
    close(s->conn_fd);
    sodium_memzero(s->id_sk, sizeof(s->id_sk));
    pthread_mutex_destroy(&c->send_mu);
    free(c);
    return NULL;
}

static void sr_console_line(char *line)
{
    if (!strncmp(line, "/send ", 6)) {
        char *name = line + 6, *text = strchr(name, ' ');
        if (!text) { SLOG("usage: /send DEVICE TEXT"); return; }
        *text++ = '\0';
        pthread_mutex_lock(&SR.mu);
        sr_to_device(name, text, strlen(text));
        pthread_mutex_unlock(&SR.mu);
    } else if (!strncmp(line, "/list", 5)) {
        pthread_mutex_lock(&SR.mu);
        for (int i = 0; i < SR_MAX_CONNS; i++)
            if (SR.conns[i]) SLOG("connection: gateway %s, %s", SR.conns[i]->s.peer_name, SR.conns[i]->pq ? "PQ" : "classical");
        for (int i = 0; i < SR.ndev; i++)
            SLOG("device %s: via %s, device hop %s, %d queued", SR.dev[i].name, SR.dev[i].gw[0] ? SR.dev[i].gw : "(unknown)",
                 SR.dev[i].kem == KEM_PQ ? "PQ" : "classical", SR.dev[i].qn);
        pthread_mutex_unlock(&SR.mu);
    } else {
        SLOG("commands: /send DEVICE TEXT  /list");
    }
}

static int server_router(const srv_ctx_t *identity, int port, int console)
{
    SR.tmpl = *identity;
    int lfd = conn_listen(port);
    if (lfd < 0) return 1;
    SLOG("router mode: name %s, listening on port %d for gateways%s", trust_node_cn(), port, SR.echo ? " (echoing to devices)" : "");
    int console_open = console;
    for (;;) {
        struct pollfd p[2] = { { .fd = lfd, .events = POLLIN }, { .fd = STDIN_FILENO, .events = POLLIN } };
        int pr = poll(p, console_open ? 2 : 1, 500);
        sr_expire();
        if (pr <= 0) continue;
        if (p[0].revents & POLLIN) {
            char ip[INET_ADDRSTRLEN];
            unsigned pport = 0;
            int fd = conn_accept(lfd, ip, &pport);
            if (fd >= 0) {
                sr_conn_t *c = malloc(sizeof(*c));
                if (!c) { close(fd); continue; }
                memset(c, 0, sizeof(*c));
                c->s = SR.tmpl;
                c->s.conn_fd = fd;
                snprintf(c->s.device_ip, sizeof(c->s.device_ip), "%s", ip);
                pthread_mutex_init(&c->send_mu, NULL);
                pthread_t th;
                pthread_attr_t a;
                pthread_attr_init(&a);
                pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
                pthread_attr_setstacksize(&a, 1024 * 1024);
                if (pthread_create(&th, &a, sr_conn_thread, c) != 0) { close(fd); free(c); }
                pthread_attr_destroy(&a);
            }
        }
        if (console_open && (p[1].revents & (POLLIN | POLLHUP))) {
            char line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line) - 1);
            if (n <= 0) { console_open = 0; continue; }
            line[n] = '\0';
            char *save = NULL;
            for (char *t = strtok_r(line, "\n", &save); t; t = strtok_r(NULL, "\n", &save)) {
                size_t k = strlen(t);
                while (k && (t[k - 1] == '\r' || t[k - 1] == ' ')) t[--k] = '\0';
                if (k) sr_console_line(t);
            }
        }
    }
}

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
 *   --router      many gateways at once, messages to and from devices by name (see "Router
 *                 mode" above); with --console: /send DEVICE TEXT, /list
 *   --echo        (router) answer every device message with "echo: <text>"
 *   --queue N, --queue-ttl S   (router) replies waiting for a connection (default 16, 30 s)
 *   --outbox N    (router) records waiting to be sent on one connection before it counts as stuck
 *                 and is closed (default 256)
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
    int         router = 0;
#ifdef USE_KECCAK_HW
    /* route liboqs SHA-3/SHAKE (ML-KEM, ML-DSA) through the FPGA; must precede any OQS_* call */
    oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
#endif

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
        else if (!strcmp(argv[i], "--open-stream") && i + 1 < argc && g_rv2_ntypes < 4) g_rv2_types[g_rv2_ntypes++] = argv[++i];
        else if (!strcmp(argv[i], "--policy") && i + 1 < argc) g_srv_policy = argv[++i];
        else if (!strcmp(argv[i], "--route-to") && i + 1 < argc) g_route_to = argv[++i];
        else if (!strcmp(argv[i], "--synth"))       g_synth = 1;
        else if (!strcmp(argv[i], "--synth-seed") && i + 1 < argc)    g_synth_seed = (uint64_t)atoll(argv[++i]);
        else if (!strcmp(argv[i], "--synth-episode") && i + 1 < argc) g_synth_episode = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--synth-speed") && i + 1 < argc)   g_synth_speed = atof(argv[++i]);
        else if (!strcmp(argv[i], "--no-streams"))  g_rv2_streams = 0;   /* act like device firmware without the stream layer (tests) */
        else if (!strcmp(argv[i], "--open-undefined") && i + 1 < argc && g_rv2_ntypes < 4) { g_rv2_undef[g_rv2_ntypes] = 1; g_rv2_types[g_rv2_ntypes++] = argv[++i]; }
        else if (!strcmp(argv[i], "--router"))    router = 1;
        else if (!strcmp(argv[i], "--echo"))      SR.echo = 1;
        else if (!strcmp(argv[i], "--queue") && i + 1 < argc)     SR.qmax = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--outbox") && i + 1 < argc)    { SR.outmax = atoi(argv[++i]); if (SR.outmax < 1) SR.outmax = 1; }
        else if (!strcmp(argv[i], "--queue-ttl") && i + 1 < argc) SR.qttl = (uint32_t)(atof(argv[++i]) * 1000.0);
        else                                      port = atoi(argv[i]);
    }
    g_rv2_device = (l2_spec != NULL);   /* --l2: this peer plays the device */
    if (router) g_rv2_streams = 0;      /* router sessions carry route-labelled records, no stream layer */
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
    printf("║    SERVER  —  %-22s ║\n", router ? "router (accepts)" : l2_spec ? "layer 2 (dials)" : dial_port ? "TCP client (dials)" : "TCP server (accepts)");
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

    if (router) {
        int rrc = server_router(&s, port, g_console);
        sodium_memzero(s.id_sk, sizeof(s.id_sk));
        return rrc;
    }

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
