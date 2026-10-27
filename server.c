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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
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

static int send_encrypted_payload(srv_ctx_t *s, const char *plaintext_str) {
        printf("\n  [SRV] →  Sending encrypted payload (seq=%llu): \"%s\"\n",
            (unsigned long long)s->sess.seq_num_enc, plaintext_str);

    uint8_t plaintext[MAX_PAYLOAD];
    size_t  pt_len = strlen(plaintext_str);
    if (pt_len > MAX_PAYLOAD) pt_len = MAX_PAYLOAD;
    memcpy(plaintext, plaintext_str, pt_len);

    uint8_t ct[MAX_PAYLOAD + STUB_TAG_SIZE];
    size_t  ct_len;

    /*
     * aead_encrypt uses and then increments sess.seq_num (TX counter).
     * We do NOT touch rx_seq here.
     */
    if (aead_encrypt(&s->sess, plaintext, pt_len, ct, &ct_len, NULL, 0) != CRYPTO_OK) {
        log_err("aead_encrypt failed");
        return -1;
    }

    uint8_t  frame_payload[8 + 4 + MAX_PAYLOAD + STUB_TAG_SIZE];
    uint64_t seq  = s->sess.seq_num_enc - 1;   /* incremented inside aead_encrypt */
    uint32_t clen = (uint32_t)ct_len;
    memcpy(frame_payload,      &seq,  8);
    memcpy(frame_payload + 8,  &clen, 4);
    memcpy(frame_payload + 12, ct, ct_len);

    if (net_send_frame(s->conn_fd, MSG_ENCRYPTED_PAYLOAD,
                       frame_payload, 12 + ct_len) < 0) return -1;
    hex_dump("Ciphertext", ct, ct_len);
    return 0;
}

static int recv_encrypted_payload(srv_ctx_t *s,
                                   uint8_t *req_buf, size_t req_buf_size,
                                   size_t *req_len_out)
{
    uint8_t    buf[8 + 4 + MAX_PAYLOAD + STUB_TAG_SIZE];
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

    if (type != MSG_ENCRYPTED_PAYLOAD) {
        fprintf(stderr, "  [SRV] Unexpected msg 0x%02X in data phase\n", (unsigned)type);
        return -1;
    }

    uint64_t seq;
    uint32_t ct_len;
    memcpy(&seq,    buf,     8);
    memcpy(&ct_len, buf + 8, 4);

    uint8_t plaintext[MAX_PAYLOAD];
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
    uint64_t saved_tx_seq = s->sess.seq_num_enc;
    s->sess.seq_num_dec = seq;   /* point build_nonce at the sender's seq */

    if (aead_decrypt(&s->sess, buf + 12, ct_len, plaintext, &pt_len, NULL, 0) != CRYPTO_OK) {
        s->sess.seq_num_enc = saved_tx_seq;   /* restore on failure too */
        log_err("aead_decrypt failed");
        return -1;
    }

    /* aead_decrypt incremented seq_num past the RX value; save it, then
     * restore the TX counter so the next send uses the correct TX nonce. */
    s->rx_seq       = s->sess.seq_num_dec;   /* = wire_seq + 1 */
    s->sess.seq_num_enc = saved_tx_seq;      /* restore TX counter */

    plaintext[pt_len] = '\0';
    printf("  [SRV] ←  Received encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)seq, plaintext);
    return 0;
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

static int request_rekey(srv_ctx_t *s,
                          wire_kem_mode_t new_kem, wire_sig_mode_t new_sig,
                          uint8_t reason)
{
    printf("\n  ┌─  REKEY FLOW (risk escalation) ──────────────────────┐\n");
    log_info("Escalating modes due to risk trigger...");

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
    if (recv_expect(s, MSG_REKEY_ACK, &ack, sizeof(ack), NULL) < 0) return -1;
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

static int data_loop(srv_ctx_t *s) {
    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop — Ctrl-C to stop)\n");
    printf("══════════════════════════════════════\n");

    for (int round = 1; ; round++) {
        uint8_t req_buf[sizeof(msg_rekey_request_t)];
        size_t  req_len = 0;
        int rc = recv_encrypted_payload(s, req_buf, sizeof(req_buf), &req_len);
        if (rc == 1) {
            if (handle_rekey_request(s, req_buf, req_len) < 0) return -1;
            continue;
        } else if (rc < 0) {
            return -1;
        }

        char reply[64];
        snprintf(reply, sizeof(reply), "Server ACK — round %d", round);
        if (send_encrypted_payload(s, reply) < 0) return -1;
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
int main(int argc, char *argv[]) {
    int port = DEFAULT_PORT;
    int rc = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay live when redirected to a file / pipe */
    if (argc > 1) port = atoi(argv[1]);

    printf("╔══════════════════════════════════════╗\n");
    printf("║    SERVER  —  TCP server              ║\n");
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
            return 1;
        }
    }
    printf("  Loaded Server identity (Classical + PQ); baked-in CA trust anchor ✓\n");
    trust_set_trace(stdout);   /* from here on, narrate every certificate check in the handshake log */
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);   /* skip the full key / PEM dumps (PQ certs are ~5.4 KB) */
    printf("  Listening on port %d ...\n", port);

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(listen_fd, BACKLOG) < 0) { perror("listen"); return 1; }

    struct sockaddr_in peer_addr;
    socklen_t peer_len = sizeof(peer_addr);
    int conn_fd = accept(listen_fd, (struct sockaddr *)&peer_addr, &peer_len);
    if (conn_fd < 0) { perror("accept"); return 1; }

    char peer_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer_addr.sin_addr, peer_ip, sizeof(peer_ip));
    printf("  Connection from %s:%u\n\n", peer_ip, ntohs(peer_addr.sin_port));
    close(listen_fd);

    /* s was declared and its Gateway trust anchors loaded above, before
     * accept(); fill in the per-connection fields now. */
    s.conn_fd = conn_fd;
    s.state   = SRV_STATE_SEND_GATEWAY_HELLO;
    strncpy(s.device_ip, peer_ip, sizeof(s.device_ip) - 1);

    if (run_handshake(&s) < 0) {
        log_err("Handshake failed — closing"); rc = 1; goto cleanup;
    }

    if (data_loop(&s) < 0) {
        log_err("Data loop error"); rc = 1;
    }

cleanup:
    session_destroy(&s.sess);
    close(conn_fd);
    printf("\n  [SRV] Session ended.\n");
    return rc;
}