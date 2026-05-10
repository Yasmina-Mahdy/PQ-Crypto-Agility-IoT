/*
 * server.c — Remote Server node
 *
 * Implements the Server side of the Gateway <-> Server handshake.
 * The Server initiates the connection to the Gateway (TCP client),
 * and drives steps 1, 4, 6, 8, 10, 13, 14 of the sequence diagram.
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
 *  Step 10  : [Server → GW]     Signed Certificate
 *  Step 11  : [GW internal]     Verify Server signature
 *  Step 12  : [GW → Server]     Signed Certificate  (Local CA)
 *  Step 13  : [Server internal] Verify Gateway signature
 *  Step 14  : [Server → GW]     Finished with HMAC proof
 *  Step 15  : [GW → Server]     Finished with HMAC proof
 *  Loop     :                   Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                   Risk escalation → rekey
 *
 * Build:
 *   gcc -Wall -Wextra -o server server.c -I. -I./session-management -I./risk_engine/include -I./Crypto/include -I./extern/liboqs/build/include
 *
 * Usage:
 *   ./server <gateway_ip> [port]
 *   e.g.  ./server 192.168.1.10 9000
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
#include "risk_engine/include/risk_engine.h"

/* ── Stub helpers ────────────────────────────────────────────────────── */
static void stub_fill(uint8_t *buf, size_t len, uint8_t val) {
    for (size_t i = 0; i < len; i++) buf[i] = val;
}

static void build_risk_session_id(const uint8_t *session_id, char out[16]) {
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 7; i++) {
        out[i * 2]     = hex[(session_id[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[session_id[i] & 0x0F];
    }
    out[14] = '\0';
}

static wire_kem_mode_t map_risk_kem_mode(risk_kem_mode_t mode) {
    return (mode == CRYPTO_MODE_PQ) ? KEM_PQ : KEM_CLASSICAL;
}

static wire_sig_mode_t map_risk_sig_mode(risk_kem_mode_t mode) {
    return (mode == CRYPTO_MODE_PQ) ? SIG_PQ : SIG_CLASSICAL;
}

static int stub_supports_pq(void) {
    return (STUB_PK_SIZE >= KYBER768_PK_SIZE) &&
           (STUB_CT_SIZE >= KYBER768_CT_SIZE) &&
           (STUB_SIG_SIZE >= DILITHIUM_SIG_SIZE);
}

/* ── Configuration ───────────────────────────────────────────────────── */
#define DEFAULT_PORT  9000
#define DEFAULT_HOST  "127.0.0.1"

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
    uint8_t         local_sk[STUB_PK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /* Server's own signing keypair */
    uint8_t         sig_pk[STUB_SIG_SIZE / 2];
    uint8_t         sig_sk[STUB_SIG_SIZE / 2];

    /* Session ID (assigned by gateway in step 3) */
    uint8_t         session_id[STUB_SESSION_ID_SIZE];

    /* Risk engine session tracking */
    char            device_id[64];
    char            device_ip[INET_ADDRSTRLEN];
    char            risk_session_id[16];
    int             risk_session_active;
    long            last_risk_score_ts;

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
    s->kem_mode = KEM_CLASSICAL;
    s->sig_mode = SIG_CLASSICAL;

    msg_gateway_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version       = PROTO_VERSION;
    hello.supported_kem = s->kem_mode;
    hello.supported_sig = s->sig_mode;
    /* generate server's (peer) handshake nonce and include it */
    if (generate_nonce(s->nonce_peer) != CRYPTO_OK) return -1;
    memcpy(hello.nonce, s->nonce_peer, NONCE_SIZE);
    log_info("Server nonce generated");
    hex_dump("Server nonce", s->nonce_peer, NONCE_SIZE);
    fflush(stdout);

    if (NET_SEND(s->conn_fd, MSG_GATEWAY_HELLO, &hello) < 0) return -1;
    log_info("GatewayHello (supported algorithms) sent");
    printf("    version        : %u\n", hello.version);
    printf("    supported KEM  : %s\n", hello.supported_kem == KEM_PQ ? "PQ (Kyber-768)" : "Classical (X25519)");
    printf("    supported SIG  : %s\n", hello.supported_sig == SIG_PQ ? "PQ (Dilithium)"  : "Classical (ECDSA)");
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
    build_risk_session_id(s->sess.session_id, s->risk_session_id);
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

    if (kdf_derive(&s->sess, s->shared_secret, STUB_SHARED_SIZE,
                   s->nonce_gw, s->nonce_peer, PARTY_PEER) != CRYPTO_OK) {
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
    log_step(10, "Send Signed Certificate  [Server → Gateway]");

    msg_signed_certificate_t msg;
    size_t sig_len;

    uint8_t cert_buf[STUB_CERT_SIZE];
    stub_fill(cert_buf, STUB_CERT_SIZE, 0xAA);
    memcpy(cert_buf, s->sig_pk, sizeof(s->sig_pk));
    memcpy(msg.certificate, cert_buf, STUB_CERT_SIZE);

    if (sign(&s->sess,
             msg.certificate, STUB_CERT_SIZE,
             s->sig_sk,
             msg.signature, &sig_len) != CRYPTO_OK) {
        log_err("sign failed");
        return -1;
    }

    if (NET_SEND(s->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    hex_dump("Server certificate sent", msg.certificate, STUB_CERT_SIZE);
    hex_dump("Server signature sent",   msg.signature,   STUB_SIG_SIZE);
    transcript_update(s, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg));
    return 0;
}

static int step12_13_recv_verify_cert(srv_ctx_t *s) {
    msg_signed_certificate_t msg;
    size_t len;
    if (recv_expect(s, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg), &len) < 0) return -1;

    log_step(12, "Receive Signed Certificate  [Gateway → Server]");
    hex_dump("Gateway certificate", msg.certificate, STUB_CERT_SIZE);
    hex_dump("Gateway signature",   msg.signature,   STUB_SIG_SIZE);

    transcript_update(s, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg));

    log_step(13, "Verify Gateway signature  [Internal]");

    uint8_t gw_ca_pk[STUB_SIG_SIZE / 2];
    memcpy(gw_ca_pk, msg.certificate, sizeof(gw_ca_pk));

    if (verify(&s->sess,
               (uint8_t *)msg.certificate, STUB_CERT_SIZE,
               gw_ca_pk,
               (uint8_t *)msg.signature, STUB_SIG_SIZE) != CRYPTO_OK) {
        log_err("Gateway signature verification FAILED");
        return -1;
    }
    log_info("Gateway signature OK ✓");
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

    uint8_t plaintext[256];
    size_t  pt_len = strlen(plaintext_str);
    memcpy(plaintext, plaintext_str, pt_len);

    uint8_t ct[256 + STUB_TAG_SIZE];
    size_t  ct_len;

    /*
     * aead_encrypt uses and then increments sess.seq_num (TX counter).
     * We do NOT touch rx_seq here.
     */
    if (aead_encrypt(&s->sess, plaintext, pt_len, ct, &ct_len, NULL, 0) != CRYPTO_OK) {
        log_err("aead_encrypt failed");
        return -1;
    }

    uint8_t  frame_payload[8 + 4 + 256 + STUB_TAG_SIZE];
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
    uint8_t    buf[8 + 4 + 256 + STUB_TAG_SIZE];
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

    if ((req.new_kem_mode == KEM_PQ || req.new_sig_mode == SIG_PQ) && !stub_supports_pq()) {
        msg_rekey_ack_t nack = { .accepted = 0x00 };
        if (NET_SEND(s->conn_fd, MSG_REKEY_ACK, &nack) < 0) return -1;
        log_err("Rekey rejected: PQ modes not supported in stub build");
        return -1;
    }

    msg_rekey_ack_t ack = { .accepted = 0x01 };
    if (NET_SEND(s->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
    log_info("Rekey acknowledged by server");

    if (session_rekey(&s->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    s->kem_mode = req.new_kem_mode;
    s->sig_mode = req.new_sig_mode;

    if (step6_send_key_exchange(s)    < 0) return -1;
    if (step7_recv_key_exchange(s)    < 0) return -1;
    if (step8_derive_keys(s)          < 0) return -1;
    if (step10_send_cert(s)           < 0) return -1;
    if (step12_13_recv_verify_cert(s) < 0) return -1;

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

    if (step6_send_key_exchange(s)    < 0) return -1;
    if (step7_recv_key_exchange(s)    < 0) return -1;
    if (step8_derive_keys(s)          < 0) return -1;
    if (step10_send_cert(s)           < 0) return -1;
    if (step12_13_recv_verify_cert(s) < 0) return -1;

    msg_rekey_done_t done = { .active = 0x01 };
    if (NET_SEND(s->conn_fd, MSG_REKEY_DONE, &done) < 0) return -1;
    log_info("New session keys active ✓");
    printf("  └──────────────────────────────────────────────────────┘\n");
    return 0;
}

static int maybe_trigger_risk_rekey(srv_ctx_t *s) {
    if (!s->risk_session_active) return 0;

    RiskDecision d = risk_get_decision(s->risk_session_id);
    if (d.score_timestamp == 0 || d.score_timestamp == s->last_risk_score_ts)
        return 0;

    s->last_risk_score_ts = d.score_timestamp;

    wire_kem_mode_t new_kem = map_risk_kem_mode(d.recommended_mode);
    wire_sig_mode_t new_sig = map_risk_sig_mode(d.recommended_mode);

    if (new_kem == s->kem_mode && new_sig == s->sig_mode) return 0;

    if (d.rekey_required || new_kem != s->kem_mode || new_sig != s->sig_mode) {
        log_info("Risk engine triggered rekey");
        return request_rekey(s, new_kem, new_sig, 0x01);
    }
    return 0;
}

static int data_loop(srv_ctx_t *s) {
    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop)\n");
    printf("══════════════════════════════════════\n");

    for (int i = 0; i < 3; i++) {
        uint8_t req_buf[sizeof(msg_rekey_request_t)];
        size_t  req_len = 0;
        int rc = recv_encrypted_payload(s, req_buf, sizeof(req_buf), &req_len);
        if (rc == 1) {
            if (handle_rekey_request(s, req_buf, req_len) < 0) return -1;
            continue;
        } else if (rc < 0) {
            return -1;
        }

        const char *replies[] = {
            "Server ACK — packet 1 received",
            "Server ACK — packet 2 received",
            "Server ACK — packet 3 received",
        };
        if (send_encrypted_payload(s, replies[i]) < 0) return -1;

        if (maybe_trigger_risk_rekey(s) < 0) return -1;
    }
    return 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Top-level handshake
 * ════════════════════════════════════════════════════════════════════════ */
static int run_handshake(srv_ctx_t *s) {
    if (step1_send_gateway_hello(s) < 0) return -1;
    if (step3_recv_server_hello(s)  < 0) return -1;

    if (sig_keygen(&s->sess, s->sig_pk, s->sig_sk) != CRYPTO_OK) {
        log_err("sig_keygen failed");
        return -1;
    }

    if (step4_send_confirm_mode(s)        < 0) return -1;
    if (step6_send_key_exchange(s)        < 0) return -1;
    if (step7_recv_key_exchange(s)        < 0) return -1;
    if (step8_derive_keys(s)              < 0) return -1;
    if (step10_send_cert(s)               < 0) return -1;
    if (step12_13_recv_verify_cert(s)     < 0) return -1;
    if (step14_send_finished(s)           < 0) return -1;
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
    const char *host = DEFAULT_HOST;
    int         port = DEFAULT_PORT;
    int         risk_running = 0;
    int         rc = 0;

    if (argc > 1) host = argv[1];
    if (argc > 2) port = atoi(argv[2]);

    printf("╔══════════════════════════════════════╗\n");
    printf("║    SERVER  —  TCP client              ║\n");
    printf("╚══════════════════════════════════════╝\n");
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

    srv_ctx_t s;
    memset(&s, 0, sizeof(s));
    s.conn_fd = conn_fd;
    s.state   = SRV_STATE_SEND_GATEWAY_HELLO;
    strncpy(s.device_ip, host, sizeof(s.device_ip) - 1);
    snprintf(s.device_id, sizeof(s.device_id), "gateway-%s", host);

    if (risk_engine_init("risk_engine/config/risk_config.json", NULL) != 0) {
        log_err("risk_engine_init failed"); rc = 1; goto cleanup;
    }
    {
        risk_kem_mode_t modes[] = {CRYPTO_MODE_CLASSICAL, CRYPTO_MODE_PQ};
        risk_set_available_modes(modes, 2);
    }
    if (risk_engine_start() != 0) {
        log_err("risk_engine_start failed"); rc = 1; goto cleanup;
    }
    risk_running = 1;

    if (run_handshake(&s) < 0) {
        log_err("Handshake failed — closing"); rc = 1; goto cleanup;
    }

    if (risk_session_start(s.risk_session_id,
                           s.device_id,
                           s.device_ip,
                           TB2,
                           (long)time(NULL)) == 0) {
        s.risk_session_active = 1;
    } else {
        log_err("risk_session_start failed");
    }

    if (data_loop(&s) < 0) {
        log_err("Data loop error"); rc = 1;
    }

cleanup:
    if (s.risk_session_active) risk_session_end(s.risk_session_id, "normal");
    if (risk_running)          risk_engine_stop();
    session_destroy(&s.sess);
    close(conn_fd);
    printf("\n  [SRV] Session ended.\n");
    return rc;
}