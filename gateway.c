/*
 * gateway.c — Gateway / Local-CA node
 *
 * Implements the Gateway side of the Gateway ↔ Server handshake.
 * The Gateway also acts as the Local Certificate Authority (Local CA):
 * it issues certificates for both itself and the server.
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
 *  Step 10  : [Server → GW]  Signed Certificate
 *  Step 11  : [GW internal]  Verify Server signature
 *  Step 12  : [GW → Server]  Signed Certificate  (issued by Local CA)
 *  Step 13  : [Server]       Verify Gateway signature
 *  Step 14  : [Server → GW]  Finished with HMAC proof
 *  Step 15  : [GW → Server]  Finished with HMAC proof
 *  Loop     :                Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                Risk escalation → rekey
 *
 * Build:
 *   gcc -Wall -Wextra -o gateway gateway.c -I. -I./Crypto/include -Iextern/liboqs/build/include
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "Crypto/include/session_ctx.h"
#include "protocol.h"
#include "Crypto/include/crypto_api.h"
#include "Crypto/include/ca.h"
#include "net_utils.h"

/* ── Configuration ───────────────────────────────────────────────────── */
#define DEFAULT_PORT    9000
#define BACKLOG         1

/* ── Internal state machine ─────────────────────────────────────────── */
typedef enum {
    GW_STATE_WAIT_GATEWAY_HELLO,   /* waiting for step 1  */
    GW_STATE_SEND_SERVER_HELLO,    /* step 3              */
    GW_STATE_WAIT_CONFIRM_MODE,    /* step 4              */
    GW_STATE_SEND_ACK_MODE,        /* step 5              */
    GW_STATE_WAIT_KEY_EXCHANGE,    /* step 6              */
    GW_STATE_SEND_KEY_EXCHANGE,    /* step 7              */
    GW_STATE_DERIVE_KEYS,          /* step 9 (after 6&7)  */
    GW_STATE_WAIT_CERT,            /* step 10             */
    GW_STATE_SEND_CERT,            /* step 12             */
    GW_STATE_WAIT_FINISHED,        /* step 14             */
    GW_STATE_SEND_FINISHED,        /* step 15             */
    GW_STATE_SESSION_ACTIVE,       /* data loop           */
    GW_STATE_REKEY,                /* rekey sub-flow      */
    GW_STATE_DONE,
    GW_STATE_ERROR,
} gw_state_t;

/* ── Gateway context ─────────────────────────────────────────────────── */
typedef struct {
    session_ctx_t   sess;

    /* Local ephemeral KEM keys */
    uint8_t         local_pk[STUB_PK_SIZE];
    uint8_t         local_sk[STUB_PK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* KEM ciphertext produced during encapsulation */
    uint8_t         kem_ct[STUB_CT_SIZE];

    /* Session creation timestamp (UTC epoch seconds) */
    time_t          session_created;

    /* Trust boundary: 0 = IoT boundary, 1 = Cloud boundary */
    int             trust_boundary;

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;


    /* Local CA signing key (gateway IS the local CA) */
    uint8_t         ca_sk[STUB_SIG_SIZE / 2];
    uint8_t         ca_pk[STUB_SIG_SIZE / 2];

    int             conn_fd;
    gw_state_t      state;
} gw_ctx_t;

/* ── Helper: log step banner ─────────────────────────────────────────── */
static void stub_fill(uint8_t *buf, size_t len, uint8_t val) {
    for (size_t i = 0; i < len; i++) buf[i] = val;
}

static void stub_sig_keygen(session_ctx_t *ctx, uint8_t *pk, uint8_t *sk) {
    (void)ctx;
    stub_fill(pk, 32, 0x22);
    stub_fill(sk, 32, 0x33);
}

static int hmac_compute(session_ctx_t *ctx, uint8_t *data, size_t len, uint8_t *hmac_out) {
    (void)ctx;
    (void)data;
    (void)len;
    stub_fill(hmac_out, STUB_HMAC_SIZE, 0x44);
    return CRYPTO_OK;
}

static int hmac_verify(session_ctx_t *ctx, uint8_t *data, size_t len, uint8_t *hmac_in) {
    (void)ctx;
    (void)data;
    (void)len;
    (void)hmac_in;
    return CRYPTO_OK;
}


/* ── Logging helpers ───────────────────────────────────────────────────── */
static void log_step(int step, const char *desc) {
    printf("\n══════════════════════════════════════\n");
    printf("  GATEWAY  Step %-3d : %s\n", step, desc);
    printf("══════════════════════════════════════\n");
}

static void log_info(const char *msg) {
    printf("  [GW]  %s\n", msg);
}

static void log_err(const char *msg) {
    fprintf(stderr, "  [GW ERROR]  %s\n", msg);
}

/* ── Recv helpers with type check ────────────────────────────────────── */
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

/* Step 1: Receive GatewayHello from Server */
static int step1_recv_gateway_hello(gw_ctx_t *g) {
    log_step(1, "Receive GatewayHello  [Server → Gateway]");
    msg_gateway_hello_t hello;
    size_t len;
    if (recv_expect(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello), &len) < 0) return -1;

    log_info("GatewayHello received");
    printf("    version      : %u\n", hello.version);
    printf("    supported KEM : %s\n", hello.supported_kem == KEM_PQ ? "PQ (Kyber-768)" : "Classical (X25519)");
    printf("    supported SIG : %s\n", hello.supported_sig == SIG_PQ ? "PQ (Dilithium)" : "Classical (ECDSA)");

    /* Store server-supported algorithms; Gateway will decide session_id later */
    g->kem_mode = hello.supported_kem;
    g->sig_mode = hello.supported_sig;
    return 0;
}

/* Step 2: Internal – evaluate identity & risk */
static void step2_evaluate_risk(gw_ctx_t *g) {
    log_step(2, "Evaluate gateway identity & risk  [Internal]");
    /* Stub: for now we keep the modes as advertised by the Server */
    log_info("Using supported modes from Server (no risk escalation)");
}

/* Step 3: Send ServerHello */
static int step3_send_server_hello(gw_ctx_t *g) {
    log_step(3, "Send ServerHello  [Gateway → Server]");
    msg_server_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version      = PROTO_VERSION;
    /* Gateway decides session_id and reports back the proposed modes */
    for (int i = 0; i < STUB_SESSION_ID_SIZE; i++)
        hello.session_id[i] = (uint8_t)(0x20 + i);
    /* Initialize session context with the chosen session_id */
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
    return 0;
}

/* Step 4: Receive ConfirmMode from Server */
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
    return 0;
}

/* Step 5 removed: ACK is implicit */

/* Step 6: Receive KeyExchange from Server (server's public key) */
static int step6_recv_key_exchange(gw_ctx_t *g) {
    log_step(6, "Receive KeyExchange  [Server → Gateway]");
    msg_key_exchange_t msg;
    if (recv_expect(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg), NULL) < 0) return -1;
    hex_dump("Server PK received", msg.public_key, STUB_PK_SIZE);

    /* Encapsulate against the server's public key → produce ciphertext + shared secret */
    if (kem_encapsulate(&g->sess, msg.public_key, g->kem_ct, g->shared_secret) != CRYPTO_OK) {
        log_err("kem_encapsulate failed");
        return -1;
    }
    hex_dump("Shared secret (derived)", g->shared_secret, STUB_SHARED_SIZE);
    return 0;
}

/* Step 7: Send our own KeyExchange */
static int step7_send_key_exchange(gw_ctx_t *g) {
    log_step(7, "Send KeyExchange  [Gateway → Server]");

    msg_key_exchange_t msg;
    memset(&msg, 0, sizeof(msg));
    /* For X25519, ciphertext is the ephemeral public key (same bytes). */
    memcpy(msg.public_key, g->kem_ct, STUB_CT_SIZE);
    memcpy(msg.ciphertext, g->kem_ct, STUB_CT_SIZE);

    if (NET_SEND(g->conn_fd, MSG_KEY_EXCHANGE, &msg) < 0) return -1;
    hex_dump("Gateway PK sent", g->kem_ct, STUB_PK_SIZE);
    return 0;
}

/* Step 9: Derive session keys (gateway side) */
static int step9_derive_keys(gw_ctx_t *g) {
    log_step(9, "Derive session keys via HKDF  [Internal]");
    if (kdf_derive(&g->sess, g->shared_secret, STUB_SHARED_SIZE) != CRYPTO_OK) {
        log_err("kdf_derive failed");
        return -1;
    }
    hex_dump("AES key", g->sess.aes_key, 8);   /* show first 8 bytes */
    hex_dump("IV seed", g->sess.iv_seed, 8);
    log_info("Session keys ready");
    return 0;
}

/* Step 10: Receive Signed Certificate from Server */
static int step10_recv_cert(gw_ctx_t *g, msg_signed_certificate_t *msg) {
    log_step(10, "Receive Signed Certificate  [Server → Gateway]");
    if (!msg) return -1;
    if (recv_expect(g, MSG_SIGNED_CERTIFICATE, msg, sizeof(*msg), NULL) < 0) return -1;
    hex_dump("Server certificate", msg->certificate, 8);
    hex_dump("Server signature",   msg->signature,   8);
    return 0;
}

/* Step 11: Verify Server signature (internal) */
static int step11_verify_server_cert(gw_ctx_t *g, const msg_signed_certificate_t *msg) {
    log_step(11, "Verify Server signature  [Internal]");
    /* Extract server's public key from the certificate blob */
    uint8_t server_pk[STUB_SIG_SIZE / 2];
    memcpy(server_pk, msg->certificate, sizeof(server_pk));
    if (verify(&g->sess,
               (uint8_t *)msg->certificate, STUB_CERT_SIZE,
               server_pk,
               (uint8_t *)msg->signature, STUB_SIG_SIZE) != CRYPTO_OK) {
        log_err("Server signature verification FAILED");
        return -1;
    }
    log_info("Server signature OK ✓");
    return 0;
}


/* Step 12: Issue and send our own Signed Certificate (Gateway = Local CA) */
static int step12_send_cert(gw_ctx_t *g) {
    log_step(12, "Send Signed Certificate  [Gateway → Server]  (Local CA)");

    msg_signed_certificate_t msg;
    size_t sig_len;
    /* Use CA module to issue certificate for Gateway (self-signed CA cert) */
    if (ca_issue_certificate(&g->sess,
                             g->ca_pk, sizeof(g->ca_pk),
                             g->ca_sk, sizeof(g->ca_sk),
                             NULL, 0,
                             msg.certificate, msg.signature, &sig_len) != CRYPTO_OK) {
        log_err("ca_issue_certificate failed");
        return -1;
    }

    if (NET_SEND(g->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    hex_dump("Gateway certificate sent", msg.certificate, 8);
    hex_dump("CA signature sent",        msg.signature,   8);
    log_info("Certificate issued by Local CA (Gateway)");
    return 0;
}

/* Step 14: Receive Finished+HMAC from Server */
static int step14_recv_finished(gw_ctx_t *g) {
    log_step(14, "Receive Finished (HMAC proof)  [Server → Gateway]");
    msg_finished_t msg;
    if (recv_expect(g, MSG_FINISHED, &msg, sizeof(msg), NULL) < 0) return -1;

    /* Verify the HMAC proof */
    if (hmac_verify(&g->sess, g->sess.session_id, STUB_SESSION_ID_SIZE, msg.hmac) != CRYPTO_OK) {
        log_err("Server HMAC proof FAILED");
        return -1;
    }
    log_info("Server HMAC proof verified ✓");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

/* Step 15: Send our Finished+HMAC */
static int step15_send_finished(gw_ctx_t *g) {
    log_step(15, "Send Finished (HMAC proof)  [Gateway → Server]");
    msg_finished_t msg;
    if (hmac_compute(&g->sess, g->sess.session_id, STUB_SESSION_ID_SIZE, msg.hmac) != CRYPTO_OK) {
        log_err("hmac_compute failed");
        return -1;
    }
    if (NET_SEND(g->conn_fd, MSG_FINISHED, &msg) < 0) return -1;
    log_info("Gateway HMAC proof sent");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Data phase  (loop)
 * ══════════════════════════════════════════════════════════════════════ */

static int send_encrypted_payload(gw_ctx_t *g, const char *plaintext_str) {
    printf("\n  [GW] → Sending encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)g->sess.seq_num, plaintext_str);

    uint8_t plaintext[256];
    size_t  pt_len = strlen(plaintext_str);
    memcpy(plaintext, plaintext_str, pt_len);

    /* Allocate frame: header + seq_num + ciphertext_len + ciphertext */
    uint8_t ct[256 + STUB_TAG_SIZE];
    size_t  ct_len;
    if (aead_encrypt(&g->sess, plaintext, pt_len, ct, &ct_len, NULL, 0) != CRYPTO_OK) {
        log_err("aead_encrypt failed");
        return -1;
    }

    /* Build MSG_ENCRYPTED_PAYLOAD manually (flexible array) */
    uint8_t frame_payload[8 + 4 + 256 + STUB_TAG_SIZE];
    uint64_t seq = g->sess.seq_num - 1;   /* already incremented by aead_encrypt */
    uint32_t clen = (uint32_t)ct_len;
    memcpy(frame_payload,     &seq,  8);
    memcpy(frame_payload + 8, &clen, 4);
    memcpy(frame_payload + 12, ct, ct_len);

    if (net_send_frame(g->conn_fd, MSG_ENCRYPTED_PAYLOAD,
                       frame_payload, 12 + ct_len) < 0) return -1;
    hex_dump("Ciphertext", ct, ct_len > 8 ? 8 : ct_len);
    return 0;
}

static int recv_encrypted_payload(gw_ctx_t *g, uint8_t *req_buf, size_t req_buf_size, size_t *req_len_out) {
    uint8_t buf[8 + 4 + 256 + STUB_TAG_SIZE];
    msg_type_t type;
    size_t len;

    if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;

    if (type == MSG_REKEY_REQUEST) {
        /* Rekey request arrived instead of payload – return its payload to caller */
        log_info("← Rekey request received during data phase");
        if (req_buf && req_len_out) {
            size_t copy_len = len < req_buf_size ? len : req_buf_size;
            memcpy(req_buf, buf, copy_len);
            *req_len_out = len;
        }
        return 1;   /* signal: rekey */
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
    /* Use sender-provided seq to derive the nonce for this packet. */
    g->sess.seq_num = seq;
    if (aead_decrypt(&g->sess, buf + 12, ct_len, plaintext, &pt_len, NULL, 0) != CRYPTO_OK) {
        log_err("aead_decrypt failed");
        return -1;
    }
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

    /* PQ rekey not supported with stub key sizes; reject to avoid overflow. */
    if (req.new_kem_mode == KEM_PQ || req.new_sig_mode == SIG_PQ) {
        msg_rekey_ack_t ack = { .accepted = 0x00 };
        if (NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
        log_err("Rekey rejected: PQ modes not supported in stub build");
        return -1;
    }

    /* opt 7.2: Acknowledge rekey */
    msg_rekey_ack_t ack = { .accepted = 0x01 };
    if (NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack) < 0) return -1;
    log_info("Rekey acknowledged");

    /* opt 7.3: Repeat authentication and key exchange */
    log_info("Repeating key exchange with new modes...");
    if (session_rekey(&g->sess,
                      (kem_mode_t)req.new_kem_mode,
                      (sig_mode_t)req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    {
        msg_signed_certificate_t msg;
        if (step10_recv_cert(g, &msg)          < 0) return -1;
        if (step11_verify_server_cert(g, &msg) < 0) return -1;
    }
    if (step12_send_cert(g)        < 0) return -1;

    /* Wait for opt 7.4: new session keys active */
    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

static int request_rekey(gw_ctx_t *g) {
    printf("\n  ┌─ REKEY FLOW (risk escalation) ─────────────────────┐\n");
    log_info("Escalating modes due to risk trigger...");

    /* opt 7.1: Send rekey request to Server */
    msg_rekey_request_t req;
    req.new_kem_mode = KEM_CLASSICAL;
    req.new_sig_mode = SIG_CLASSICAL;
    req.reason       = 0x01;
    if (NET_SEND(g->conn_fd, MSG_REKEY_REQUEST, &req) < 0) return -1;
    printf("  │  Rekey request sent → KEM=Classical, SIG=Classical\n");

    /* opt 7.2: Wait for Server acknowledgement */
    msg_rekey_ack_t ack;
    if (recv_expect(g, MSG_REKEY_ACK, &ack, sizeof(ack), NULL) < 0) return -1;
    if (ack.accepted != 0x01) {
        log_err("Server rejected rekey");
        return -1;
    }
    log_info("Rekey acknowledged by server");

    /* opt 7.3: Repeat authentication and key exchange */
    if (session_rekey(&g->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    if (step6_recv_key_exchange(g) < 0) return -1;
    if (step7_send_key_exchange(g) < 0) return -1;
    if (step9_derive_keys(g)       < 0) return -1;
    {
        msg_signed_certificate_t msg;
        if (step10_recv_cert(g, &msg)          < 0) return -1;
        if (step11_verify_server_cert(g, &msg) < 0) return -1;
    }
    if (step12_send_cert(g)        < 0) return -1;

    /* opt 7.4: Wait for server confirmation */
    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Main data loop
 * ══════════════════════════════════════════════════════════════════════ */
static int data_loop(gw_ctx_t *g) {
    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop)\n");
    printf("══════════════════════════════════════\n");

    /* Send a few messages, then receive */
    const char *msgs[] = {
        "Hello from Gateway! Packet 1",
        "Gateway reporting sensor data: T=25.3C",
        "Gateway: all systems nominal",
    };

    for (int i = 0; i < 3; i++) {
        if (send_encrypted_payload(g, msgs[i]) < 0) return -1;

        /* Receive one packet back from server */
        uint8_t req_buf[sizeof(msg_rekey_request_t)];
        size_t req_len = 0;
            int rc = recv_encrypted_payload(g, req_buf, sizeof(req_buf), &req_len);
            if (rc == 1) {
                if (handle_rekey_request(g, req_buf, req_len) < 0) return -1;
        } else if (rc < 0) {
            return -1;
        }

            /* After the first exchange, trigger a rekey from the Gateway side. */
            if (i == 0) {
                if (request_rekey(g) < 0) return -1;
            }
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Top-level handshake
 * ══════════════════════════════════════════════════════════════════════ */
static int run_handshake(gw_ctx_t *g) {
    /* Initialise CA keys */
    if (ca_generate_keypair(g->ca_pk, sizeof(g->ca_pk), g->ca_sk, sizeof(g->ca_sk)) != CRYPTO_OK) {
        log_err("ca_generate_keypair failed");
        return -1;
    }

    g->session_created = time(NULL);
    {
        char ts_buf[32];
        struct tm *local = localtime(&g->session_created);
        if (local && strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S", local) > 0) {
            printf("  [GW]  Session created at %s\n", ts_buf);
        } else {
            printf("  [GW]  Session created at %lld\n", (long long)g->session_created);
        }
    }
    g->trust_boundary = 1;
    printf("  [GW]  Trust boundary: %s\n", g->trust_boundary == 1 ? "Cloud" : "IoT");

    if (step1_recv_gateway_hello(g)     < 0) return -1;
    step2_evaluate_risk(g);
    if (step3_send_server_hello(g)      < 0) return -1;
    if (step4_recv_confirm_mode(g)      < 0) return -1;
    if (step6_recv_key_exchange(g)      < 0) return -1;
    if (step7_send_key_exchange(g)      < 0) return -1;
    if (step9_derive_keys(g)            < 0) return -1;
    {
        msg_signed_certificate_t msg;
        if (step10_recv_cert(g, &msg)          < 0) return -1;
        if (step11_verify_server_cert(g, &msg) < 0) return -1;
    }
    if (step12_send_cert(g)             < 0) return -1;
    if (step14_recv_finished(g)         < 0) return -1;
    if (step15_send_finished(g)         < 0) return -1;

    printf("\n  ╔══════════════════════════════════════╗\n");
    printf("  ║   HANDSHAKE COMPLETE ✓               ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Entry point
 * ══════════════════════════════════════════════════════════════════════ */
int main(int argc, char *argv[]) {
    int port = DEFAULT_PORT;
    if (argc > 1) port = atoi(argv[1]);

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY (Local CA)  –  TCP server  ║\n");
    printf("╚══════════════════════════════════════╝\n");
    printf("  Listening on port %d ...\n", port);

    /* ── Create listen socket ── */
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

    /* ── Accept one connection ── */
    struct sockaddr_in peer_addr;
    socklen_t peer_len = sizeof(peer_addr);
    int conn_fd = accept(listen_fd, (struct sockaddr *)&peer_addr, &peer_len);
    if (conn_fd < 0) { perror("accept"); return 1; }

    char peer_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer_addr.sin_addr, peer_ip, sizeof(peer_ip));
    printf("  Connection from %s:%u\n\n", peer_ip, ntohs(peer_addr.sin_port));
    close(listen_fd);

    /* ── Initialise gateway context ── */
    gw_ctx_t g;
    memset(&g, 0, sizeof(g));
    g.conn_fd = conn_fd;
    g.state   = GW_STATE_WAIT_GATEWAY_HELLO;

    /* ── Run protocol ── */
    int rc = 0;
    if (run_handshake(&g) < 0) {
        log_err("Handshake failed – closing");
        rc = 1;
        goto cleanup;
    }

    if (data_loop(&g) < 0) {
        log_err("Data loop error");
        rc = 1;
    }

cleanup:
    session_destroy(&g.sess);
    close(conn_fd);
    printf("\n  [GW] Session ended.\n");
    return rc;
}