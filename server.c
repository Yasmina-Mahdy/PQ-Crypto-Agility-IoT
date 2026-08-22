/*
 * server.c — Remote Server node
 *
 * Implements the Server side of the Gateway <-> Server handshake.
 * The Server drives steps 1, 4, 6, 8, 10, 13, 14 of the sequence diagram.
 *
 * The Server has NO ca.h/X.509 library dependency at all — the Gateway is
 * the only node that links ca.h (see gateway.c, ca/include/ca.h). The
 * Server's own long-term identity is a raw keypair from sig_keygen()
 * (Crypto/include/crypto_api.h — liboqs/libsodium directly), submitted to
 * the Gateway as a CSR. The Gateway proves its own identity by sending its
 * CA's real self-signed X.509 root cert — the Server reads just enough of
 * the DER (a small hand-rolled TLV reader, not a real ASN.1 library) to pull
 * out the TBSCertificate bytes and the signatureValue, then checks the
 * signature with a single crypto_api verify() call against the CA's public
 * key, which it's pre-provisioned with out-of-band (see main()'s
 * GATEWAY_PUBKEY_FILE_* loading).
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
 *  Step 10  : [Server → GW]     CSR (Server's raw public key, not a self-issued cert)
 *  Step 12a : [GW → Server]     CA root cert (self-signed X.509, built once at startup)
 *  Step 12b : [GW → Server]     Signed Certificate  (issued by Local CA, for the Server's CSR)
 *  Step 13  : [Server internal] Verify CA root cert's self-signature (hand-rolled DER
 *                                reader + crypto_api verify(), no ca.h/X.509 library)
 *  Step 14  : [Server → GW]     Finished with HMAC proof
 *  Step 15  : [GW → Server]     Finished with HMAC proof
 *  Loop     :                   Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                   Risk escalation → rekey
 *
 * Build:
 *   gcc -Wall -Wextra -o server server.c -I. -I./session-management -I./risk_engine/include -I./Crypto/include -I./extern/liboqs/build/include
 *
 * Usage:
 *   ./server [port]
 *   e.g.  ./server 9000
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

/* ── Stub helpers ────────────────────────────────────────────────────── */
static int stub_supports_pq(void) {
    return (STUB_PK_SIZE     >= KYBER768_PK_SIZE)  &&
           (STUB_CT_SIZE     >= KYBER768_CT_SIZE)  &&
           (STUB_SIG_PK_SIZE >= DILITHIUM_PK_SIZE) &&
           (STUB_SIG_SK_SIZE >= DILITHIUM_SK_SIZE);
}

/* ── Gateway trust-anchor loading (out-of-band pre-provisioning) ───────
 * The Gateway writes its CA's raw public key to these files at its own
 * startup (gateway.c's gw_setup_persistent_identity()); the Server loads
 * them once, before any connection, as the trust anchors it checks the CA's
 * self-signed root cert against in step 13 — no ca.h/X.509 library anywhere
 * on this side. */
#define GATEWAY_PUBKEY_FILE_CLASSICAL "gateway_pubkey_classical.pub"
#define GATEWAY_PUBKEY_FILE_PQ        "gateway_pubkey_pq.pub"

static size_t sig_mode_pk_len(sig_mode_t m) { return (m == SIG_PQ) ? DILITHIUM_PK_SIZE : 32; }

static int load_file(const char *path, uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}

/* ── Minimal ASN.1 DER reader (not a real library — no ca.h here) ──────
 * Just enough to pull the TBSCertificate bytes and the raw signatureValue
 * out of a Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
 * signatureValue } DER blob (RFC 5280 / X.690), so the Server can check a
 * self-signed root cert's signature with crypto_api's verify() — no ASN.1
 * library, no ca.h. Verified against real certs from both ca_openssl.c and
 * ca_wolfssl.c before being wired in here (see the der_extract_spike this
 * was built from). */
static int der_read_tlv(const uint8_t *p, const uint8_t *end,
                         uint8_t *tag_out,
                         const uint8_t **content_out, size_t *content_len_out,
                         const uint8_t **next_out)
{
    if (p >= end) return -1;
    uint8_t tag = *p++;
    if (p >= end) return -1;
    size_t len;
    uint8_t first_len = *p++;
    if (first_len & 0x80) {
        size_t n = first_len & 0x7F;
        if (n == 0 || n > sizeof(size_t)) return -1; /* indefinite length, or too big */
        if ((size_t)(end - p) < n) return -1;
        len = 0;
        for (size_t i = 0; i < n; i++) len = (len << 8) | p[i];
        p += n;
    } else {
        len = first_len;
    }
    if ((size_t)(end - p) < len) return -1;
    *tag_out = tag;
    *content_out = p;
    *content_len_out = len;
    *next_out = p + len;
    return 0;
}

static int extract_cert_tbs_and_sig(const uint8_t *der, size_t der_len,
                                     const uint8_t **tbs_out, size_t *tbs_len_out,
                                     const uint8_t **sig_out, size_t *sig_len_out)
{
    const uint8_t *end = der + der_len;
    uint8_t tag;
    const uint8_t *content, *next;
    size_t content_len;

    /* outer Certificate SEQUENCE */
    if (der_read_tlv(der, end, &tag, &content, &content_len, &next) < 0 || tag != 0x30)
        return -1;
    const uint8_t *p = content;
    const uint8_t *outer_end = content + content_len;

    /* tbsCertificate — capture the FULL TLV (tag+len+content); that's
     * exactly what got signed. */
    const uint8_t *tbs_start = p;
    if (der_read_tlv(p, outer_end, &tag, &content, &content_len, &next) < 0 || tag != 0x30)
        return -1;
    *tbs_out = tbs_start;
    *tbs_len_out = (size_t)(next - tbs_start);
    p = next;

    /* signatureAlgorithm SEQUENCE — skip */
    if (der_read_tlv(p, outer_end, &tag, &content, &content_len, &next) < 0 || tag != 0x30)
        return -1;
    p = next;

    /* signatureValue BIT STRING */
    if (der_read_tlv(p, outer_end, &tag, &content, &content_len, &next) < 0 || tag != 0x03)
        return -1;
    if (content_len < 1) return -1;
    uint8_t unused_bits = content[0];
    if (unused_bits != 0) return -1; /* our sigs are always byte-aligned */
    *sig_out = content + 1;
    *sig_len_out = content_len - 1;
    return 0;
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
    uint8_t         local_sk[STUB_SK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /*
     * The Server's own long-term identity: a raw signature keypair from
     * sig_keygen() (liboqs/libsodium directly, no ca.h). Submitted to the
     * Gateway as a CSR in step 10; regenerated whenever sig_mode changes
     * (mode lock and rekeys), same cadence as the old ca_id/ep_id pair this
     * replaces.
     */
    uint8_t         sig_pk[STUB_SIG_PK_SIZE];
    uint8_t         sig_sk[STUB_SIG_SK_SIZE];

    /*
     * Gateway CA public keys, pre-loaded once at startup (see main()) from
     * GATEWAY_PUBKEY_FILE_CLASSICAL/PQ — indexed by sig_mode_t. This is the
     * Server's out-of-band trust anchor for verifying the CA's self-signed
     * root cert (MSG_CA_ROOT_CERT) in step 13.
     */
    uint8_t         gw_pubkey[2][STUB_SIG_PK_SIZE];
    size_t          gw_pubkey_len[2];

    /* Public key extracted from the Gateway's CA root cert in step 13
     * (== the same pre-provisioned gw_pubkey it was verified against, since
     * the cert is self-signed). */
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

/*
 * Generate (or regenerate) the Server's own long-term identity keypair for
 * the currently negotiated sig_mode. Must run after the mode is locked
 * (step 3/4) and again after every rekey — sig_keygen() picks Ed25519 vs
 * ML-DSA-65 from s->sess.sig_mode. Pure crypto_api call, no ca.h.
 */
static int srv_refresh_identity(srv_ctx_t *s) {
    if (sig_keygen(&s->sess, s->sig_pk, s->sig_sk) != CRYPTO_OK) {
        log_err("sig_keygen failed for Server identity");
        return -1;
    }
    printf("  [SRV]  Identity keypair ready (%s)\n",
           s->sess.sig_mode == SIG_PQ ? "ML-DSA-65" : "Ed25519");
    return 0;
}

static int step10_send_csr(srv_ctx_t *s) {
    log_step(10, "Send CSR  [Server → Gateway]");

    size_t pk_len = sig_mode_pk_len((sig_mode_t)s->sig_mode);

    msg_csr_t msg;
    memset(&msg, 0, sizeof(msg));
    memcpy(msg.pubkey, s->sig_pk, pk_len);
    msg.pubkey_len = (uint16_t)pk_len;
    strncpy(msg.subject_cn, "Server-Node-01", sizeof(msg.subject_cn) - 1);

    if (NET_SEND(s->conn_fd, MSG_CSR, &msg) < 0) return -1;
    printf("    subject CN : %s\n", msg.subject_cn);
    printf("    pubkey len : %u bytes\n", msg.pubkey_len);
    hex_dump("Server CSR pubkey", msg.pubkey, msg.pubkey_len);
    transcript_update(s, MSG_CSR, &msg, sizeof(msg));
    return 0;
}

static int step12a_recv_verify_ca_cert(srv_ctx_t *s) {
    log_step(12, "Receive CA root cert  [Gateway → Server]  (self-signed X.509)");
    msg_signed_certificate_t msg;
    size_t len = 0;
    if (recv_expect(s, MSG_CA_ROOT_CERT, &msg, sizeof(msg), &len) < 0) return -1;
    if (cert_msg_validate(&msg, len) < 0) {
        log_err("Malformed CA root cert message");
        return -1;
    }
    printf("    DER length : %u bytes\n", msg.cert_len);
    hex_dump("CA root cert (DER)", msg.cert_der, msg.cert_len);
    transcript_update(s, MSG_CA_ROOT_CERT, &msg, cert_msg_wire_size(&msg));

    log_step(13, "Verify CA root cert's self-signature  [Internal]");

    const uint8_t *tbs, *sig;
    size_t tbs_len, sig_len;
    if (extract_cert_tbs_and_sig(msg.cert_der, msg.cert_len, &tbs, &tbs_len, &sig, &sig_len) < 0) {
        log_err("Failed to parse CA root cert DER");
        return -1;
    }

    const uint8_t *trusted_pk  = s->gw_pubkey[s->sig_mode];
    size_t         trusted_len = s->gw_pubkey_len[s->sig_mode];

    if (verify(&s->sess, (uint8_t *)tbs, tbs_len,
              (uint8_t *)trusted_pk, (uint8_t *)sig, sig_len) != CRYPTO_OK) {
        log_err("CA root cert signature verification FAILED");
        return -1;
    }
    log_info("CA root cert verified against pre-provisioned trust anchor ✓");

    /* Self-signed, so the key that just verified the signature IS the
     * Gateway's public key — no need to separately parse the embedded SPKI
     * out of the cert. */
    memcpy(s->peer_pk, trusted_pk, trusted_len);
    s->peer_pk_len = trusted_len;
    hex_dump("Gateway public key", s->peer_pk, s->peer_pk_len);
    return 0;
}

static int step12b_recv_csr_response(srv_ctx_t *s) {
    log_step(12, "Receive CSR response (issued cert)  [Gateway → Server]");
    msg_signed_certificate_t msg;
    size_t len = 0;
    if (recv_expect(s, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg), &len) < 0) return -1;
    if (cert_msg_validate(&msg, len) < 0) {
        log_err("Malformed certificate message");
        return -1;
    }
    printf("    DER length : %u bytes\n", msg.cert_len);
    hex_dump("Server certificate (DER, issued by Gateway)", msg.cert_der, msg.cert_len);
    /* Stored purely for potential future presentation to a third party — the
     * Server has no ca.h/X.509 code to parse or verify it itself, and
     * doesn't need to: it already knows this is its own key. */
    transcript_update(s, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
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

    /* sig_mode may have flipped classical↔PQ — reissue under the new algorithm */
    if (srv_refresh_identity(s) < 0) return -1;

    if (step6_send_key_exchange(s)                 < 0) return -1;
    if (step7_recv_key_exchange(s)                 < 0) return -1;
    if (step8_derive_keys(s)                       < 0) return -1;
    if (step10_send_csr(s)                         < 0) return -1;
    if (step12a_recv_verify_ca_cert(s)     < 0) return -1;
    if (step12b_recv_csr_response(s)                < 0) return -1;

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

    /* sig_mode may have flipped classical↔PQ — reissue under the new algorithm */
    if (srv_refresh_identity(s) < 0) return -1;

    if (step6_send_key_exchange(s)                 < 0) return -1;
    if (step7_recv_key_exchange(s)                 < 0) return -1;
    if (step8_derive_keys(s)                       < 0) return -1;
    if (step10_send_csr(s)                         < 0) return -1;
    if (step12a_recv_verify_ca_cert(s)     < 0) return -1;
    if (step12b_recv_csr_response(s)                < 0) return -1;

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

    /* Mode is known now, so the Server's own identity keypair can be
     * generated for the agreed signature algorithm. */
    if (srv_refresh_identity(s) < 0) return -1;

    if (step4_send_confirm_mode(s)              < 0) return -1;
    if (step6_send_key_exchange(s)              < 0) return -1;
    if (step7_recv_key_exchange(s)              < 0) return -1;
    if (step8_derive_keys(s)                    < 0) return -1;
    if (step10_send_csr(s)                      < 0) return -1;
    if (step12a_recv_verify_ca_cert(s) < 0) return -1;
    if (step12b_recv_csr_response(s)            < 0) return -1;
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

    if (argc > 1) port = atoi(argv[1]);

    printf("╔══════════════════════════════════════╗\n");
    printf("║    SERVER  —  TCP server              ║\n");
    printf("╚══════════════════════════════════════╝\n");

    /* Load the Gateway's pre-provisioned trust anchors before doing anything
     * else — no ca.h/X.509 here, just the raw public keys gateway.c writes
     * to disk at its own startup. Fail fast rather than accept a connection
     * we can't ever authenticate. */
    srv_ctx_t s;
    memset(&s, 0, sizeof(s));
    s.gw_pubkey_len[SIG_CLASSICAL] = sig_mode_pk_len(SIG_CLASSICAL);
    s.gw_pubkey_len[SIG_PQ]        = sig_mode_pk_len(SIG_PQ);
    if (load_file(GATEWAY_PUBKEY_FILE_CLASSICAL, s.gw_pubkey[SIG_CLASSICAL], s.gw_pubkey_len[SIG_CLASSICAL]) < 0) {
        fprintf(stderr, "  [SRV ERROR]  Could not load %s — has the Gateway been started at least once?\n",
                GATEWAY_PUBKEY_FILE_CLASSICAL);
        return 1;
    }
    if (load_file(GATEWAY_PUBKEY_FILE_PQ, s.gw_pubkey[SIG_PQ], s.gw_pubkey_len[SIG_PQ]) < 0) {
        fprintf(stderr, "  [SRV ERROR]  Could not load %s — has the Gateway been started at least once?\n",
                GATEWAY_PUBKEY_FILE_PQ);
        return 1;
    }
    printf("  Loaded Gateway trust anchors (Classical + PQ) ✓\n");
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