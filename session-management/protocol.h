#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"

/*
 * Protocol version
 */
#define PROTO_VERSION 1

/*
 * Message type tags (1 byte on the wire)
 * Follows the Gateway <-> Server handshake sequence diagram.
 */
typedef enum __attribute__((packed)) {
    /* Handshake */
    MSG_GATEWAY_HELLO = 0x01, /* step 1: Server -> Gateway */
    MSG_SERVER_HELLO = 0x02, /* step 3: Gateway -> Server */
    MSG_CONFIRM_MODE = 0x03, /* step 4: Server -> Gateway (mode selection confirmed) */
    MSG_KEY_EXCHANGE = 0x05, /* step 6 & 7: bidirectional */
    MSG_SIGNED_CERTIFICATE = 0x06, /* step 10 & 12: bidirectional, each node's own pre-issued (baked-in) cert */
    MSG_FINISHED = 0x07, /* step 14 & 15: HMAC proof */
    MSG_CERT_VERIFY = 0x09, /* step 13 & 13b: bidirectional, signature proving possession of the cert's key */
    /* 0x08 (MSG_CSR) and 0x0A (MSG_CA_ROOT_CERT) are retired: certs are now
     * issued at enrollment time, after human approval (ca/tools/ca_tool.c),
     * not requested over the wire mid-handshake. */

    /* Data phase */
    MSG_ENCRYPTED_PAYLOAD = 0x10, /* loop: AES-encrypted packet */

    /* Rekey (risk escalation) */
    MSG_REKEY_REQUEST = 0x20, /* opt 7.1: request a rekey in the given modes. Only the Gateway sends it (its risk engine decides);
                               * a peer's REKEY_REQUEST is refused with REKEY_ACK accepted=0 */
    MSG_REKEY_ACK = 0x21, /* opt 7.2: acknowledge rekey */
    MSG_REKEY_DONE = 0x22, /* opt 7.4: new session keys active */

    /* Renegotiation (like TLS 1.2 HelloRequest) */
    MSG_HELLO_REQUEST = 0x23, /* Gateway -> Server, no payload: "please start a handshake". The Server
                               * answers with a fresh GatewayHello and the whole handshake runs again
                               * (new nonces, new keys, mutual auth, Finished). The Gateway then picks
                               * the modes in its ServerHello, as at connect. The short REKEY_* flow
                               * above is unchanged. */

    /* Errors / control */
    MSG_ERROR = 0xFF,
} msg_type_t;

/*
 * KEM / Signature mode (mirrors session_ctx.h enums, serializable)
 */
typedef kem_mode_t wire_kem_mode_t;
typedef sig_mode_t wire_sig_mode_t;

/*
 * Capability bitmasks used in GatewayHello to advertise all supported modes.
 * Multiple bits may be set simultaneously (e.g. Classical|PQ).
 */
#define WIRE_KEM_CAP_CLASSICAL  0x01
#define WIRE_KEM_CAP_PQ         0x02
#define WIRE_SIG_CAP_CLASSICAL  0x01
#define WIRE_SIG_CAP_PQ         0x02
/* Also in supported_kem: the hello's sender speaks the risk-v2 stream layer (risk_v2/include/rv2_wire.h:
 * stream id inside every record plaintext). Devices without it leave the bit clear. The hello is in the
 * transcript, so the Finished MACs authenticate this bit like the rest. */
#define WIRE_CAP_STREAMS        0x80

/*
 * Wire buffer sizes — large enough for both Classical and PQ algorithms.
 *
 * KEM (key exchange):
 *   Classical X25519:  PK=32, SK=32,  CT=32
 *   PQ Kyber-768:      PK=1184, SK=2400, CT=1088
 *
 * Signatures / certificates:
 *   Classical Ed25519: PK=32,   SK=64,   SIG=64
 *   PQ Dilithium:      PK=1952, SK=4032, SIG=3309
 */
#define STUB_PK_SIZE     1184  /* KEM public key  (Kyber-768) */
#define STUB_SK_SIZE     2400  /* KEM secret key  (Kyber-768) */
#define STUB_CT_SIZE     1088  /* KEM ciphertext  (Kyber-768) */
#define STUB_SHARED_SIZE   32  /* shared secret (never sent)  */
#define STUB_AES_KEY_SIZE  32  /* derived AES-256 key         */
#define STUB_IV_SEED_SIZE  12  /* IV seed                     */
#define STUB_HMAC_SIZE     32  /* HMAC-SHA256 proof           */
#define STUB_SIG_PK_SIZE 1952  /* signature public key (Dilithium) */
#define STUB_SIG_SK_SIZE 4032  /* signature secret key (Dilithium) */
#define STUB_SIG_SIZE    3309  /* signature itself (Dilithium) */
#define STUB_SESSION_ID_SIZE 16 /* session identifier */
#define STUB_TAG_SIZE 16 /* AES-GCM authentication tag */

/*
 * Max size of a DER-encoded X.509 certificate on the wire.
 * An ML-DSA-65 cert carries a 1952 B public key plus a 3309 B CA signature,
 * so 8 KiB leaves comfortable headroom. Mirrored in ca/include/ca.h.
 */
#ifndef MAX_CERT_DER_SIZE
#define MAX_CERT_DER_SIZE 8192
#endif

/*
 * Wire framing
 *
 * [ type : 1 ][ length : 4 (LE) ][ payload : length ]
 *
 * All multi-byte integers are little-endian.
 */
#define FRAME_HEADER_SIZE 5 /* 1 + 4 */
/* Must exceed the largest payload: msg_signed_certificate_t is
 * 4 + MAX_CERT_DER_SIZE = 8196 B when completely full. */
#define MAX_PAYLOAD_SIZE 16384

/*
 * Per-message payload layouts (packed structs)
 * Each struct is the payload after the frame header.
 */

/* MSG_GATEWAY_HELLO (Server -> Gateway, step 1) */
typedef struct __attribute__((packed)) {
    uint8_t version;
    /* Bitmask of supported KEM/SIG algorithms (WIRE_KEM_CAP_* / WIRE_SIG_CAP_*).
     * Multiple bits may be set to advertise support for both Classical and PQ.
     * The Gateway reads these and factors them into the risk-engine decision. */
    uint8_t supported_kem;
    uint8_t supported_sig;
    uint8_t nonce[NONCE_SIZE];
} msg_gateway_hello_t;

/* MSG_SERVER_HELLO (Gateway -> Server, step 3) */
typedef struct __attribute__((packed)) {
    uint8_t version;
    uint8_t session_id[STUB_SESSION_ID_SIZE];
    /* Gateway returns the session_id it decided and the proposed KEM/SIG to use */
    wire_kem_mode_t proposed_kem;
    wire_sig_mode_t proposed_sig;
    uint8_t nonce[NONCE_SIZE];
} msg_server_hello_t;

/* MSG_CONFIRM_MODE (Server -> Gateway, step 4) */
typedef struct __attribute__((packed)) {
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;
} msg_confirm_mode_t;

/* ACK removed: Mode locking is implicit in confirm/response flow */

/* MSG_KEY_EXCHANGE (bidirectional, steps 6 & 7) */
typedef struct __attribute__((packed)) {
    uint8_t public_key[STUB_PK_SIZE];
    /* For Kyber the ciphertext is also carried here on the encapsulator side;
     * for X25519 the "ciphertext" IS the ephemeral public key (same field). */
    uint8_t ciphertext[STUB_CT_SIZE];
} msg_key_exchange_t;

/* MSG_SIGNED_CERTIFICATE (bidirectional, steps 10 & 12: Server first, then Gateway)
 *
 * The sender's OWN certificate: a real DER-encoded X.509 cert that was issued
 * by the CA at enrollment time (after a human approved the node's request) and
 * baked into the sender's binary — see trust/include/trust_anchor.h. The CA's
 * signature is part of the DER itself (X509.signatureValue). The receiver
 * checks it against the CA public key baked into ITS binary and extracts the
 * sender's public key from the cert (trust/src/der_min.c — no ca.h/X.509
 * library needed).
 *
 * A cert alone proves nothing about the sender — it is public, anyone could
 * replay it. Possession of the matching secret key is proven by MSG_CERT_VERIFY.
 *
 * VARIABLE LENGTH: only sizeof(cert_len) + cert_len bytes go on the wire —
 * NOT sizeof(msg_signed_certificate_t). Use net_send_cert() to send and
 * cert_msg_validate() after receiving; see session-management/net_utils.h.
 */
#define CERT_MSG_HEADER_SIZE ((size_t)sizeof(uint32_t))

typedef struct __attribute__((packed)) {
    uint32_t cert_len;                   /* bytes of cert_der actually used */
    uint8_t  cert_der[MAX_CERT_DER_SIZE];
} msg_signed_certificate_t;

/* MSG_CERT_VERIFY (bidirectional, steps 13 & 13b: Server first, then Gateway)
 *
 * A signature, made with the sender's long-term secret key (the one bound by
 * its cert), over the running handshake transcript hash — see
 * trust/include/cert_verify.h. Because the transcript covers both sides'
 * fresh KEM keys and nonces, a replayed cert cannot produce it.
 *
 * VARIABLE LENGTH: 64 B for Ed25519, 3309 B for ML-DSA-65 — only
 * sizeof(sig_len) + sig_len bytes go on the wire. Use net_send_cert_verify()
 * and cert_verify_msg_validate().
 */
#define CERT_VERIFY_MSG_HEADER_SIZE ((size_t)sizeof(uint16_t))

typedef struct __attribute__((packed)) {
    uint16_t sig_len;                    /* bytes of sig actually used */
    uint8_t  sig[DILITHIUM_SIG_SIZE];
} msg_cert_verify_t;

/* MSG_FINISHED (bidirectional, steps 14 & 15) */
typedef struct __attribute__((packed)) {
    uint8_t hmac[STUB_HMAC_SIZE]; /* HMAC over handshake transcript */
} msg_finished_t;

/* MSG_ENCRYPTED_PAYLOAD (loop phase) */
typedef struct __attribute__((packed)) {
    uint64_t seq_num; /* mirrors ctx->seq_num */
    uint32_t ciphertext_len; /* length of ciphertext[] below */
    /* followed by: ciphertext_len bytes of ciphertext + 16-byte GCM tag */
    uint8_t ciphertext[]; /* flexible array member */
} msg_encrypted_payload_t;

/* MSG_REKEY_REQUEST (Gateway -> Server/Device, opt 7.1) */
typedef struct __attribute__((packed)) {
    wire_kem_mode_t new_kem_mode;
    wire_sig_mode_t new_sig_mode;
    uint8_t reason; /* logged only: 0x02 = operator command, 0x03 = stream escalation to PQ, 0x04 = key wear */
} msg_rekey_request_t;

/* MSG_REKEY_ACK (Server/Device -> Gateway, opt 7.2) */
typedef struct __attribute__((packed)) {
    uint8_t accepted; /* 0x01 = yes */
} msg_rekey_ack_t;

/* MSG_REKEY_DONE (Server -> Gateway, opt 7.4) */
typedef struct __attribute__((packed)) {
    uint8_t active; /* 0x01 = new session keys active */
} msg_rekey_done_t;

/* MSG_ERROR */
typedef struct __attribute__((packed)) {
    uint8_t code;
    char message[64];
} msg_error_t;

#endif /* PROTOCOL_H */
