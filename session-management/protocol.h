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
    MSG_SIGNED_CERTIFICATE = 0x06, /* step 12b: Gateway -> Server, CSR response (Gateway is the only CA — see ca/include/ca.h) */
    MSG_FINISHED = 0x07, /* step 14 & 15: HMAC proof */
    MSG_CSR = 0x08, /* step 10: Server -> Gateway (raw pubkey submission, replaces self-issued cert) */
    MSG_CA_ROOT_CERT = 0x0A, /* step 12a: Gateway -> Server, the CA's own self-signed root cert */

    /* Data phase */
    MSG_ENCRYPTED_PAYLOAD = 0x10, /* loop: AES-encrypted packet */

    /* Rekey (risk escalation) */
    MSG_REKEY_REQUEST = 0x20, /* opt 7.1: request higher mode */
    MSG_REKEY_ACK = 0x21, /* opt 7.2: acknowledge rekey */
    MSG_REKEY_DONE = 0x22, /* opt 7.4: new session keys active */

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

/* MSG_CSR (Server -> Gateway, step 10)
 *
 * The Server no longer runs a CA or self-issues a cert (see ca/include/ca.h —
 * the Gateway is the only node that ever calls into ca.h). Instead it submits
 * its long-term signature public key, generated via sig_keygen() (Crypto/
 * include/crypto_api.h — liboqs/libsodium directly, no ca.h involved), for
 * the Gateway's CA to certify.
 */
typedef struct __attribute__((packed)) {
    uint8_t  pubkey[STUB_SIG_PK_SIZE];
    uint16_t pubkey_len;      /* actual key length: 32 (Ed25519) or 1952 (ML-DSA-65) */
    char     subject_cn[32];
} msg_csr_t;

/* MSG_CA_ROOT_CERT (Gateway -> Server, step 12a)
 *
 * The Gateway's CA's own self-signed root X.509 cert (issuer == subject ==
 * the CA itself) — a real DER cert, not a flat blob. The Server still has no
 * ca.h/X.509 library linked, so it doesn't parse this with an ASN.1 library;
 * instead it uses a small hand-rolled DER reader (server.c) to pull out just
 * the TBSCertificate bytes and the raw signatureValue, then checks the
 * signature with a single crypto_api verify() call against the CA's public
 * key, which it was pre-provisioned with out-of-band (see server.c). Reuses
 * msg_signed_certificate_t's shape (same variable-length DER framing) under
 * a distinct message tag.
 */

/* MSG_SIGNED_CERTIFICATE (Gateway -> Server, step 12b: the CSR response)
 *
 * A real DER-encoded X.509 certificate, issued by the Gateway's CA for the
 * public key the Server submitted in its MSG_CSR. The issuing CA's signature
 * is part of the DER itself (X509.signatureValue), so no separate signature
 * field is needed. The Server stores this DER blob for its own future
 * presentation purposes — it never parses or verifies it itself (that would
 * need ca.h, which the Server does not link).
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

/* MSG_REKEY_REQUEST (Server -> Gateway, opt 7.1) */
typedef struct __attribute__((packed)) {
    wire_kem_mode_t new_kem_mode;
    wire_sig_mode_t new_sig_mode;
    uint8_t reason; /* 0x01 = risk escalation */
} msg_rekey_request_t;

/* MSG_REKEY_ACK (Gateway -> Server, opt 7.2) */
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
