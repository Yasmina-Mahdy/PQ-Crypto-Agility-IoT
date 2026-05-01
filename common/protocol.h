#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>
#include "session_ctx.h"



/* ─────────────────────────────────────────
* Protocol version
* ───────────────────────────────────────── */
#define PROTO_VERSION 1

/* ─────────────────────────────────────────
* Message type tags (1 byte on the wire)
* Follows the Gateway <-> Server handshake sequence diagram.
* ───────────────────────────────────────── */
typedef enum __attribute__((packed)) {
/* ── Handshake ── */
MSG_GATEWAY_HELLO = 0x01, /* step 1: Server → Gateway */
MSG_SERVER_HELLO = 0x02, /* step 3: Gateway → Server */
MSG_CONFIRM_MODE = 0x03, /* step 4: Server → Gateway (mode selection confirmed) */
MSG_ACK_MODE_LOCKED = 0x04, /* step 5: Gateway → Server */
MSG_KEY_EXCHANGE = 0x05, /* step 6 & 7: bidirectional */
MSG_SIGNED_CERTIFICATE = 0x06, /* step 10 & 12: bidirectional */
MSG_FINISHED = 0x07, /* step 14 & 15: HMAC proof */

/* ── Data phase ── */
MSG_ENCRYPTED_PAYLOAD = 0x10, /* loop: AES-encrypted packet */

/* ── Rekey (risk escalation) ── */
MSG_REKEY_REQUEST = 0x20, /* opt 7.1: request higher mode */
MSG_REKEY_ACK = 0x21, /* opt 7.2: acknowledge rekey */
MSG_REKEY_DONE = 0x22, /* opt 7.4: new session keys active */

/* ── Errors / control ── */
MSG_ERROR = 0xFF,
} msg_type_t;

/* ─────────────────────────────────────────
* KEM / Signature mode (mirrors session_ctx.h enums, serialisable)
* ───────────────────────────────────────── */
/* KEM / Signature mode — reuse session_ctx.h enums directly */
typedef kem_mode_t wire_kem_mode_t;
typedef sig_mode_t wire_sig_mode_t;

/* ─────────────────────────────────────────
* Fixed-size stub constants
* Real sizes come from crypto_api.h; stubs use small fixed values.
* ───────────────────────────────────────── */
#define STUB_PK_SIZE 32 /* public key sent in KeyExchange */
#define STUB_CT_SIZE 32 /* ciphertext / KEM output */
#define STUB_SHARED_SIZE 32 /* shared secret (never sent) */
#define STUB_AES_KEY_SIZE 32 /* derived AES-256 key */
#define STUB_IV_SEED_SIZE 12 /* IV seed */
#define STUB_HMAC_SIZE 32 /* HMAC-SHA256 proof in Finished */
#define STUB_SIG_SIZE 64 /* signature in certificate msg */
#define STUB_CERT_SIZE 128 /* DER-like certificate blob */
#define STUB_SESSION_ID_SIZE 16 /* session identifier */
#define STUB_TAG_SIZE 16 /* AES-GCM authentication tag */

/* ─────────────────────────────────────────
* Wire framing
*
* [ type : 1 ][ length : 4 (LE) ][ payload : length ]
*
* All multi-byte integers are little-endian.
* ───────────────────────────────────────── */
#define FRAME_HEADER_SIZE 5 /* 1 + 4 */
#define MAX_PAYLOAD_SIZE 4096

/* ─────────────────────────────────────────
* Per-message payload layouts (packed structs)
* Each struct is the *payload* after the frame header.
* ───────────────────────────────────────── */

/* MSG_GATEWAY_HELLO (Server → Gateway, step 1) */
typedef struct __attribute__((packed)) {
uint8_t version;
uint8_t session_id[STUB_SESSION_ID_SIZE];
/* Proposed KEM / sig modes – server decides based on risk */
wire_kem_mode_t proposed_kem;
wire_sig_mode_t proposed_sig;
} msg_gateway_hello_t;

/* MSG_SERVER_HELLO (Gateway → Server, step 3) */
typedef struct __attribute__((packed)) {
uint8_t version;
uint8_t session_id[STUB_SESSION_ID_SIZE];
/* Risk score evaluated by gateway (0-100) */
uint8_t risk_score;
wire_kem_mode_t accepted_kem;
wire_sig_mode_t accepted_sig;
} msg_server_hello_t;

/* MSG_CONFIRM_MODE (Server → Gateway, step 4) */
typedef struct __attribute__((packed)) {
wire_kem_mode_t kem_mode;
wire_sig_mode_t sig_mode;
} msg_confirm_mode_t;

/* MSG_ACK_MODE_LOCKED (Gateway → Server, step 5) */
typedef struct __attribute__((packed)) {
uint8_t locked; /* 0x01 = confirmed */
} msg_ack_mode_locked_t;

/* MSG_KEY_EXCHANGE (bidirectional, steps 6 & 7) */
typedef struct __attribute__((packed)) {
uint8_t public_key[STUB_PK_SIZE];
/* For Kyber the ciphertext is also carried here on the encapsulator side;
* for X25519 the "ciphertext" IS the ephemeral public key (same field). */
uint8_t ciphertext[STUB_CT_SIZE];
} msg_key_exchange_t;

/* MSG_SIGNED_CERTIFICATE (bidirectional, steps 10, 12) */
typedef struct __attribute__((packed)) {
uint8_t certificate[STUB_CERT_SIZE]; /* DER-like blob */
uint8_t signature[STUB_SIG_SIZE]; /* sign(certificate, sk) */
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

/* MSG_REKEY_REQUEST (Server → Gateway, opt 7.1) */
typedef struct __attribute__((packed)) {
wire_kem_mode_t new_kem_mode;
wire_sig_mode_t new_sig_mode;
uint8_t reason; /* 0x01 = risk escalation */
} msg_rekey_request_t;

/* MSG_REKEY_ACK (Gateway → Server, opt 7.2) */
typedef struct __attribute__((packed)) {
uint8_t accepted; /* 0x01 = yes */
} msg_rekey_ack_t;

/* MSG_REKEY_DONE (Server → Gateway, opt 7.4) */
typedef struct __attribute__((packed)) {
uint8_t active; /* 0x01 = new session keys active */
} msg_rekey_done_t;

/* MSG_ERROR */
typedef struct __attribute__((packed)) {
uint8_t code;
char message[64];
} msg_error_t;

#endif /* PROTOCOL_H */