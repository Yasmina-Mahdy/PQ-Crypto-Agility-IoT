#ifndef DEVICE_SESSION_H
#define DEVICE_SESSION_H

/*
 * device_session.h -- the device side of the Gateway handshake, for constrained devices.
 *
 * This is server.c's role (it sends GatewayHello first and picks the key-exchange role "peer"),
 * rewritten to be portable: no sockets, no stdio logging, no libsodium. All I/O goes through
 * two callbacks over a reliable byte stream (the layer-2 stream, l2_stream.h), and all crypto
 * goes through crypto_api.h (built from Crypto/src/crypto_api_wolf.c on the ESP32) and the
 * trust module. The message order, the transcript hashing and the Finished MACs are
 * byte-for-byte the ones in server.c, so ./gateway cannot tell the two apart.
 *
 * The device offers X25519 + Ed25519, and ML-KEM-768 / ML-DSA-65 when built with
 * DEVICE_PQ_KEM / DEVICE_PQ_SIG; the gateway picks from what it offers.
 */

#include <stddef.h>
#include <stdint.h>
#include "session-management/session_ctx.h"
#include "risk/include/rv2_wire.h"      /* the stream layer codec (risk/src/wire/rv2_wire_codec.c: no engine needed) */

typedef struct {
    /* write all len bytes; 0 on success */
    int (*write)(void *io, const uint8_t *buf, size_t len);
    /* read exactly len bytes, blocking; 0 on success, <0 on error / timeout / closed */
    int (*read)(void *io, uint8_t *buf, size_t len);
    void (*log)(void *io, const char *msg);          /* may be NULL */
    void *io;
    /* May be NULL. Called once per session, right after the key exchange (before the device's
     * certificate goes out), with the layer-2 frame keys: tx tags what we send, rx checks what we
     * receive. Install them on the stream at once, with peer_has_keys = 1 -- l2s_set_auth() on the
     * bare stream (ESP32), l2_set_frame_keys() on a Linux l2_link fd. Our certificate and Finished
     * then go out tagged and the gateway answers in tagged frames, so both directions are
     * authenticated before the handshake completes (session-management/l2_stream.h). A rekey does
     * not call it again: the frame keys stay those of the first key exchange. */
    void (*l2_keys)(void *io, const uint8_t tx[32], const uint8_t rx[32]);
} dev_io_t;

typedef struct dev_session dev_session_t;

/* Allocates the session. Returns NULL if out of memory. */
dev_session_t *dev_new(const dev_io_t *io);
/* Free the device session and wipe its keys. */
void           dev_free(dev_session_t *d);

/* Runs the whole handshake (steps 1-15). Returns 0, or a negative step-specific code
 * (-1 I/O, -2 protocol, -3 crypto, -4 peer certificate rejected, -5 CertVerify, -6 Finished). */
int  dev_handshake(dev_session_t *d);

/* Encrypted records, after a successful handshake.
 * dev_send: one MSG_ENCRYPTED_PAYLOAD record (<= 1500 bytes). 0 / -1.
 * dev_recv: reads the next frame. A record: returns its plaintext length. A control message
 *           from the gateway (a rekey is answered in full, a hello request is skipped):
 *           returns 0 at once, so the caller can carry on sending -- 0 means "nothing to show".
 *           -1 on error / closed (also after a failed rekey: the keys may be half switched). */
int  dev_send(dev_session_t *d, const uint8_t *pt, size_t len);
/* Receive one record. Control records are handled inside and return 0; a data record is decrypted into pt and its length returned. */
int  dev_recv(dev_session_t *d, uint8_t *pt, size_t cap);

/* ---- Risk v2 stream layer (P1-9) ------------------------------------------------------------------------------------
 * Off by default: a device that never calls dev_enable_streams behaves exactly as before (the gateway then decides its hop from its manifest).
 * dev_enable_streams(d) BEFORE dev_handshake offers WIRE_CAP_STREAMS in the device's hello. From then on every record carries a stream:
 * [stream_id 4 LE][payload]; stream 0 is the control stream (OPEN / ACCEPT / REFUSE / CLOSE). The gateway decides each stream when it opens
 * (registry + rho) and escalates the connection to PQ first if it needs it, so dev_stream_open can be followed by a rekey inside dev_recv.
 *   dev_stream_open            a named type (it must be in this device's signed manifest, or enrolled for it)
 *   dev_stream_open_undefined  an "undefined" type: the proposed name plus the declaration (device type, fields, department, optional keys
 *                              5 direction, 6 kind, 7 retention); the gateway has it labelled by JEV and decides it by rho
 *   dev_stream_state           0 unknown / not answered yet, 1 accepted, 2 refused
 *   dev_stream_send            one data record on an ACCEPTED stream (-1 otherwise)
 *   dev_recv                   with streams on, control records are consumed here (ACCEPT / REFUSE are logged and recorded; it returns 0) and a
 *                              data record is returned without its stream id; dev_last_stream() tells which stream it came on.
 * Ids are 1..8 (device-opened ids have the top bit clear). */
void     dev_enable_streams(dev_session_t *d);
/* Open a stream of a registered type. Returns 0 on success. */
int      dev_stream_open(dev_session_t *d, uint32_t id, const char *type);
/* Open a stream of the reserved type "undefined" with a proposed name and description, so JEV can label it. */
int      dev_stream_open_undefined(dev_session_t *d, uint32_t id, const char *proposed_name, const rv2_wire_desc *desc);
/* 0 if the stream is unknown or not answered yet, 1 if accepted, 2 if refused. */
int      dev_stream_state(const dev_session_t *d, uint32_t id);
/* The id of the first stream the gateway accepted. */
uint32_t dev_stream_first_accepted(const dev_session_t *d);
/* Send data on an accepted stream. Returns -1 if the stream is not accepted. */
int      dev_stream_send(dev_session_t *d, uint32_t id, const uint8_t *data, size_t len);
/* The id of the stream the last received data record came on. */
uint32_t dev_last_stream(const dev_session_t *d);

/* Text for a dev_* error code. */
const char *dev_strerror(int code);

/* The modes of the established session (KEM_CLASSICAL / KEM_PQ, SIG_CLASSICAL / SIG_PQ). */
void dev_modes(const dev_session_t *d, int *kem, int *sig);

/* The layer-2 frame keys of the established session (tx = what we send, rx = what we receive),
 * as derived by the first key exchange; a later rekey does not change them. To install them,
 * use dev_io_t.l2_keys (at the key exchange), not this: installing only after the handshake
 * leaves its end unprotected. 0, or -1 before the handshake completed. */
int dev_l2_keys(const dev_session_t *d, uint8_t tx[32], uint8_t rx[32]);

#endif
