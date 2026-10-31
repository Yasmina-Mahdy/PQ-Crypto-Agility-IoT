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

typedef struct {
    /* write all len bytes; 0 on success */
    int (*write)(void *io, const uint8_t *buf, size_t len);
    /* read exactly len bytes, blocking; 0 on success, <0 on error / timeout / closed */
    int (*read)(void *io, uint8_t *buf, size_t len);
    void (*log)(void *io, const char *msg);          /* may be NULL */
    void *io;
} dev_io_t;

typedef struct dev_session dev_session_t;

/* Allocates the session. Returns NULL if out of memory. */
dev_session_t *dev_new(const dev_io_t *io);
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
int  dev_recv(dev_session_t *d, uint8_t *pt, size_t cap);

const char *dev_strerror(int code);

/* The modes of the established session (KEM_CLASSICAL / KEM_PQ, SIG_CLASSICAL / SIG_PQ). */
void dev_modes(const dev_session_t *d, int *kem, int *sig);

#endif
