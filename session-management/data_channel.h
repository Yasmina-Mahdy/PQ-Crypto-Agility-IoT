#ifndef DATA_CHANNEL_H
#define DATA_CHANNEL_H

/*
 * data_channel.h
 *
 * Post-handshake record layer shared by gateway.c and server.c.
 *
 * Both sides used to carry their own near-identical copy of send/recv, and the
 * receiver trusted the sequence number on the wire. This header is the single
 * implementation and fixes that:
 *
 *   - Full duplex: nothing here blocks waiting for a reply, so either side may
 *     send at any time (the callers poll() the socket).
 *   - Replay / reorder protection: a received seq must equal the receiver's own
 *     expected counter (sess->seq_num_dec), it is never taken from the wire.
 *   - The header is authenticated: AEAD associated data = [type][seq LE64].
 *   - Explicit little-endian packing (matches protocol.h's stated wire order).
 *
 * Payload layout inside a MSG_ENCRYPTED_PAYLOAD frame (same as before):
 *   [ seq : 8 LE ][ ct_len : 4 LE ][ ciphertext + 16-byte GCM tag ]
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <poll.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "session-management/net_utils.h"
#include "Crypto/include/crypto_api.h"

#define DC_MAX_PLAINTEXT   1500
#define DC_RECORD_HEADER   12                       /* seq(8) + ct_len(4) */
#define DC_MAX_RECORD      (DC_RECORD_HEADER + DC_MAX_PLAINTEXT + STUB_TAG_SIZE)

#define DC_ERR_REPLAY      (-2)   /* seq != expected counter */
#define DC_ERR_MALFORMED   (-3)

static inline void dc_put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline void dc_put_le32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline uint64_t dc_get_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
static inline uint32_t dc_get_le32(const uint8_t *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i);
    return v;
}

/* AD = [ MSG_ENCRYPTED_PAYLOAD : 1 ][ seq : 8 LE ] */
#define DC_AD_SIZE 9
static inline void dc_build_ad(uint8_t ad[DC_AD_SIZE], uint64_t seq) {
    ad[0] = (uint8_t)MSG_ENCRYPTED_PAYLOAD;
    dc_put_le64(ad + 1, seq);
}

/*
 * dc_send -- encrypt pt and send it as one MSG_ENCRYPTED_PAYLOAD frame.
 * Uses (and advances) sess->seq_num_enc only. Not thread-safe: callers must
 * serialise sends on one session (the poll() loops are single-threaded).
 *
 * @param seq_out  if non-NULL, receives the seq used for this record
 * @return 0 on success, -1 on error
 */
static inline int dc_send(int fd, session_ctx_t *sess,
                          const uint8_t *pt, size_t pt_len, uint64_t *seq_out)
{
    if (pt_len > DC_MAX_PLAINTEXT) pt_len = DC_MAX_PLAINTEXT;

    uint8_t  pt_copy[DC_MAX_PLAINTEXT];          /* aead_encrypt takes non-const */
    if (pt_len) memcpy(pt_copy, pt, pt_len);

    uint8_t  record[DC_MAX_RECORD];
    uint8_t  ad[DC_AD_SIZE];
    uint64_t seq = sess->seq_num_enc;
    size_t   ct_len = 0;

    dc_build_ad(ad, seq);
    if (aead_encrypt(sess, pt_copy, pt_len, record + DC_RECORD_HEADER, &ct_len,
                     ad, sizeof(ad)) != CRYPTO_OK) return -1;

    dc_put_le64(record,     seq);
    dc_put_le32(record + 8, (uint32_t)ct_len);
    if (seq_out) *seq_out = seq;
    return net_send_frame(fd, MSG_ENCRYPTED_PAYLOAD, record, DC_RECORD_HEADER + ct_len);
}

/*
 * dc_open -- verify and decrypt the payload of a received MSG_ENCRYPTED_PAYLOAD
 * frame (as returned by net_recv_frame).
 *
 * @param pt_cap  capacity of pt; must be > the plaintext (a NUL is appended
 *                so callers can print text payloads; pt_len excludes it)
 * @return 0 on success; DC_ERR_MALFORMED, DC_ERR_REPLAY, or -1 on auth failure.
 *         sess->seq_num_dec only advances on success.
 */
static inline int dc_open(session_ctx_t *sess,
                          const uint8_t *frame, size_t frame_len,
                          uint8_t *pt, size_t pt_cap, size_t *pt_len,
                          uint64_t *seq_out)
{
    if (frame_len < DC_RECORD_HEADER + STUB_TAG_SIZE) return DC_ERR_MALFORMED;

    uint64_t seq    = dc_get_le64(frame);
    uint32_t ct_len = dc_get_le32(frame + 8);
    if ((size_t)ct_len + DC_RECORD_HEADER != frame_len) return DC_ERR_MALFORMED;
    if (ct_len < STUB_TAG_SIZE) return DC_ERR_MALFORMED;
    if ((size_t)ct_len - STUB_TAG_SIZE + 1 > pt_cap) return DC_ERR_MALFORMED;

    /* The expected counter is ours, never the sender's claim. */
    if (seq != sess->seq_num_dec) return DC_ERR_REPLAY;

    uint8_t ad[DC_AD_SIZE];
    dc_build_ad(ad, seq);

    uint8_t ct[DC_MAX_PLAINTEXT + STUB_TAG_SIZE];
    if (ct_len > sizeof(ct)) return DC_ERR_MALFORMED;
    memcpy(ct, frame + DC_RECORD_HEADER, ct_len);   /* aead_decrypt takes non-const */

    size_t n = 0;
    if (aead_decrypt(sess, ct, ct_len, pt, &n, ad, sizeof(ad)) != CRYPTO_OK) return -1;
    pt[n] = '\0';
    if (pt_len)  *pt_len  = n;
    if (seq_out) *seq_out = seq;
    return 0;
}

/*
 * dc_wait -- poll fd for readability.
 * @return 1 readable (or hangup/error: the next read will report it),
 *         0 timeout, -1 error. timeout_ms < 0 waits forever.
 */
static inline int dc_wait(int fd, int timeout_ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    for (;;) {
        int r = poll(&p, 1, timeout_ms);
        if (r < 0 && errno == EINTR) return 0;      /* signal: let the caller re-check its flags */
        if (r < 0) return -1;
        return r > 0 ? 1 : 0;
    }
}

#endif /* DATA_CHANNEL_H */
