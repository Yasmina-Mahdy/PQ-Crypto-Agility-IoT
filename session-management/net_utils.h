#ifndef NET_UTILS_H
#define NET_UTILS_H

/*
 * net_utils.h
 *
 * Minimal TCP framing layer.
 *
 * Wire format:
 *   [ msg_type : 1 byte ][ payload_length : 4 bytes LE ][ payload : payload_length bytes ]
 *
 * All I/O is blocking.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>

#include "session-management/protocol.h"

/* Low-level read/write that retries on EINTR */

static inline ssize_t net_readn(int fd, void *buf, size_t n) {
    size_t total = 0;
    uint8_t *p = (uint8_t *)buf;
    while (total < n) {
        ssize_t r = read(fd, p + total, n - total);
        if (r == 0) return (ssize_t)total;   /* EOF */
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        total += (size_t)r;
    }
    return (ssize_t)total;
}

static inline ssize_t net_writen(int fd, const void *buf, size_t n) {
    size_t total = 0;
    const uint8_t *p = (const uint8_t *)buf;
    while (total < n) {
        ssize_t w = write(fd, p + total, n - total);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        total += (size_t)w;
    }
    return (ssize_t)total;
}

/* Frame send */

/*
 * net_send_frame -- send a typed frame over fd.
 *
 * @param fd        connected socket
 * @param type      message type byte
 * @param payload   payload bytes (may be NULL if payload_len == 0)
 * @param payload_len  number of payload bytes
 * @return  0 on success, -1 on error
 */
static inline int net_send_frame(int fd, msg_type_t type,
                                  const void *payload, size_t payload_len)
{
    uint8_t header[FRAME_HEADER_SIZE];
    header[0] = (uint8_t)type;
    uint32_t plen = (uint32_t)payload_len;
    /* little-endian length */
    header[1] = (uint8_t)(plen & 0xFF);
    header[2] = (uint8_t)((plen >> 8)  & 0xFF);
    header[3] = (uint8_t)((plen >> 16) & 0xFF);
    header[4] = (uint8_t)((plen >> 24) & 0xFF);

    if (net_writen(fd, header, FRAME_HEADER_SIZE) != FRAME_HEADER_SIZE) return -1;
    if (payload_len > 0 && payload) {
        if (net_writen(fd, payload, payload_len) != (ssize_t)payload_len) return -1;
    }
    return 0;
}

/* Frame receive */

/*
 * net_recv_frame -- receive one frame from fd.
 *
 * @param fd            connected socket
 * @param type_out      receives the message type
 * @param buf           caller-supplied buffer for payload
 * @param buf_size      size of buf
 * @param payload_len_out  receives the actual payload length written into buf
 * @return  0 on success, -1 on error / EOF / buffer-too-small
 */
static inline int net_recv_frame(int fd, msg_type_t *type_out,
                                  void *buf, size_t buf_size,
                                  size_t *payload_len_out)
{
    uint8_t header[FRAME_HEADER_SIZE];
    ssize_t r = net_readn(fd, header, FRAME_HEADER_SIZE);
    if (r != FRAME_HEADER_SIZE) {
        if (r == 0) fprintf(stderr, "[NET] Connection closed by peer\n");
        else        fprintf(stderr, "[NET] Header read error: %zd\n", r);
        return -1;
    }

    *type_out = (msg_type_t)header[0];
    uint32_t plen = (uint32_t)header[1]
                  | ((uint32_t)header[2] << 8)
                  | ((uint32_t)header[3] << 16)
                  | ((uint32_t)header[4] << 24);

    if (plen > MAX_PAYLOAD_SIZE) {
        fprintf(stderr, "[NET] Payload too large: %u\n", plen);
        return -1;
    }
    if (plen > buf_size) {
        fprintf(stderr, "[NET] Buffer too small: need %u have %zu\n", plen, buf_size);
        return -1;
    }

    if (plen > 0) {
        r = net_readn(fd, buf, plen);
        if (r != (ssize_t)plen) {
            fprintf(stderr, "[NET] Payload read error\n");
            return -1;
        }
    }
    *payload_len_out = plen;
    return 0;
}

/*
 * net_peek_type -- block until a frame starts and report its type WITHOUT
 * consuming anything, so the caller can decide who reads it (a handshake step
 * with recv_expect, or the data path).
 * @return 0 on success, -1 on error / EOF
 */
static inline int net_peek_type(int fd, msg_type_t *type_out) {
    uint8_t b;
    for (;;) {
        ssize_t r = recv(fd, &b, 1, MSG_PEEK);
        if (r == 1) { *type_out = (msg_type_t)b; return 0; }
        if (r < 0 && errno == EINTR) continue;
        return -1;
    }
}

/* Convenience: send a fixed-size struct */
#define NET_SEND(fd, type, struct_ptr) \
    net_send_frame((fd), (type), (struct_ptr), sizeof(*(struct_ptr)))

/* Variable-length certificate frames
 *
 * msg_signed_certificate_t reserves MAX_CERT_DER_SIZE bytes but a real DER
 * cert is far smaller (≈ 500 B classical, ≈ 5.5 KiB for ML-DSA-65). NET_SEND
 * would blindly push the whole 8196 B struct, so certificates get their own
 * send/validate pair that honours cert_len.
 *
 * cert_len is written in host byte order, matching how every other multi-byte
 * struct field in protocol.h is serialised.
 */

/*
 * cert_msg_wire_size -- bytes this certificate message occupies on the wire.
 */
static inline size_t cert_msg_wire_size(const msg_signed_certificate_t *msg) {
    return CERT_MSG_HEADER_SIZE + (size_t)msg->cert_len;
}

/*
 * net_send_cert -- send a certificate message, transmitting only the used
 * prefix of cert_der[].
 *
 * @return 0 on success, -1 on error (including an out-of-range cert_len)
 */
static inline int net_send_cert(int fd, msg_type_t type,
                                 const msg_signed_certificate_t *msg)
{
    if (!msg || msg->cert_len == 0 || msg->cert_len > MAX_CERT_DER_SIZE) {
        fprintf(stderr, "[NET] Refusing to send cert with cert_len=%u\n",
                msg ? msg->cert_len : 0u);
        return -1;
    }
    return net_send_frame(fd, type, msg, cert_msg_wire_size(msg));
}

/*
 * cert_msg_validate -- sanity-check a received certificate message.
 *
 * Confirms the frame carried at least the length prefix, that cert_len fits
 * the buffer, and that the frame length agrees with cert_len — so callers
 * never read bytes past cert_der[cert_len - 1] (which the sender never wrote).
 *
 * @param msg          the struct net_recv_frame filled in
 * @param payload_len  the frame payload length reported by net_recv_frame
 * @return  0 if the message is well-formed, -1 otherwise
 */
static inline int cert_msg_validate(const msg_signed_certificate_t *msg,
                                     size_t payload_len)
{
    if (payload_len < CERT_MSG_HEADER_SIZE) {
        fprintf(stderr, "[NET] Cert frame too short: %zu B\n", payload_len);
        return -1;
    }
    if (msg->cert_len == 0 || msg->cert_len > MAX_CERT_DER_SIZE) {
        fprintf(stderr, "[NET] Cert length out of range: %u (max %u)\n",
                msg->cert_len, (unsigned)MAX_CERT_DER_SIZE);
        return -1;
    }
    if (payload_len != cert_msg_wire_size(msg)) {
        fprintf(stderr, "[NET] Cert frame length mismatch: frame=%zu, "
                        "cert_len implies %zu\n",
                payload_len, cert_msg_wire_size(msg));
        return -1;
    }
    return 0;
}

/* Variable-length CertificateVerify frames (see msg_cert_verify_t) — same
 * pattern as the certificate frames above: only the used prefix of sig[] is
 * transmitted. */

static inline size_t cert_verify_msg_wire_size(const msg_cert_verify_t *msg) {
    return CERT_VERIFY_MSG_HEADER_SIZE + (size_t)msg->sig_len;
}

static inline int net_send_cert_verify(int fd, const msg_cert_verify_t *msg)
{
    if (!msg || msg->sig_len == 0 || msg->sig_len > DILITHIUM_SIG_SIZE) {
        fprintf(stderr, "[NET] Refusing to send CertVerify with sig_len=%u\n",
                msg ? (unsigned)msg->sig_len : 0u);
        return -1;
    }
    return net_send_frame(fd, MSG_CERT_VERIFY, msg, cert_verify_msg_wire_size(msg));
}

static inline int cert_verify_msg_validate(const msg_cert_verify_t *msg,
                                            size_t payload_len)
{
    if (payload_len < CERT_VERIFY_MSG_HEADER_SIZE) {
        fprintf(stderr, "[NET] CertVerify frame too short: %zu B\n", payload_len);
        return -1;
    }
    if (msg->sig_len == 0 || msg->sig_len > DILITHIUM_SIG_SIZE) {
        fprintf(stderr, "[NET] CertVerify signature length out of range: %u\n",
                (unsigned)msg->sig_len);
        return -1;
    }
    if (payload_len != cert_verify_msg_wire_size(msg)) {
        fprintf(stderr, "[NET] CertVerify frame length mismatch: frame=%zu, "
                        "sig_len implies %zu\n",
                payload_len, cert_verify_msg_wire_size(msg));
        return -1;
    }
    return 0;
}

/* Convenience: print a hex dump (debug) */
static inline void hex_dump(const char *label, const uint8_t *buf, size_t len) {
    printf("  [HEX] %s (%zu bytes): ", label, len);
    size_t show = len > 8 ? 8 : len;
    for (size_t i = 0; i < show; i++) printf("%02X ", buf[i]);
    if (len > 8) printf("...");
    printf("\n");
}

#endif /* NET_UTILS_H */
