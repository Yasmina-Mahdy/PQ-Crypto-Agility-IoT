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

#include "protocol.h"

/* ── Low-level read/write that retries on EINTR ───────────────────────── */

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

/* ── Frame send ───────────────────────────────────────────────────────── */

/*
 * net_send_frame — send a typed frame over fd.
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

/* ── Frame receive ────────────────────────────────────────────────────── */

/*
 * net_recv_frame — receive one frame from fd.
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

/* ── Convenience: send a fixed-size struct ────────────────────────────── */
#define NET_SEND(fd, type, struct_ptr) \
    net_send_frame((fd), (type), (struct_ptr), sizeof(*(struct_ptr)))

/* ── Convenience: print a hex dump (debug) ────────────────────────────── */
static inline void hex_dump(const char *label, const uint8_t *buf, size_t len) {
    printf("  [HEX] %s (%zu bytes): ", label, len);
    size_t show = len > 8 ? 8 : len;
    for (size_t i = 0; i < show; i++) printf("%02X ", buf[i]);
    if (len > 8) printf("...");
    printf("\n");
}

#endif /* NET_UTILS_H */