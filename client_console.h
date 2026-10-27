#ifndef CLIENT_CONSOLE_H
#define CLIENT_CONSOLE_H

#include <stddef.h>
#include <stdint.h>

/*
 * client_console.h — the client's interactive command loop, portable to any
 * device with a byte-oriented console (a UART, a USB-CDC port, stdin...).
 *
 * It is the whole "application" of the client:
 *
 *   help                                   list the commands
 *   info [full]                            trust and key state: CA key, own certs, own secret keys
 *   selftest                               check the certs and keys, and a sign/verify round trip
 *   verify <classical|pq> [expected_cn]    then paste a certificate — PEM, or one line of hex —
 *                                          and finish with an empty line
 *   keygen [force]                         make this device's own keys (secret keys never printed)
 *   csr                                    print the certificate request for the CA operator (PEM)
 *   enroll [nowait]                        (needs a network transport) keygen if needed, send the
 *                                          certificate request to the enrollment service, then wait for the
 *                                          CA operator's approval and install the certs by itself (any key
 *                                          stops the wait). `nowait` only sends the request.
 *   enroll-fetch                           (needs a network transport) fetch the issued certs once and
 *                                          install them — the manual alternative to waiting
 *   install-cert <classical|pq>            then paste the certificate the CA issued
 *   wipe yes                               erase this device's keys and certificates
 *   quit                                   (host builds) leave the loop
 *
 * keygen / csr / install-cert need a platform port that can store keys
 * (trust_port.h); on a verify-only build they report that they cannot.
 *
 * The only platform dependency is how bytes arrive: the caller supplies a
 * blocking getch(). Output goes through printf(), which every target maps to
 * its console. Nothing here needs an OS or a filesystem.
 */

typedef struct {
    /* Blocks until one byte is available and returns it (0..255);
     * returns -1 when the input is closed / at EOF. */
    int (*getch)(void);
    /* Non-zero: echo the characters typed at the command prompt (and handle
     * backspace) — for a raw serial line where nothing else does. Leave 0 when
     * the input is already echoed (a terminal) or is piped. Pasted certificates
     * are never echoed. Line endings may be CR, LF or CRLF either way. */
    int echo;
    /* Optional (NULL = this build has no network). One request/response exchange with the
     * enrollment service (trust/include/enroll_proto.h): send `req`, then read the reply into
     * `resp` (at most `resp_cap` bytes) until the peer closes. `req` and `resp` never alias.
     * Returns 0 on success (*resp_len set), -1 on any network error. */
    int (*net_exchange)(const uint8_t *req, size_t req_len,
                        uint8_t *resp, size_t resp_cap, size_t *resp_len);
    /* Optional: sleep `ms` milliseconds. Returns non-zero if the user pressed a key meanwhile
     * (the keypress is consumed). NULL = `enroll` cannot wait; use `enroll-fetch` later. */
    int (*wait_ms)(unsigned ms);
} client_io_t;

/* Runs the command loop until `quit` or end of input. Returns 0. */
int client_console_run(const client_io_t *io);

#endif /* CLIENT_CONSOLE_H */
