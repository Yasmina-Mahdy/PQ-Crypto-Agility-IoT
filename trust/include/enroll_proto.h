#ifndef ENROLL_PROTO_H
#define ENROLL_PROTO_H

/*
 * enroll_proto.h — wire format between a device and the enrollment service
 * (ca/tools/enroll_server.py). One request per TCP connection; the client sends
 * its request, half-closes, and reads the reply until the server closes.
 *
 * Nothing here is secret and nothing here grants trust: a CSR is public data
 * carrying its own proof of possession, and an issued certificate is public.
 * The security decision — "is this key really my device?" — stays with the
 * human who compares fingerprints in `ca_tool sign`.
 *
 *   SUBMIT   "PQE1" 'S' len(u32 LE) csr[len]
 *            reply: status
 *   FETCH    "PQE1" 'F' node[16, NUL-padded] mode(1: 0 classical, 1 pq)
 *            reply: status [len(u32 LE) cert_der[len]]   (body only when status == OK)
 */

#define ENROLL_MAGIC        "PQE1"
#define ENROLL_MAGIC_LEN    4
#define ENROLL_OP_SUBMIT    'S'
#define ENROLL_OP_FETCH     'F'

#define ENROLL_HDR_SUBMIT   (ENROLL_MAGIC_LEN + 1 + 4)

#define ENROLL_OK           0   /* SUBMIT: queued; FETCH: certificate follows */
#define ENROLL_NOT_READY    1   /* FETCH: the CA operator has not approved it yet */
#define ENROLL_REJECTED     2   /* malformed request */
#define ENROLL_BUSY         3   /* queue full or rate limit hit — try later */

#endif /* ENROLL_PROTO_H */
