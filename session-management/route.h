#ifndef ROUTE_H
#define ROUTE_H

/*
 * route.h -- the address label carried at the front of every routed message.
 *
 * Devices and servers talk through gateways, hop by hop: each hop is its own secure
 * session, and the gateway decrypts, reads the label, and re-encrypts on the session
 * towards the destination. The label lives INSIDE the encrypted record (it is the start
 * of the plaintext), so only the two ends of a hop see it.
 *
 *   sender  -> gateway : TO   <destination name>          + data
 *   gateway -> receiver: FROM <sender name> + how the sender's own hop was protected + data
 *   gateway -> sender  : ERR  <destination name> + reason (no such node / unreachable)
 *   either way          : KEEPALIVE (keeps an idle connection open; not counted as use)
 *
 * Names are certificate names (the CN), so the gateway fills in FROM from the session the
 * message arrived on — a sender cannot claim to be someone else.
 *
 * Wire form: [0xA5][kind][kem][sig][code][name_len][name][data...]
 *   kem / sig : FROM only — KEM_CLASSICAL / KEM_PQ, SIG_CLASSICAL / SIG_PQ of the origin hop
 *   code      : ERR only  — ROUTE_ERR_*
 *
 * Portable C, header only (the ESP32 uses it too).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ROUTE_MAGIC     0xA5
#define ROUTE_HDR       6
#define ROUTE_NAME_MAX  63

enum { ROUTE_TO = 1, ROUTE_FROM = 2, ROUTE_ERR = 3, ROUTE_KEEPALIVE = 4 };
enum { ROUTE_ERR_NO_SUCH_NODE = 1, ROUTE_ERR_UNREACHABLE = 2, ROUTE_ERR_REFUSED = 3 };

typedef struct {
    uint8_t        kind;
    uint8_t        kem, sig;        /* FROM: protection of the origin hop */
    uint8_t        code;            /* ERR */
    char           name[ROUTE_NAME_MAX + 1];
    const uint8_t *data;            /* points into the decoded buffer */
    size_t         data_len;
} route_msg_t;

/* Encode into out (cap bytes). Returns the length, or 0 if it does not fit / bad name. */
static inline size_t route_encode(uint8_t *out, size_t cap, uint8_t kind, const char *name,
                                  uint8_t kem, uint8_t sig, uint8_t code,
                                  const void *data, size_t data_len)
{
    size_t nl = name ? strlen(name) : 0;
    if (nl > ROUTE_NAME_MAX || ROUTE_HDR + nl + data_len > cap) return 0;
    out[0] = ROUTE_MAGIC;
    out[1] = kind;
    out[2] = kem;
    out[3] = sig;
    out[4] = code;
    out[5] = (uint8_t)nl;
    if (nl) memcpy(out + ROUTE_HDR, name, nl);
    if (data_len) memcpy(out + ROUTE_HDR + nl, data, data_len);
    return ROUTE_HDR + nl + data_len;
}

/* Decode in (len bytes). 0 on success (m->data points into in), -1 if it is not a label. */
static inline int route_decode(const uint8_t *in, size_t len, route_msg_t *m)
{
    if (len < ROUTE_HDR || in[0] != ROUTE_MAGIC) return -1;
    size_t nl = in[5];
    if (nl > ROUTE_NAME_MAX || ROUTE_HDR + nl > len) return -1;
    if (in[1] < ROUTE_TO || in[1] > ROUTE_KEEPALIVE) return -1;
    m->kind = in[1];
    m->kem  = in[2];
    m->sig  = in[3];
    m->code = in[4];
    memcpy(m->name, in + ROUTE_HDR, nl);
    m->name[nl] = '\0';
    for (size_t i = 0; i < nl; i++)
        if ((unsigned char)m->name[i] < 0x20 || (unsigned char)m->name[i] > 0x7e) return -1;
    m->data = in + ROUTE_HDR + nl;
    m->data_len = len - ROUTE_HDR - nl;
    return 0;
}

static inline const char *route_err_name(uint8_t code)
{
    switch (code) {
    case ROUTE_ERR_NO_SUCH_NODE: return "no such node";
    case ROUTE_ERR_UNREACHABLE:  return "unreachable (not delivered in time)";
    case ROUTE_ERR_REFUSED:      return "refused";
    default:                     return "error";
    }
}

/* Destinations as a comma-separated list ("server-a,server-b"): the name for message number `i`, in turn.
 * Writes it to out (cap bytes) and returns out; "" if the list is empty. A device uses this to spread its
 * messages over several servers through the same gateway session. */
static inline const char *route_pick_dest(const char *list, unsigned i, char *out, size_t cap)
{
    unsigned count = 0;
    out[0] = '\0';
    if (!list || !*list || cap == 0) return out;
    for (const char *p = list; *p; p++) if (*p == ',') count++;
    count++;
    unsigned want = i % count;
    const char *start = list;
    for (unsigned k = 0; k < want; k++) start = strchr(start, ',') + 1;
    const char *end = strchr(start, ',');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (len >= cap) len = cap - 1;
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

#endif /* ROUTE_H */
