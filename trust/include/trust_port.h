#ifndef TRUST_PORT_H
#define TRUST_PORT_H

/*
 * trust_port.h — the platform-specific part of the trust module.
 *
 * Everything else in trust/ is plain portable C (no OS calls beyond stdio
 * for logging). A "port" supplies what depends on the device: where this
 * node's SECRET key (and, on devices that provision themselves, its issued
 * certificate) lives, and where randomness comes from. Exactly one port is
 * linked per build:
 *
 *   trust/port/posix/trust_port_posix.c   files under $PQ_PKI_DIR (server, gateway, host client)
 *   trust/port/none/trust_port_none.c     no key storage (a verify-only node)
 *   firmware/esp32_console/components/pq_trust/trust_port_esp32.c   a dedicated flash partition (the ESP32 client)
 *
 * A device with a secure element or NVS adds its own file implementing these
 * functions.
 *
 * Two kinds of node use this:
 *   - baked-in nodes (server, gateway): key files made by `ca_tool keygen`, the
 *     cert compiled in; only trust_port_load_identity() is called.
 *   - self-provisioning nodes (built with -DTRUST_NODE_CERT_STORE, e.g. the ESP32):
 *     the device generates its own keys (keygen), asks the CA for a cert (csr),
 *     and stores the issued cert (install-cert). The secret key never leaves it.
 */

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"

/* Returned by a port that has no secret-key storage at all. */
#define TRUST_PORT_NO_KEYSTORE (-2)
/* Returned by a port whose storage is empty: no key (or cert) has been stored yet. */
#define TRUST_PORT_NO_KEY      (-3)

/* Loads node `node_name`'s long-term keypair for `mode`: pk_out gets
 * trust_sig_pk_len(mode) bytes, sk_out trust_sig_sk_len(mode). Returns 0 on
 * success, TRUST_PORT_NO_KEYSTORE if this platform keeps no secret key,
 * TRUST_PORT_NO_KEY if nothing has been stored yet, or -1 on any other
 * failure (reason printed to stderr). */
int trust_port_load_identity(sig_mode_t mode, const char *node_name,
                             uint8_t *pk_out, uint8_t *sk_out);

/* Stores a freshly generated keypair for `mode` (replacing any earlier one)
 * and drops the stored certificate for that mode, which no longer matches.
 * 0 on success, TRUST_PORT_NO_KEYSTORE if unsupported, -1 on failure. */
int trust_port_store_identity(sig_mode_t mode, const char *node_name,
                              const uint8_t *pk, const uint8_t *sk);

/* Reads the stored certificate (DER) for `mode` into buf (cap bytes).
 * 0 on success (len_out set), TRUST_PORT_NO_KEY if none is stored,
 * TRUST_PORT_NO_KEYSTORE if unsupported, -1 on failure. */
int trust_port_load_cert(sig_mode_t mode, const char *node_name,
                         uint8_t *buf, size_t cap, size_t *len_out);

/* Stores the issued certificate (DER) for `mode`. 0 / TRUST_PORT_NO_KEYSTORE / -1. */
int trust_port_store_cert(sig_mode_t mode, const char *node_name,
                          const uint8_t *der, size_t len);

/* Erases every stored key and certificate of this node. 0 / TRUST_PORT_NO_KEYSTORE / -1. */
int trust_port_erase_all(const char *node_name);

/* Fills buf with len bytes from the platform's cryptographic random source
 * (a hardware TRNG, the OS). 0 on success, -1 if none is available. Key
 * generation and signing take all their randomness from here. */
int trust_port_random(uint8_t *buf, size_t len);

/* Whether stored secret keys are encrypted at rest (e.g. ESP32 flash
 * encryption is on): 1 yes, 0 no (anyone who can read the storage can read
 * the keys), -1 not applicable / unknown. */
int trust_port_keys_encrypted(void);

#endif /* TRUST_PORT_H */
