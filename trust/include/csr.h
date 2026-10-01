#ifndef TRUST_CSR_H
#define TRUST_CSR_H

/*
 * csr.h — the certificate request ("CSR") a node sends to the CA operator.
 * One definition shared by everything that makes or reads one: ca_tool (PC),
 * and a self-provisioning device such as the ESP32 client.
 *
 * File / wire layout (little-endian):
 *   "PQIOTCSR" | version=1 | node[16] | cn[32] | count
 *   count x { mode(1) | pk_len(2) | pk | sig_len(2) | sig }
 * sig = sign("PQIOT-CSR-v1\0" | node[16] | cn[32] | mode | pk) under the node's
 * own key for that mode: proof that the requester holds the secret key.
 */

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"

#define CSR_MAGIC     "PQIOTCSR"
#define CSR_MAGIC_LEN 8
#define CSR_VERSION   1
#define CSR_NODE_LEN  16
#define CSR_CN_LEN    32
#define CSR_POP_TAG   "PQIOT-CSR-v1"   /* signed with its trailing NUL */
/* Size of the message signed as proof of possession (tag+NUL, node, cn, mode, largest pk). */
#define CSR_POP_MAX   2200
/* Largest CSR with both an Ed25519 and an ML-DSA-65 entry: 58 + (1+2+32+2+64) + (1+2+1952+2+3309). */
#define CSR_BUILT_MAX 5632

/* The message a node signs as proof of possession. Returns its length. */
size_t trust_csr_pop_message(uint8_t *buf,
                             const char node[CSR_NODE_LEN], const char cn[CSR_CN_LEN],
                             sig_mode_t mode, const uint8_t *pk, size_t pk_len);

/* Builds a CSR for `node` / `cn` (NUL-terminated names, which are zero-padded
 * into the fixed fields) covering `count` (1 or 2) keypairs, signing each
 * proof of possession with the matching secret key through the signature
 * backend. pks[i] / sks[i] are the raw keys for modes[i]. Returns 0 and the
 * length in *len_out, or -1 (cap too small, name too long, signing failed). */
int trust_csr_build(const char *node, const char *cn, int count,
                    const sig_mode_t *modes, const uint8_t *const *pks, const uint8_t *const *sks,
                    uint8_t *out, size_t cap, size_t *len_out);

#endif /* TRUST_CSR_H */
