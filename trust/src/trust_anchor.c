/*
 * trust_anchor.c — accessors over the build-time trust data, plus loading of
 * this node's secret key.
 *
 * Needs, on the include path (see Makefile):
 *   trust/generated/ca_pk.h            — CA public keys (shared by all nodes)
 *   trust/generated/<node>/node_cert.h — this node's certs + TRUST_NODE_NAME/CN
 * both written by `ca_tool embed`. With -DTRUST_NODE_CERT_STORE the second is
 * only <node>/node_id.h (name and CN) and the cert is read from the port.
 */

#include <stdio.h>
#include <string.h>

#include "trust/include/der_min.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"
#include "ca_pk.h"      /* TRUST_CA_PK_CLASSICAL[], TRUST_CA_PK_PQ[] */
#ifdef TRUST_NODE_CERT_STORE
/* Self-provisioning node: only its identity is compiled in; the CA-issued cert
 * comes from the platform port (trust_port.h) once the CA has signed the
 * device's request. `ca_tool embed --ca-only` writes node_id.h. */
#include "node_id.h"    /* TRUST_NODE_NAME, TRUST_NODE_CN */
#else
#include "node_cert.h"  /* TRUST_NODE_CERT_CLASSICAL[], TRUST_NODE_CERT_PQ[], TRUST_NODE_NAME, TRUST_NODE_CN */
#endif

const uint8_t *trust_ca_pk(sig_mode_t mode, size_t *len_out)
{
    if (mode == SIG_PQ) {
        if (len_out) *len_out = sizeof(TRUST_CA_PK_PQ);
        return TRUST_CA_PK_PQ;
    }
    if (len_out) *len_out = sizeof(TRUST_CA_PK_CLASSICAL);
    return TRUST_CA_PK_CLASSICAL;
}

#ifdef TRUST_NODE_CERT_STORE
/* Room for an Ed25519 cert (238 B) and an ML-DSA-65 cert (5429 B) with slack. */
static uint8_t g_cert_cache[2][6144];

const uint8_t *trust_node_cert(sig_mode_t mode, size_t *len_out)
{
    int i = (mode == SIG_PQ);
    size_t cap = i ? sizeof(g_cert_cache[1]) : 512, len = 0;
    if (trust_port_load_cert(mode, TRUST_NODE_NAME, g_cert_cache[i], cap, &len) != 0) {
        if (len_out) *len_out = 0;
        return NULL;
    }
    if (len_out) *len_out = len;
    return g_cert_cache[i];
}
#else
const uint8_t *trust_node_cert(sig_mode_t mode, size_t *len_out)
{
    if (mode == SIG_PQ) {
        if (len_out) *len_out = sizeof(TRUST_NODE_CERT_PQ);
        return TRUST_NODE_CERT_PQ;
    }
    if (len_out) *len_out = sizeof(TRUST_NODE_CERT_CLASSICAL);
    return TRUST_NODE_CERT_CLASSICAL;
}
#endif

const char *trust_node_name(void) { return TRUST_NODE_NAME; }
const char *trust_node_cn(void)   { return TRUST_NODE_CN; }

int trust_verify_peer_cert(sig_mode_t mode,
                           const uint8_t *cert_der, size_t cert_len,
                           const char *expected_cn,
                           uint8_t *pk_out, size_t pk_cap, size_t *pk_len_out)
{
    size_t ca_len;
    const uint8_t *ca = trust_ca_pk(mode, &ca_len);
    return trust_verify_cert_with_pk(mode, ca, ca_len, cert_der, cert_len,
                                     expected_cn, pk_out, pk_cap, pk_len_out);
}

int trust_check_baked_cert(sig_mode_t mode)
{
    size_t cert_len;
    const uint8_t *cert = trust_node_cert(mode, &cert_len);
    if (!cert || cert_len == 0) return -1;   /* no cert installed yet (store mode) */
    return trust_verify_peer_cert(mode, cert, cert_len, TRUST_NODE_CN, NULL, 0, NULL);
}

int trust_load_node_identity(sig_mode_t mode, uint8_t *pk_out, uint8_t *sk_out)
{
    size_t pk_len = trust_sig_pk_len(mode);

    /* Where the secret key lives is the port's business (files, NVS, a secure
     * element, ...). It may also report that this device keeps none. */
    int rc = trust_port_load_identity(mode, TRUST_NODE_NAME, pk_out, sk_out);
    if (rc != 0) return rc;

    /* The baked cert must verify under the baked CA key, be ours, and bind
     * exactly this key — otherwise the node could never authenticate. */
    size_t cert_len;
    const uint8_t *cert = trust_node_cert(mode, &cert_len);
    const uint8_t *cert_pk;
    size_t cert_pk_len;
    if (!cert || cert_len == 0) {
        fprintf(stderr, "  [trust] no %s cert installed for this node yet\n", mode == SIG_PQ ? "PQ" : "Classical");
        return -1;
    }
    if (trust_check_baked_cert(mode) < 0) {
        fprintf(stderr, "  [trust] this node's cert does not verify under the baked CA key\n");
        return -1;
    }
    if (der_cert_spki_raw_pk(cert, cert_len, &cert_pk, &cert_pk_len) < 0 ||
        cert_pk_len != pk_len || memcmp(cert_pk, pk_out, pk_len) != 0) {
        fprintf(stderr, "  [trust] the loaded %s key does not match the baked %s cert — "
                        "re-enroll or re-embed\n", mode == SIG_PQ ? "PQ" : "Classical",
                mode == SIG_PQ ? "PQ" : "Classical");
        return -1;
    }
    return 0;
}
