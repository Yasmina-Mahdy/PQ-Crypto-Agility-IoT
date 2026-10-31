/*
 * csr.c — building a certificate request. See trust/include/csr.h.
 * Portable C; the signature comes from the linked backend (trust_backend_sign).
 */

#include <string.h>

#include "trust/include/csr.h"
#include "trust/include/trust_anchor.h"

size_t trust_csr_pop_message(uint8_t *buf,
                             const char node[CSR_NODE_LEN], const char cn[CSR_CN_LEN],
                             sig_mode_t mode, const uint8_t *pk, size_t pk_len)
{
    size_t off = 0;
    memcpy(buf + off, CSR_POP_TAG, sizeof(CSR_POP_TAG)); off += sizeof(CSR_POP_TAG);
    memcpy(buf + off, node, CSR_NODE_LEN);               off += CSR_NODE_LEN;
    memcpy(buf + off, cn, CSR_CN_LEN);                   off += CSR_CN_LEN;
    buf[off++] = (uint8_t)mode;
    memcpy(buf + off, pk, pk_len);                       off += pk_len;
    return off;
}

int trust_csr_build(const char *node, const char *cn, int count,
                    const sig_mode_t *modes, const uint8_t *const *pks, const uint8_t *const *sks,
                    uint8_t *out, size_t cap, size_t *len_out)
{
    char node_f[CSR_NODE_LEN] = {0}, cn_f[CSR_CN_LEN] = {0};
    if (count < 1 || count > 2 || strlen(node) >= CSR_NODE_LEN || strlen(cn) >= CSR_CN_LEN) return -1;
    memcpy(node_f, node, strlen(node));
    memcpy(cn_f, cn, strlen(cn));

    size_t off = 0;
    if (cap < CSR_MAGIC_LEN + 1 + CSR_NODE_LEN + CSR_CN_LEN + 1) return -1;
    memcpy(out + off, CSR_MAGIC, CSR_MAGIC_LEN); off += CSR_MAGIC_LEN;
    out[off++] = CSR_VERSION;
    memcpy(out + off, node_f, CSR_NODE_LEN);     off += CSR_NODE_LEN;
    memcpy(out + off, cn_f, CSR_CN_LEN);         off += CSR_CN_LEN;
    out[off++] = (uint8_t)count;

    for (int i = 0; i < count; i++) {
        size_t pk_len = trust_sig_pk_len(modes[i]);
        uint8_t msg[CSR_POP_MAX];
        size_t msg_len = trust_csr_pop_message(msg, node_f, cn_f, modes[i], pks[i], pk_len);

        /* entry header + pk first, so the signature can be written straight after */
        if (off + 1 + 2 + pk_len + 2 + TRUST_SIG_MAX > cap) return -1;
        out[off++] = (uint8_t)modes[i];
        out[off++] = (uint8_t)(pk_len & 0xFF);
        out[off++] = (uint8_t)(pk_len >> 8);
        memcpy(out + off, pks[i], pk_len); off += pk_len;

        size_t sig_len = 0;
        if (trust_backend_sign(modes[i], sks[i], msg, msg_len, out + off + 2, &sig_len) != 0 || sig_len == 0)
            return -1;
        out[off++] = (uint8_t)(sig_len & 0xFF);
        out[off++] = (uint8_t)(sig_len >> 8);
        off += sig_len;
    }
    *len_out = off;
    return 0;
}
