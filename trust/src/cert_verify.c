#include <stdio.h>
#include <string.h>

#include "Crypto/include/crypto_api.h"
#include "trust/include/cert_verify.h"
#include "trust/include/trust_anchor.h"

#define CV_DOMAIN "PQ-IoT CertVerify v2"

/* The algorithm the signature is made with, as a fixed id that is part of the signed bytes (not a display
 * name). v1 signed only the label and the transcript hash, so the algorithm was bound only indirectly,
 * through the modes that happen to be in the transcript. */
static const char *alg_id(sig_mode_t mode) { return mode == SIG_PQ ? "ML-DSA-65" : "Ed25519"; }

/* signed message = domain || 0x00 || label || 0x00 || alg id || 0x00 || transcript hash */
static size_t build_message(uint8_t *buf, size_t cap, const char *label, sig_mode_t mode, const uint8_t thash[32])
{
    const char *alg = alg_id(mode);
    size_t dom = sizeof(CV_DOMAIN);          /* includes the NUL */
    size_t lab = strlen(label) + 1;          /* includes the NUL */
    size_t alen = strlen(alg) + 1;           /* includes the NUL */
    if (dom + lab + alen + 32 > cap) return 0;
    memcpy(buf, CV_DOMAIN, dom);
    memcpy(buf + dom, label, lab);
    memcpy(buf + dom + lab, alg, alen);
    memcpy(buf + dom + lab + alen, thash, 32);
    return dom + lab + alen + 32;
}

/* Narrates what is being signed / checked (when trust_set_trace() is on). */
static void trace_message(FILE *t, const char *label, const uint8_t thash[32], size_t msg_len,
                          sig_mode_t mode)
{
    char hex[65];
    trust_hex(thash, 32, hex);
    fprintf(t, "    │  signed content : \"%s\" | 0x00 | \"%s\" | 0x00 | \"%s\" | 0x00 | transcript hash  (%zu bytes)\n",
            CV_DOMAIN, label, alg_id(mode), msg_len);
    fprintf(t, "    │  role label     : \"%s\" (stops one side's signature being replayed to the other)\n", label);
    fprintf(t, "    │  transcript     : SHA-256 %s\n", hex);
    fprintf(t, "    │                   covers hellos, chosen modes, both KEM keys, nonces and both certs%s\n",
            strcmp(label, CERT_VERIFY_LABEL_GATEWAY) == 0 ? ", and the Server's CertVerify" : "");
    fprintf(t, "    │  algorithm      : %s\n", trust_mode_name(mode));
}

int cert_verify_make(session_ctx_t *ctx, const char *label,
                     const uint8_t thash[32], const uint8_t *sk,
                     msg_cert_verify_t *out)
{
    uint8_t msg[96];
    size_t msg_len = build_message(msg, sizeof(msg), label, ctx->sig_mode, thash);
    if (!msg_len) return -1;

    FILE *t = trust_trace_file();
    if (t) {
        fprintf(t, "    ┌─ signing a proof of key possession\n");
        trace_message(t, label, thash, msg_len, ctx->sig_mode);
    }

    size_t sig_len = 0;
    memset(out, 0, sizeof(*out));
    if (sign(ctx, msg, msg_len, (uint8_t *)sk, out->sig, &sig_len) != CRYPTO_OK ||
        sig_len == 0 || sig_len > sizeof(out->sig)) {
        if (t) fprintf(t, "    └─ signing FAILED\n");
        fprintf(stderr, "  [cert_verify] signing failed\n");
        return -1;
    }
    out->sig_len = (uint16_t)sig_len;
    if (t) {
        char hex[2 * 16 + 1];
        trust_hex(out->sig, sig_len < 16 ? sig_len : 16, hex);
        fprintf(t, "    │  signature      : %zu bytes, starts %s...\n", sig_len, hex);
        fprintf(t, "    └─ signed with this node's secret key (never sent)\n");
    }
    return 0;
}

int cert_verify_check(session_ctx_t *ctx, const char *label,
                      const uint8_t thash[32], const uint8_t *peer_pk,
                      const msg_cert_verify_t *msg)
{
    uint8_t buf[96];
    size_t buf_len = build_message(buf, sizeof(buf), label, ctx->sig_mode, thash);
    if (!buf_len || msg->sig_len == 0 || msg->sig_len > sizeof(msg->sig)) return -1;

    FILE *t = trust_trace_file();
    if (t) {
        char fp[65];
        trust_fingerprint_hex(peer_pk, trust_sig_pk_len(ctx->sig_mode), fp);
        fprintf(t, "    ┌─ checking the peer's proof of key possession\n");
        trace_message(t, label, thash, buf_len, ctx->sig_mode);
        fprintf(t, "    │  signature      : %u bytes received\n", (unsigned)msg->sig_len);
        fprintf(t, "    │  verifying key  : the key from the peer's CA-verified cert, SHA-256 %s\n", fp);
    }

    if (verify(ctx, buf, buf_len, (uint8_t *)peer_pk, (uint8_t *)msg->sig, msg->sig_len) != CRYPTO_OK) {
        if (t) fprintf(t, "    └─ signature does NOT verify — REJECTED\n");
        fprintf(stderr, "  [cert_verify] signature does not verify — peer does not hold the cert's key\n");
        return -1;
    }
    if (t) fprintf(t, "    └─ VALID — the peer holds the secret key for its certificate\n");
    return 0;
}
