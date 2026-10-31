/*
 * trust_verify.c — CA-signature check of a DER cert against an explicit CA
 * public key. No baked data and no crypto library here (the signature check
 * itself is trust_backend_verify), so ca_tool can use it before any trust
 * header has been generated.
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "trust/include/der_min.h"
#include "trust/include/trust_anchor.h"

static FILE *g_trace = NULL;
static int   g_dump  = 1;

static int default_clock(int64_t *now)
{
    time_t t = time(NULL);
    if (t == (time_t)-1 || (int64_t)t < TRUST_CLOCK_FLOOR) return -1;
    *now = (int64_t)t;
    return 0;
}

static trust_clock_fn g_clock = default_clock;

void trust_set_clock(trust_clock_fn fn) { g_clock = fn ? fn : default_clock; }

void  trust_set_trace(FILE *f) { g_trace = f; }
FILE *trust_trace_file(void)   { return g_trace; }

void trust_set_dump(int on)  { g_dump = on; }
int  trust_dump_enabled(void) { return g_dump; }

const char *trust_mode_name(sig_mode_t mode) { return mode == SIG_PQ ? "ML-DSA-65" : "Ed25519"; }

void trust_hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
    out[2 * n] = '\0';
}

void trust_fingerprint_hex(const uint8_t *data, size_t len, char out[65])
{
    uint8_t h[32];
    if (trust_backend_sha256(data, len, h) != 0) { strcpy(out, "?"); return; }
    trust_hex(h, 32, out);
}

/* Well-known signature / key algorithm OIDs, for display. */
static const char *oid_name(const char *dotted)
{
    if (strcmp(dotted, "1.3.101.112") == 0)               return "Ed25519";
    if (strcmp(dotted, "2.16.840.1.101.3.4.3.17") == 0)   return "ML-DSA-44";
    if (strcmp(dotted, "2.16.840.1.101.3.4.3.18") == 0)   return "ML-DSA-65";
    if (strcmp(dotted, "2.16.840.1.101.3.4.3.19") == 0)   return "ML-DSA-87";
    return NULL;
}

static void alg_string(const uint8_t *oid, size_t oid_len, char *out, size_t cap)
{
    char dotted[64];
    if (der_oid_to_string(oid, oid_len, dotted, sizeof(dotted)) < 0) { snprintf(out, cap, "?"); return; }
    const char *name = oid_name(dotted);
    snprintf(out, cap, "%s (OID %s)", name ? name : "unrecognised algorithm", dotted);
}

void trust_print_hex_block(FILE *f, const char *indent, const uint8_t *b, size_t n)
{
    if (!f) return;
    for (size_t off = 0; off < n; off += 32) {
        size_t m = (n - off < 32) ? n - off : 32;
        fprintf(f, "%s%04zx  ", indent, off);
        for (size_t j = 0; j < m; j++) fprintf(f, "%02x", b[off + j]);
        fputc('\n', f);
    }
}

void trust_print_pem(FILE *f, const char *indent, const char *label, const uint8_t *d, size_t n)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!f) return;
    fprintf(f, "%s-----BEGIN %s-----\n", indent, label);
    char line[65];
    size_t col = 0;
    for (size_t i = 0; i < n; i += 3) {
        size_t rem = n - i;
        uint32_t v = (uint32_t)d[i] << 16 | (rem > 1 ? (uint32_t)d[i + 1] << 8 : 0) | (rem > 2 ? d[i + 2] : 0);
        line[col++] = T[(v >> 18) & 63];
        line[col++] = T[(v >> 12) & 63];
        line[col++] = rem > 1 ? T[(v >> 6) & 63] : '=';
        line[col++] = rem > 2 ? T[v & 63] : '=';
        if (col == 64) { line[col] = '\0'; fprintf(f, "%s%s\n", indent, line); col = 0; }
    }
    if (col) { line[col] = '\0'; fprintf(f, "%s%s\n", indent, line); }
    fprintf(f, "%s-----END %s-----\n", indent, label);
}

static void print_hex_line(FILE *f, const char *indent, const char *label,
                           const uint8_t *b, size_t n)
{
    char hex[2 * 32 + 1];
    size_t m = n > 32 ? 32 : n;
    trust_hex(b, m, hex);
    fprintf(f, "%s%-14s: %s%s\n", indent, label, hex, n > m ? "..." : "");
}

void trust_print_cert_info(FILE *f, const char *indent, const uint8_t *der, size_t len)
{
    if (!f) return;
    char fp[65], buf[128], buf2[64];
    const uint8_t *p;
    size_t n;

    trust_fingerprint_hex(der, len, fp);
    fprintf(f, "%s%-14s: %zu bytes DER, SHA-256 %s\n", indent, "certificate", len, fp);
    if (der_cert_serial(der, len, &p, &n) == 0)
        print_hex_line(f, indent, "serial", p, n);
    if (der_cert_issuer_cn(der, len, buf, sizeof(buf)) == 0)
        fprintf(f, "%s%-14s: CN=%s\n", indent, "issuer", buf);
    if (der_cert_subject_cn(der, len, buf, sizeof(buf)) == 0)
        fprintf(f, "%s%-14s: CN=%s\n", indent, "subject", buf);
    if (der_cert_validity(der, len, buf, sizeof(buf), buf2, sizeof(buf2)) == 0)
        fprintf(f, "%s%-14s: %s  ->  %s\n", indent, "validity", buf, buf2);
    if (der_cert_sig_oid(der, len, &p, &n) == 0) {
        alg_string(p, n, buf, sizeof(buf));
        fprintf(f, "%s%-14s: %s\n", indent, "signed with", buf);
    }
    const uint8_t *pk = NULL;
    size_t pk_len = 0;
    if (der_cert_spki_oid(der, len, &p, &n) == 0) {
        alg_string(p, n, buf, sizeof(buf));
        if (der_cert_spki_raw_pk(der, len, &pk, &pk_len) == 0) {
            trust_fingerprint_hex(pk, pk_len, fp);
            fprintf(f, "%s%-14s: %s, %zu bytes raw, SHA-256 %s\n", indent, "subject key", buf, pk_len, fp);
        } else {
            pk = NULL;
            fprintf(f, "%s%-14s: %s\n", indent, "subject key", buf);
        }
    }

    if (g_dump) {
        char ind2[64];
        snprintf(ind2, sizeof(ind2), "%s    ", indent);
        if (pk) {
            fprintf(f, "%s%-14s: %zu bytes, hex (offset  bytes)\n", indent, "public key", pk_len);
            trust_print_hex_block(f, ind2, pk, pk_len);
        }
        fprintf(f, "%s%-14s: PEM — save to a file, inspect with  openssl x509 -text -noout -in FILE\n",
                indent, "certificate");
        trust_print_pem(f, ind2, "CERTIFICATE", der, len);
    }
}

size_t trust_sig_pk_len(sig_mode_t mode) { return (mode == SIG_PQ) ? 1952 : 32; }
size_t trust_sig_sk_len(sig_mode_t mode) { return (mode == SIG_PQ) ? 4032 : 64; }

static int reject(const char *why)
{
    fprintf(stderr, "  [trust] cert rejected: %s\n", why);
    return -1;
}

/* One numbered line of the narration; a no-op when tracing is off. */
#define TRACE(...) do { if (g_trace) fprintf(g_trace, __VA_ARGS__); } while (0)

int trust_cn_matches(const char *cn, const char *pattern)
{
    if (!cn || !pattern) return 0;
    size_t cn_len = strlen(cn);
    const char *p = pattern;
    for (;;) {
        const char *bar = strchr(p, '|');
        size_t n = bar ? (size_t)(bar - p) : strlen(p);
        if (n > 0 && p[n - 1] == '*') {
            if (cn_len >= n - 1 && strncmp(cn, p, n - 1) == 0 && cn_len > n - 1) return 1;
        } else if (n == cn_len && strncmp(cn, p, n) == 0) {
            return 1;
        }
        if (!bar) return 0;
        p = bar + 1;
    }
}

static int fail(const char *why)
{
    TRACE("    └─ REJECTED\n");
    return reject(why);
}

int trust_verify_cert_with_pk(sig_mode_t mode,
                              const uint8_t *ca_pk, size_t ca_pk_len,
                              const uint8_t *cert_der, size_t cert_len,
                              const char *expected_cn,
                              uint8_t *pk_out, size_t pk_cap, size_t *pk_len_out)
{
    char fp[65], cn[64], alg[96];

    if (!ca_pk || !cert_der || ca_pk_len != trust_sig_pk_len(mode)) {
        TRACE("    ┌─ certificate check (%s)\n", trust_mode_name(mode));
        return fail("bad arguments / CA public key size");
    }
    trust_fingerprint_hex(ca_pk, ca_pk_len, fp);
    TRACE("    ┌─ certificate check — %s, against the baked-in CA public key\n", trust_mode_name(mode));
    TRACE("    │  trust anchor  : CA public key, %zu bytes, SHA-256 %s\n", ca_pk_len, fp);

    const uint8_t *tbs, *sig, *pk;
    size_t tbs_len, sig_len, pk_len;
    if (der_cert_parts(cert_der, cert_len, &tbs, &tbs_len, &sig, &sig_len) < 0) {
        TRACE("    │  1. structure  : ✗ not a well-formed certificate\n");
        return fail("malformed certificate");
    }
    TRACE("    │  1. structure  : ✓ well-formed — %zu bytes = TBSCertificate %zu B + signatureValue %zu B\n",
          cert_len, tbs_len, sig_len);

    if (der_cert_issuer_cn(cert_der, cert_len, cn, sizeof(cn)) < 0 || strcmp(cn, TRUST_CN_CA) != 0) {
        TRACE("    │  2. issuer     : ✗ CN=%s, expected CN=" TRUST_CN_CA "\n",
              der_cert_issuer_cn(cert_der, cert_len, cn, sizeof(cn)) == 0 ? cn : "(unreadable)");
        return fail("issuer is not " TRUST_CN_CA);
    }
    TRACE("    │  2. issuer     : ✓ CN=%s — the CA this node trusts\n", cn);

    if (expected_cn) {
        if (der_cert_subject_cn(cert_der, cert_len, cn, sizeof(cn)) < 0 || !trust_cn_matches(cn, expected_cn)) {
            TRACE("    │  3. subject    : ✗ CN=%s, expected CN=%s\n",
                  der_cert_subject_cn(cert_der, cert_len, cn, sizeof(cn)) == 0 ? cn : "(unreadable)", expected_cn);
            fprintf(stderr, "  [trust] cert rejected: subject CN is not '%s'\n", expected_cn);
            TRACE("    └─ REJECTED\n");
            return -1;
        }
        TRACE("    │  3. subject    : ✓ CN=%s — the peer we expect\n", cn);
    } else {
        TRACE("    │  3. subject    : (no expected name given — not checked)\n");
    }

    if (der_cert_spki_raw_pk(cert_der, cert_len, &pk, &pk_len) < 0 || pk_len != trust_sig_pk_len(mode)) {
        TRACE("    │  4. subject key: ✗ missing, or not a %zu-byte %s key\n",
              trust_sig_pk_len(mode), trust_mode_name(mode));
        return fail("subject public key missing or wrong size for this mode");
    }
    trust_fingerprint_hex(pk, pk_len, fp);
    TRACE("    │  4. subject key: ✓ %zu bytes raw (%s expects %zu) — SHA-256 %s\n",
          pk_len, trust_mode_name(mode), trust_sig_pk_len(mode), fp);

    const uint8_t *oid;
    size_t oid_len;
    if (der_cert_sig_oid(cert_der, cert_len, &oid, &oid_len) == 0) alg_string(oid, oid_len, alg, sizeof(alg));
    else snprintf(alg, sizeof(alg), "?");

    /* The CA's signature covers the TBSCertificate only, so the OUTER signatureAlgorithm is unauthenticated.
     * RFC 5280 4.1.1.2 requires it to equal TBSCertificate.signature; and the algorithm that was used must be
     * the one this mode verifies with (the verifier never chooses the algorithm from the certificate). */
    if (der_cert_sig_alg_consistent(cert_der, cert_len) < 0) {
        TRACE("    │  5. CA signature: ✗ the outer signatureAlgorithm differs from the signed TBSCertificate.signature\n");
        return fail("outer signatureAlgorithm does not match the signed TBSCertificate.signature");
    }
    {
        static const uint8_t OID_ED25519[]   = { 0x2b, 0x65, 0x70 };                                     /* 1.3.101.112 */
        static const uint8_t OID_MLDSA65[]   = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 }; /* 2.16.840.1.101.3.4.3.18 */
        const uint8_t *want = (mode == SIG_PQ) ? OID_MLDSA65 : OID_ED25519;
        size_t want_len = (mode == SIG_PQ) ? sizeof(OID_MLDSA65) : sizeof(OID_ED25519);
        if (der_cert_sig_oid(cert_der, cert_len, &oid, &oid_len) < 0 || oid_len != want_len || memcmp(oid, want, want_len) != 0) {
            TRACE("    │  5. CA signature: ✗ %s is not the %s signature algorithm this node verifies with\n", alg, trust_mode_name(mode));
            return fail("certificate is not signed with this mode's algorithm");
        }
    }
    if (trust_backend_verify(mode, ca_pk, ca_pk_len, tbs, tbs_len, sig, sig_len) != 0) {
        TRACE("    │  5. CA signature: ✗ %s, %zu-byte signature over the %zu-byte TBS does NOT verify\n",
              alg, sig_len, tbs_len);
        return fail("CA signature does not verify");
    }
    TRACE("    │  5. CA signature: ✓ %s, %zu-byte signature over the %zu-byte TBS verifies under the CA key\n",
          alg, sig_len, tbs_len);

    /* Dates come after the CA signature, so they are only read from a certificate the CA really issued. */
    {
        char nb[40], na[40];
        int64_t t_nb, t_na, now;
        if (der_cert_validity_epoch(cert_der, cert_len, &t_nb, &t_na) < 0 ||
            der_cert_validity(cert_der, cert_len, nb, sizeof(nb), na, sizeof(na)) < 0 || t_na < t_nb) {
            TRACE("    │  6. validity   : ✗ missing, malformed or impossible dates\n");
            return fail("certificate validity dates are malformed");
        }
        if (g_clock(&now) < 0) {
#ifdef TRUST_CLOCK_OPTIONAL
            TRACE("    │  6. validity   : %s -> %s (NOT checked: this node's clock is not set)\n", nb, na);
#else
            TRACE("    │  6. validity   : %s -> %s, ✗ this node's clock is not set, so expiry cannot be checked\n", nb, na);
            return fail("system clock not set (before 2025): cannot check certificate dates");
#endif
        } else if (now > t_na) {
            TRACE("    │  6. validity   : ✗ EXPIRED %s (now %lld s past notAfter)\n", na, (long long)(now - t_na));
            return fail("certificate has expired");
        } else if (now < t_nb - TRUST_CLOCK_SKEW_S) {
            TRACE("    │  6. validity   : ✗ NOT YET VALID until %s (%lld s from now)\n", nb, (long long)(t_nb - now));
            return fail("certificate is not yet valid");
        } else {
            TRACE("    │  6. validity   : ✓ %s -> %s, now inside (%lld days left)\n", nb, na,
                  (long long)((t_na - now) / 86400));
        }
    }

    if (pk_out) {
        if (pk_cap < pk_len) return fail("output buffer too small");
        memcpy(pk_out, pk, pk_len);
        if (pk_len_out) *pk_len_out = pk_len;
    }
    TRACE("    └─ ACCEPTED — subject key extracted for later use\n");
    return 0;
}
