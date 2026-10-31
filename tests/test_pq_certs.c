/*
 * test_pq_certs.c — certificates issued by ca/ (ca_tool, OpenSSL + oqsprovider) checked by the device's
 * wolfCrypt verifier (trust_verify_cert_with_pk with the wolf backend), in both signature modes.
 *
 *   usage: test_pq_certs <pki-dir> <foreign-pki-dir>     (each: ca_pk_<mode>.bin, client_<mode>.crt.der)
 *
 *   issue/verify   a CA-issued ML-DSA-65 cert (about 5.4 KB) verifies under the baked-in CA public key, and
 *                  its size fits the device buffers (MAX_CERT_DER_SIZE, the 6144 B cert cache)
 *   reject         a foreign CA's cert, a tampered cert (TBS byte, signature byte), a truncated cert, the
 *                  wrong expected CN
 *   outer algorithm the unsigned outer signatureAlgorithm must equal TBSCertificate.signature (RFC 5280 4.1.1.2) and
 *                  be this mode's algorithm: single-bit changes and whole replacement algorithm ids are rejected
 *   wrong algorithm a PQ cert under classical mode and a classical cert under PQ mode, a CA key of the wrong
 *                  length: all rejected
 *   dates          expired (one second past notAfter) and not yet valid (beyond the clock-skew allowance) are
 *                  rejected, the exact boundaries accepted; an unset clock rejects; the parsed dates agree with
 *                  timegm(); impossible dates (month 13, 30 February) do not parse
 */
#define _DEFAULT_SOURCE          /* timegm() */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/protocol.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/der_min.h"

static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)

static int slurp(const char *dir, const char *name, uint8_t *buf, size_t cap, size_t *len)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) { printf("cannot open %s\n", path); return -1; }
    *len = fread(buf, 1, cap, f);
    fclose(f);
    return *len ? 0 : -1;
}

/* the clock the verifier sees: a fixed time, or "not set" */
static int64_t g_now;
static int clock_fixed(int64_t *now) { *now = g_now; return 0; }
static int clock_unset(int64_t *now) { (void)now; return -1; }

/* "YYYY-MM-DD HH:MM:SS UTC" -> Unix time, with the C library (independent of der_min.c) */
static int64_t libc_epoch(const char *s)
{
    struct tm tm = {0};
    if (sscanf(s, "%d-%d-%d %d:%d:%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6) return -1;
    tm.tm_year -= 1900; tm.tm_mon -= 1;
    return (int64_t)timegm(&tm);
}

/* offset of the first UTCTime (tag 0x17, length 13) in the cert, i.e. notBefore's value; -1 if none */
static long find_utctime(const uint8_t *c, size_t n)
{
    for (size_t i = 0; i + 15 <= n; i++) if (c[i] == 0x17 && c[i + 1] == 13) return (long)i + 2;
    return -1;
}

static int check(sig_mode_t m, const uint8_t *capk, size_t calen, const uint8_t *cert, size_t clen, const char *cn)
{
    uint8_t pk[2048]; size_t pkl = 0;
    return trust_verify_cert_with_pk(m, capk, calen, cert, clen, cn, pk, sizeof pk, &pkl);
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s <pki> <foreign-pki>\n", argv[0]); return 2; }
    static uint8_t capk[2][2048], fcapk[2][2048], cert[2][8192], fcert[2][8192], bad[8192];
    size_t calen[2], fcalen[2], clen[2], fclen[2];
    const char *tag[2] = { "classical", "pq" };
    for (int i = 0; i < 2; i++) {
        char n[64];
        snprintf(n, sizeof n, "ca_pk_%s.bin", tag[i]);          if (slurp(argv[1], n, capk[i], sizeof capk[i], &calen[i])) return 2;
        if (slurp(argv[2], n, fcapk[i], sizeof fcapk[i], &fcalen[i])) return 2;
        snprintf(n, sizeof n, "client_%s.crt.der", tag[i]);     if (slurp(argv[1], n, cert[i], sizeof cert[i], &clen[i])) return 2;
        if (slurp(argv[2], n, fcert[i], sizeof fcert[i], &fclen[i])) return 2;
    }
    const sig_mode_t M[2] = { SIG_CLASSICAL, SIG_PQ };

    for (int i = 0; i < 2; i++) {
        printf("== %s certificates (%zu B)\n", tag[i], clen[i]);
        sig_mode_t m = M[i];
        CHECK("CA public key has the mode's length", calen[i] == trust_sig_pk_len(m));
        CHECK("accepts the CA-issued cert", check(m, capk[i], calen[i], cert[i], clen[i], NULL) == 0);
        CHECK("accepts with the right expected CN", check(m, capk[i], calen[i], cert[i], clen[i], TRUST_CN_CLIENT) == 0);
        CHECK("rejects the wrong expected CN", check(m, capk[i], calen[i], cert[i], clen[i], TRUST_CN_SERVER) != 0);
        CHECK("rejects a foreign CA's cert (right structure, wrong issuer key)", check(m, capk[i], calen[i], fcert[i], fclen[i], NULL) != 0);
        CHECK("a foreign CA key does not accept ours", check(m, fcapk[i], fcalen[i], cert[i], clen[i], NULL) != 0);

        /* single-bit tampering, by region. tbs = the bytes the CA signed; the gap between the TBS and the
         * signatureValue holds the OUTER signatureAlgorithm and the BIT STRING header, which are not signed.
         * Classical: every byte, every bit. PQ (5.4 KB, ML-DSA verify per probe): every TBS byte (bit 0),
         * every 17th signature byte, every gap byte (all bits). */
        const uint8_t *tbs, *sg; size_t tbs_len, sg_len;
        CHECK("cert parses into TBS and signature", der_cert_parts(cert[i], clen[i], &tbs, &tbs_len, &sg, &sg_len) == 0);
        size_t tbs_off = (size_t)(tbs - cert[i]), sig_off = (size_t)(sg - cert[i]);
        size_t gap_end = sig_off;                                       /* [tbs_off+tbs_len, sig_off) is the unsigned gap */
        int tbs_n = 0, tbs_rej = 0, sig_n = 0, sig_rej = 0, gap_n = 0, gap_acc = 0, other_n = 0, other_rej = 0;
        int full = (i == 0);
        for (size_t pos = 0; pos < clen[i]; pos++) {
            int in_tbs = pos >= tbs_off && pos < tbs_off + tbs_len;
            int in_gap = pos >= tbs_off + tbs_len && pos < gap_end;
            int in_sig = pos >= sig_off;
            if (!full && !in_gap && !in_tbs && !in_sig) continue;
            if (!full && in_sig && (pos - sig_off) % 17) continue;
            for (int bit = 0; bit < 8; bit++) {
                if (!full && !in_gap && bit) continue;
                memcpy(bad, cert[i], clen[i]); bad[pos] ^= (uint8_t)(1u << bit);
                int rejected = check(m, capk[i], calen[i], bad, clen[i], NULL) != 0;
                if (in_tbs)      { tbs_n++; tbs_rej += rejected; }
                else if (in_gap) { gap_n++; gap_acc += !rejected; }
                else if (in_sig) { sig_n++; sig_rej += rejected; }
                else             { other_n++; other_rej += rejected; }   /* the outer SEQUENCE header */
            }
        }
        CHECK("rejects every single-bit tamper in the signed TBS", tbs_rej == tbs_n && tbs_n > 0);
        CHECK("rejects every single-bit tamper in the signatureValue", sig_rej == sig_n && sig_n > 0);
        CHECK("rejects every single-bit tamper in the outer SEQUENCE header", other_rej == other_n);
        CHECK("rejects every single-bit tamper in the outer signatureAlgorithm / BIT STRING header (RFC 5280 4.1.1.2)",
              gap_acc == 0 && gap_n > 0);

        /* the outer signatureAlgorithm replaced by a complete, valid AlgorithmIdentifier: the other mode's, and
         * the same-mode one with a different OID; the DER lengths are re-encoded so the certificate stays well formed */
        static const uint8_t ALG_ED[]  = { 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };
        static const uint8_t ALG_MLD[] = { 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
        static const uint8_t ALG_MLD44[] = { 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
        const uint8_t *alg_new[2] = { i == 0 ? ALG_MLD : ALG_ED, i == 0 ? ALG_MLD44 : ALG_MLD44 };
        size_t alg_new_len[2] = { i == 0 ? sizeof ALG_MLD : sizeof ALG_ED, sizeof ALG_MLD44 };
        const char *alg_what[2] = { i == 0 ? "ML-DSA-65" : "Ed25519", "ML-DSA-44" };
        for (int k = 0; k < 2; k++) {
            size_t o_off = tbs_off + tbs_len;                           /* start of the outer AlgorithmIdentifier */
            size_t o_len = 2 + cert[i][o_off + 1];                      /* short-form length */
            /* Certificate ::= SEQUENCE { tbs, alg, sig }: re-encode the outer length around the new algorithm */
            size_t new_content = tbs_len + alg_new_len[k] + (clen[i] - o_off - o_len);
            uint8_t hdr[4]; size_t hl = 0;
            hdr[hl++] = 0x30;
            if (new_content < 128) hdr[hl++] = (uint8_t)new_content;
            else if (new_content < 256) { hdr[hl++] = 0x81; hdr[hl++] = (uint8_t)new_content; }
            else { hdr[hl++] = 0x82; hdr[hl++] = (uint8_t)(new_content >> 8); hdr[hl++] = (uint8_t)new_content; }
            size_t pos2 = 0;
            memcpy(bad + pos2, hdr, hl); pos2 += hl;
            memcpy(bad + pos2, tbs, tbs_len); pos2 += tbs_len;
            memcpy(bad + pos2, alg_new[k], alg_new_len[k]); pos2 += alg_new_len[k];
            memcpy(bad + pos2, cert[i] + o_off + o_len, clen[i] - o_off - o_len); pos2 += clen[i] - o_off - o_len;
            char nm[160];
            snprintf(nm, sizeof nm, "rejects a well-formed cert whose outer signatureAlgorithm says %s", alg_what[k]);
            CHECK(nm, check(m, capk[i], calen[i], bad, pos2, NULL) != 0);
            if (k == 0) {
                /* control: re-encoding with the ORIGINAL algorithm bytes must still verify, so the rejection above
                 * is caused by the algorithm field and not by the re-encoding */
                size_t ol = o_len, p3 = 0;
                size_t nc = tbs_len + ol + (clen[i] - o_off - o_len);
                uint8_t h2[4]; size_t h2l = 0;
                h2[h2l++] = 0x30;
                if (nc < 128) h2[h2l++] = (uint8_t)nc;
                else if (nc < 256) { h2[h2l++] = 0x81; h2[h2l++] = (uint8_t)nc; }
                else { h2[h2l++] = 0x82; h2[h2l++] = (uint8_t)(nc >> 8); h2[h2l++] = (uint8_t)nc; }
                memcpy(bad + p3, h2, h2l); p3 += h2l;
                memcpy(bad + p3, tbs, tbs_len); p3 += tbs_len;
                memcpy(bad + p3, cert[i] + o_off, ol); p3 += ol;
                memcpy(bad + p3, cert[i] + o_off + o_len, clen[i] - o_off - o_len); p3 += clen[i] - o_off - o_len;
                CHECK("control: the same re-encoding with the original algorithm still verifies", check(m, capk[i], calen[i], bad, p3, NULL) == 0);
            }
        }
        CHECK("rejects a truncated cert", check(m, capk[i], calen[i], cert[i], clen[i] - 10, NULL) != 0);
        CHECK("rejects an empty cert", check(m, capk[i], calen[i], cert[i], 0, NULL) != 0);
        CHECK("rejects a CA key of the wrong length", check(m, capk[i], calen[i] - 1, cert[i], clen[i], NULL) != 0);

        /* dates */
        int64_t nb = 0, na = 0;
        char snb[40], sna[40];
        CHECK("validity dates parse", der_cert_validity_epoch(cert[i], clen[i], &nb, &na) == 0 &&
                                      der_cert_validity(cert[i], clen[i], snb, sizeof snb, sna, sizeof sna) == 0);
        CHECK("parsed dates agree with timegm()", nb == libc_epoch(snb) && na == libc_epoch(sna));
        CHECK("notAfter is after notBefore", na > nb);
        CHECK("accepted with the real clock (freshly issued)", check(m, capk[i], calen[i], cert[i], clen[i], NULL) == 0);
        trust_set_clock(clock_fixed);
        g_now = na;                              CHECK("accepted at exactly notAfter", check(m, capk[i], calen[i], cert[i], clen[i], NULL) == 0);
        g_now = na + 1;                          CHECK("rejected one second after notAfter (expired)", check(m, capk[i], calen[i], cert[i], clen[i], NULL) != 0);
        g_now = na + 400LL * 86400;              CHECK("rejected a year after expiry", check(m, capk[i], calen[i], cert[i], clen[i], NULL) != 0);
        g_now = nb - TRUST_CLOCK_SKEW_S;         CHECK("accepted at notBefore minus the skew allowance", check(m, capk[i], calen[i], cert[i], clen[i], NULL) == 0);
        g_now = nb - TRUST_CLOCK_SKEW_S - 1;     CHECK("rejected before notBefore minus the skew allowance (not yet valid)", check(m, capk[i], calen[i], cert[i], clen[i], NULL) != 0);
        trust_set_clock(clock_unset);
        CHECK("rejected when the clock is not set (strict build)", check(m, capk[i], calen[i], cert[i], clen[i], NULL) != 0);
        trust_set_clock(NULL);
        CHECK("accepted again with the default clock", check(m, capk[i], calen[i], cert[i], clen[i], NULL) == 0);

        long off = find_utctime(cert[i], clen[i]);
        int64_t x, y;
        CHECK("found notBefore as a UTCTime", off > 0);
        if (off > 0) {
            memcpy(bad, cert[i], clen[i]);
            memcpy(bad + off + 2, "13", 2);      /* YYMMDD: month 13 */
            CHECK("month 13 does not parse", der_cert_validity_epoch(bad, clen[i], &x, &y) != 0);
            memcpy(bad, cert[i], clen[i]);
            memcpy(bad + off + 2, "0230", 4);    /* 30 February */
            CHECK("30 February does not parse", der_cert_validity_epoch(bad, clen[i], &x, &y) != 0);
            memcpy(bad, cert[i], clen[i]);
            bad[off + 12] = 'X';                 /* no trailing Z */
            CHECK("a time without the Z does not parse", der_cert_validity_epoch(bad, clen[i], &x, &y) != 0);
        }
    }

    puts("== wrong algorithm");
    CHECK("a PQ cert under classical mode (classical CA key) is rejected", check(SIG_CLASSICAL, capk[0], calen[0], cert[1], clen[1], NULL) != 0);
    CHECK("a classical cert under PQ mode (PQ CA key) is rejected",        check(SIG_PQ, capk[1], calen[1], cert[0], clen[0], NULL) != 0);
    CHECK("a PQ cert checked with the classical CA key under PQ mode is rejected (key length)", check(SIG_PQ, capk[0], calen[0], cert[1], clen[1], NULL) != 0);
    CHECK("a classical cert checked with the PQ CA key under classical mode is rejected (key length)", check(SIG_CLASSICAL, capk[1], calen[1], cert[0], clen[0], NULL) != 0);

    puts("== sizes against the device buffers");
    CHECK("PQ cert fits MAX_CERT_DER_SIZE (8192)", clen[1] <= MAX_CERT_DER_SIZE);
    CHECK("PQ cert fits the 6144 B cert cache (trust_anchor.c)", clen[1] <= 6144);
    CHECK("classical cert fits the 512 B classical cache slot", clen[0] <= 512);
    printf("  info: classical cert %zu B, PQ cert %zu B\n", clen[0], clen[1]);

    puts(fails ? "PQ CERTS FAILED" : "PQ CERTS PASSED");
    return fails ? 1 : 0;
}
