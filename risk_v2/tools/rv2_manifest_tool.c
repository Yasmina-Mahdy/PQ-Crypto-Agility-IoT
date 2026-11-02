/* rv2_manifest_tool: make and sign device manifests for the gateway's risk engine (Ed25519 via Crypto/include/crypto_api.h).
 *   rv2_manifest_tool keygen <prefix>                    -> <prefix>.pk (64 hex, give to the gateway) and <prefix>.sk (128 hex, keep secret, mode 0600)
 *   rv2_manifest_tool sign <prefix>.sk <manifest.json>   -> signed manifest on stdout (the input's "signature" may be any placeholder string)
 *   rv2_manifest_tool check <prefix>.pk <manifest.json> <cert-serial> <YYYY-MM-DD>   -> prints the reason code, exit 0 only if ok
 * Dev/demo tool: the issuer secret key is a plain file. A real deployment keeps it with the CA. */
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "risk_v2.h"
#include "manifest_verify_cryptoapi.h"

static void tohex(const uint8_t *b, size_t n, char *o) { for (size_t i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static int unhex(const char *h, uint8_t *o, size_t n) {
    for (size_t i = 0; i < n; i++) { unsigned v; char t[3] = { h[2 * i], h[2 * i + 1], 0 }; if (!h[2 * i] || !h[2 * i + 1] || sscanf(t, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
    return 0;
}
static int readhex(const char *path, uint8_t *o, size_t n) {
    char buf[300] = { 0 }; FILE *f = fopen(path, "r"); if (!f) return -1; size_t r = fread(buf, 1, sizeof buf - 1, f); fclose(f);
    return r < 2 * n ? -1 : unhex(buf, o, n);
}
static int write_secret(const char *path, const char *txt) {
    FILE *f = fopen(path, "w"); if (!f) return -1; chmod(path, 0600); fputs(txt, f); fputc('\n', f); fclose(f); return 0;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    session_ctx_t sc; uint8_t sid[16] = { 0 }; session_init(&sc, KEM_CLASSICAL, SIG_CLASSICAL, sid);
    if (argc == 3 && !strcmp(argv[1], "keygen")) {
        uint8_t pk[32], sk[64]; char hp[65], hs[129], path[512];
        if (sig_keygen(&sc, pk, sk) != CRYPTO_OK) return 1;
        tohex(pk, 32, hp); tohex(sk, 64, hs);
        snprintf(path, sizeof path, "%s.sk", argv[2]); if (write_secret(path, hs)) return 1;
        snprintf(path, sizeof path, "%s.pk", argv[2]); if (write_secret(path, hp)) return 1;
        printf("wrote %s.pk (public, give to the gateway) and %s.sk (SECRET)\n", argv[2], argv[2]); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "sign")) {
        uint8_t sk[64]; char *txt, err[200]; rv2_manifest m;
        if (readhex(argv[2], sk, 64) || rv2_read_file(argv[3], &txt, NULL)) { fprintf(stderr, "cannot read inputs\n"); return 1; }
        int pr = rv2_manifest_parse(txt, &m, err, sizeof err); free(txt);
        if (pr) { fprintf(stderr, "%s\n", err); return 1; }
        char msg[8192]; size_t n = rv2_manifest_signed_bytes(&m, msg, sizeof msg); uint8_t sig[80]; size_t sl = 0;
        if (!n || sign(&sc, (uint8_t *)msg, n, sk, sig, &sl) != CRYPTO_OK) return 1;
        tohex(sig, sl, m.signature);
        printf("{\n \"device_id\": \"%s\",\n \"device_class\": \"%s\",\n \"certificate_serial\": \"%s\",\n \"stream_types\": [", m.device_id, m.device_class, m.certificate_serial);
        for (size_t i = 0; i < m.n_types; i++) printf("%s\"%s\"", i ? ", " : "", m.stream_types[i]);
        printf("],\n \"registry_version\": \"%s\",\n \"issued_by\": \"%s\",\n \"issued_on\": \"%s\",\n \"expires_on\": \"%s\",\n \"signature\": \"%s\"\n}\n",
               m.registry_version, m.issued_by, m.issued_on, m.expires_on, m.signature);
        return 0;
    }
    if (argc == 6 && !strcmp(argv[1], "check")) {
        static rv2_cryptoapi_verifier_ctx vc; char *txt, err[200]; rv2_manifest m; double today;
        if (readhex(argv[2], vc.issuer_pk, 32) || rv2_read_file(argv[3], &txt, NULL) || rv2_date_to_days(argv[5], &today)) { fprintf(stderr, "bad inputs\n"); return 2; }
        int pr = rv2_manifest_parse(txt, &m, err, sizeof err); free(txt);
        if (pr) { fprintf(stderr, "%s\n", err); return 2; }
        rv2_manifest_verifier v = { rv2_cryptoapi_verify, &vc }; int alert;
        rv2_reason r = rv2_manifest_check(&m, &v, argv[4], today, &alert);
        printf("%s\n", rv2_reason_name(r)); return r == RV2_OK ? 0 : 1;
    }
    fprintf(stderr, "usage: rv2_manifest_tool keygen <prefix> | sign <sk> <manifest.json> | check <pk> <manifest.json> <cert-serial> <date>\n");
    return 2;
}
