/*
 * test_cert_verify_v2.c — pins what cert_verify signs ("PQ-IoT CertVerify v2"):
 *   domain || 0x00 || label || 0x00 || algorithm id || 0x00 || SHA-256(transcript)
 * The expected bytes are rebuilt here, independently of trust/src/cert_verify.c, and checked with the device's
 * wolfCrypt verify() and (for ML-DSA-65) with liboqs, which is what the gateway's crypto_api.c uses.
 * A signature over the old v1 bytes, over another algorithm id, label or domain, must NOT verify, and a
 * signature only verifies under the signing mode.
 */
#include <stdio.h>
#include <string.h>
#include <oqs/oqs.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "trust/include/cert_verify.h"

static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)

/* domain || 0 || label || 0 [|| alg || 0] || thash */
static size_t msg_of(uint8_t *out, const char *domain, const char *label, const char *alg, const uint8_t th[32])
{
    size_t o = 0, n;
    n = strlen(domain) + 1; memcpy(out + o, domain, n); o += n;
    n = strlen(label) + 1;  memcpy(out + o, label, n);  o += n;
    if (alg) { n = strlen(alg) + 1; memcpy(out + o, alg, n); o += n; }
    memcpy(out + o, th, 32); o += 32;
    return o;
}

int main(void)
{
    uint8_t sid[16] = {3}, th[32];
    for (int i = 0; i < 32; i++) th[i] = (uint8_t)i;
    static uint8_t pk[2][DILITHIUM_PK_SIZE], sk[2][DILITHIUM_SK_SIZE];
    session_ctx_t cx[2];
    const sig_mode_t M[2] = { SIG_CLASSICAL, SIG_PQ };
    const char *ALG[2] = { "Ed25519", "ML-DSA-65" };
    const char *OTHER[2] = { "ML-DSA-65", "Ed25519" };
    OQS_SIG *oqs = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);

    for (int i = 0; i < 2; i++) {
        memset(&cx[i], 0, sizeof cx[i]);
        session_init(&cx[i], KEM_CLASSICAL, M[i], sid);
        printf("== %s\n", ALG[i]);
        CHECK("sig_keygen", sig_keygen(&cx[i], pk[i], sk[i]) == CRYPTO_OK);

        msg_cert_verify_t cv;
        CHECK("cert_verify_make (gateway label)", cert_verify_make(&cx[i], CERT_VERIFY_LABEL_GATEWAY, th, sk[i], &cv) == 0);
        CHECK("cert_verify_check accepts it", cert_verify_check(&cx[i], CERT_VERIFY_LABEL_GATEWAY, th, pk[i], &cv) == 0);
        CHECK("cert_verify_check rejects the other role label", cert_verify_check(&cx[i], CERT_VERIFY_LABEL_SERVER, th, pk[i], &cv) != 0);
        uint8_t th2[32]; memcpy(th2, th, 32); th2[7] ^= 1;
        CHECK("cert_verify_check rejects another transcript hash", cert_verify_check(&cx[i], CERT_VERIFY_LABEL_GATEWAY, th2, pk[i], &cv) != 0);

        uint8_t m[128]; size_t ml;
        ml = msg_of(m, "PQ-IoT CertVerify v2", "gateway", ALG[i], th);
        CHECK("the signature is over exactly domain v2 | label | algorithm id | transcript",
              verify(&cx[i], m, ml, pk[i], cv.sig, cv.sig_len) == CRYPTO_OK);
        if (i == 1 && oqs)
            CHECK("liboqs (the gateway's library) verifies those same bytes", OQS_SIG_verify(oqs, m, ml, cv.sig, cv.sig_len, pk[i]) == OQS_SUCCESS);
        ml = msg_of(m, "PQ-IoT CertVerify v1", "gateway", NULL, th);
        CHECK("the old v1 bytes (no algorithm id) do NOT verify", verify(&cx[i], m, ml, pk[i], cv.sig, cv.sig_len) != CRYPTO_OK);
        ml = msg_of(m, "PQ-IoT CertVerify v2", "gateway", OTHER[i], th);
        CHECK("the other algorithm's id does NOT verify", verify(&cx[i], m, ml, pk[i], cv.sig, cv.sig_len) != CRYPTO_OK);
        ml = msg_of(m, "PQ-IoT CertVerify v2", "gateway", NULL, th);
        CHECK("v2 domain without the algorithm id does NOT verify", verify(&cx[i], m, ml, pk[i], cv.sig, cv.sig_len) != CRYPTO_OK);
        ml = msg_of(m, "PQ-IoT CertVerify v3", "gateway", ALG[i], th);
        CHECK("another domain string does NOT verify", verify(&cx[i], m, ml, pk[i], cv.sig, cv.sig_len) != CRYPTO_OK);
    }
    puts("== across modes");
    {
        msg_cert_verify_t a, b;
        cert_verify_make(&cx[0], CERT_VERIFY_LABEL_SERVER, th, sk[0], &a);
        cert_verify_make(&cx[1], CERT_VERIFY_LABEL_SERVER, th, sk[1], &b);
        CHECK("a classical signature does not verify under PQ mode (its key length differs)", cert_verify_check(&cx[1], CERT_VERIFY_LABEL_SERVER, th, pk[1], &a) != 0);
        CHECK("a PQ signature does not verify under classical mode", cert_verify_check(&cx[0], CERT_VERIFY_LABEL_SERVER, th, pk[0], &b) != 0);
    }
    if (oqs) OQS_SIG_free(oqs);
    puts(fails ? "CERT VERIFY V2 FAILED" : "CERT VERIFY V2 PASSED");
    return fails ? 1 : 0;
}
