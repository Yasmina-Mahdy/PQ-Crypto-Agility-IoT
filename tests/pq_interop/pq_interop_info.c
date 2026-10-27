/*
 * pq_interop_info.c — report which PQ algorithms / versions the interop tests run against.
 * Prints the liboqs version and algorithm names that are compiled in (FIPS 203/204 names vs the
 * pre-standard Kyber/Dilithium names), and the wolfSSL version and ML-KEM / ML-DSA modes.
 * Informational; exits non-zero only if the algorithms the other tests need are missing.
 */
#include <stdio.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

static int kem_on(const char *n) { return OQS_KEM_alg_is_enabled(n); }
static int sig_on(const char *n) { return OQS_SIG_alg_is_enabled(n); }

#define WOLF_FLAG(m) printf("    %-34s %s\n", #m, "defined")
#define WOLF_NOFLAG(m) printf("    %-34s %s\n", #m, "not defined")

int main(void)
{
    puts("liboqs");
    printf("  version            : %s\n", OQS_version());
    const char *kems[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "Kyber512", "Kyber768", "Kyber1024" };
    const char *sigs[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Dilithium2", "Dilithium3", "Dilithium5" };
    for (size_t i = 0; i < sizeof(kems) / sizeof(*kems); i++)
        printf("  KEM %-12s   : %s\n", kems[i], kem_on(kems[i]) ? "enabled" : "not compiled");
    for (size_t i = 0; i < sizeof(sigs) / sizeof(*sigs); i++)
        printf("  SIG %-12s   : %s\n", sigs[i], sig_on(sigs[i]) ? "enabled" : "not compiled");
    OQS_KEM *k = OQS_KEM_new("ML-KEM-768");
    if (k) {
        printf("  ML-KEM-768 sizes   : pk %zu sk %zu ct %zu ss %zu (method name \"%s\", version string \"%s\")\n",
               k->length_public_key, k->length_secret_key, k->length_ciphertext, k->length_shared_secret,
               k->method_name, k->alg_version);
    }
    OQS_SIG *s = OQS_SIG_new("ML-DSA-65");
    if (s) {
        printf("  ML-DSA-65 sizes    : pk %zu sk %zu sig %zu (method name \"%s\", version string \"%s\")\n",
               s->length_public_key, s->length_secret_key, s->length_signature, s->method_name, s->alg_version);
    }

    puts("wolfSSL");
    printf("  version            : %s\n", LIBWOLFSSL_VERSION_STRING);
#ifdef WOLFSSL_HAVE_MLKEM
    WOLF_FLAG(WOLFSSL_HAVE_MLKEM);
#else
    WOLF_NOFLAG(WOLFSSL_HAVE_MLKEM);
#endif
#ifdef WOLFSSL_WC_ML_KEM_512
    WOLF_FLAG(WOLFSSL_WC_ML_KEM_512);
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
    WOLF_FLAG(WOLFSSL_WC_ML_KEM_768);
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
    WOLF_FLAG(WOLFSSL_WC_ML_KEM_1024);
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    WOLF_FLAG(WOLFSSL_MLKEM_KYBER);          /* pre-standard Kyber round 3 */
#else
    WOLF_NOFLAG(WOLFSSL_MLKEM_KYBER);
#endif
#ifdef WOLFSSL_HAVE_MLDSA
    WOLF_FLAG(WOLFSSL_HAVE_MLDSA);
#else
    WOLF_NOFLAG(WOLFSSL_HAVE_MLDSA);
#endif
#ifdef WOLFSSL_NO_ML_DSA_44
    WOLF_FLAG(WOLFSSL_NO_ML_DSA_44);
#endif
#ifdef WOLFSSL_NO_ML_DSA_65
    WOLF_FLAG(WOLFSSL_NO_ML_DSA_65);
#endif
#ifdef WOLFSSL_NO_ML_DSA_87
    WOLF_FLAG(WOLFSSL_NO_ML_DSA_87);
#endif
#ifdef WOLFSSL_MLDSA_NO_CTX
    WOLF_FLAG(WOLFSSL_MLDSA_NO_CTX);         /* legacy pre-FIPS-204 sign without context */
#else
    WOLF_NOFLAG(WOLFSSL_MLDSA_NO_CTX);
#endif
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    WOLF_FLAG(WOLFSSL_MLDSA_FIPS204_DRAFT);  /* draft parameters */
#else
    WOLF_NOFLAG(WOLFSSL_MLDSA_FIPS204_DRAFT);
#endif
    printf("  ML-KEM-768 sizes   : pk %d sk %d ct %d\n", WC_ML_KEM_768_PUBLIC_KEY_SIZE,
           WC_ML_KEM_768_PRIVATE_KEY_SIZE, WC_ML_KEM_768_CIPHER_TEXT_SIZE);
    printf("  ML-DSA-65 sizes    : sig %d (level constant WC_ML_DSA_65 = %d)\n", WC_MLDSA_65_SIG_SIZE, WC_ML_DSA_65);

    return (kem_on("ML-KEM-768") && sig_on("ML-DSA-65") && k && s) ? 0 : 1;
}
