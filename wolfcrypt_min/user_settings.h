/*
 * user_settings.h — a minimal wolfCrypt for the client.
 *
 * Just enough to check certificates signed with Ed25519 or ML-DSA-65 against a
 * baked-in CA public key (signature VERIFICATION), and for a device that holds
 * its own key: key generation and SIGNING for the same two algorithms, plus
 * SHA-256. No TLS, no filesystem, no threads. Portable to any device with a C
 * compiler (see wolfcrypt_min/sources.txt for the .c files to build).
 *
 * wolfCrypt's own RNG is left out (WC_NO_RNG): key seeds and signing randomness
 * are passed in explicitly by trust/src/trust_backend_wolfssl.c, drawn from the
 * platform's TRNG through trust_port_random().
 *
 * Build wolfCrypt with -DWOLFSSL_USER_SETTINGS and this file on the include
 * path. Tuned for small RAM: ML-DSA uses the small-memory variants.
 */
#ifndef WOLFCRYPT_MIN_USER_SETTINGS_H
#define WOLFCRYPT_MIN_USER_SETTINGS_H

#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define WOLFSSL_IGNORE_FILE_WARN
#define WOLFSSL_SMALL_STACK              /* heap-allocate big temporaries instead of using the stack */
#define WC_NO_RNG                        /* randomness is supplied by the caller (trust_port_random) */
#define WC_NO_HARDEN

/* Ed25519: verify, sign, key generation from a caller-supplied seed; small-footprint implementation */
#define HAVE_ED25519
#define HAVE_ED25519_VERIFY
#define HAVE_ED25519_SIGN
#define HAVE_ED25519_MAKE_KEY
#define HAVE_ED25519_KEY_IMPORT
#define HAVE_ED25519_KEY_EXPORT
#define ED25519_SMALL
#define WOLFSSL_SHA512                   /* Ed25519 hashes with SHA-512 */

/* ML-DSA-65: verify, sign and key generation (from a caller-supplied seed), small memory */
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_MLDSA_NO_ASN1            /* no ASN.1 / OID helpers (we parse DER ourselves) */
#define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
#define WOLFSSL_MLDSA_SIGN_SMALL_MEM
#define WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
#define WOLFSSL_MLDSA_SMALL
#define WOLFSSL_SHA3                     /* ML-DSA hashes with SHAKE */
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

/* ML-KEM-768 (FIPS 203): key generation and decapsulation only, for a device that offers the PQ
 * key exchange. Off by default; the device build turns it on with -DDEVICE_PQ_KEM (CONFIG_DEVICE_PQ_KEM
 * in the ESP-IDF project). The device is always the decapsulating side, so encapsulation is dropped.
 * With WC_NO_RNG, wc_MlKemKey_MakeKey(rng) is compiled out: key generation uses
 * wc_MlKemKey_MakeKeyWithRandom() with WC_ML_KEM_MAKEKEY_RAND_SZ (64) bytes that
 * Crypto/src/crypto_api_wolf.c draws from trust_port_random(). Needs wc_mlkem.c and wc_mlkem_poly.c
 * (wolfcrypt_min/sources.txt; both are empty translation units when this is off) and SHA-3/SHAKE
 * (already enabled for ML-DSA above). */
#if defined(DEVICE_PQ_KEM) || defined(CONFIG_DEVICE_PQ_KEM)
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_NO_ML_KEM_512            /* ML-KEM-768 only */
#define WOLFSSL_NO_ML_KEM_1024
#define WOLFSSL_MLKEM_NO_ENCAPSULATE     /* the device only decapsulates (the internal re-encryption in decaps stays) */
#define WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM  /* less dynamic memory in key generation */
#define WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM  /* decaps re-encrypts internally: same saving there */
#endif

/* SHA-256 is used for the fingerprints in the logs and the handshake transcript */

/* What the device-side handshake needs (session-management/device_session.c, Crypto/src/crypto_api_wolf.c):
 * X25519 key exchange, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM record protection. */
#define HAVE_CURVE25519
#define CURVE25519_SMALL                 /* small-footprint implementation (uses fe_low_mem) */
#define HAVE_HKDF
#define HAVE_AESGCM
#define GCM_SMALL
#define WOLFSSL_AES_256

/* everything else off */
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_DES3
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_SHA
#define NO_PWDBASED
#define NO_PSK
#define NO_OLD_TLS
#define NO_CERTS
#define NO_ASN
#define NO_CODING
#define NO_WOLFSSL_MEMORY
#define NO_ERROR_STRINGS                 /* drop the ~9 KB error-message table */

#endif /* WOLFCRYPT_MIN_USER_SETTINGS_H */
