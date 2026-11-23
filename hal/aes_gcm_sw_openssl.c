/* hal/aes_gcm_sw_openssl.c - see aes_gcm_sw_openssl.h. One-shot EVP contexts, 12-byte IV, 16-byte tag. */
#include <string.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include "aes_gcm_sw_openssl.h"
#include "sw_baseline.h"

/* The baseline enforcement (constructor, see sw_baseline.h) is compiled INTO this translation unit, so every program that
 * links this OpenSSL backend gets it, whatever hand-written source list it is built from (Makefile, CMake, risk_v2/Makefile,
 * the board build commands in the docs). sw_baseline.c is a separate file only so that tests can compile it on its own. */
#include "sw_baseline.c"

int hal_ossl_baseline_mode(void) { return pq_sw_baseline_mode(); }

#define TAG 16
#define CHUNK ((size_t)1 << 30)      /* EVP_*Update take an int length: feed large inputs in pieces */

static int update(EVP_CIPHER_CTX *c, int enc, uint8_t *out, const uint8_t *in, size_t n) {
    while (n) {
        size_t k = n < CHUNK ? n : CHUNK;
        int l = 0;
        if (enc ? !EVP_EncryptUpdate(c, out, &l, in, (int)k) : !EVP_DecryptUpdate(c, out, &l, in, (int)k)) return 0;
        if (out) out += k;
        in += k; n -= k;
    }
    return 1;
}

int hal_ossl_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *ad, size_t ad_len,
                         const uint8_t *pt, size_t pt_len, uint8_t *ct_out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l = 0, ok = c != NULL
        && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL)
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL)
        && EVP_EncryptInit_ex(c, NULL, NULL, key, iv)
        && (ad_len == 0 || update(c, 1, NULL, ad, ad_len))
        && (pt_len == 0 || update(c, 1, ct_out, pt, pt_len))
        && EVP_EncryptFinal_ex(c, ct_out + pt_len, &l)
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG, ct_out + pt_len);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

int hal_ossl_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *ad, size_t ad_len,
                         const uint8_t *ct, size_t ct_len, uint8_t *pt_out) {
    size_t pl = ct_len - TAG;
    uint8_t tag[TAG], dummy[TAG];
    memcpy(tag, ct + pl, TAG);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l = 0, ok = c != NULL
        && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL)
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL)
        && EVP_DecryptInit_ex(c, NULL, NULL, key, iv)
        && (ad_len == 0 || update(c, 0, NULL, ad, ad_len))
        && (pl == 0 || update(c, 0, pt_out, ct, pl))
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG, tag)
        && EVP_DecryptFinal_ex(c, dummy, &l) > 0;
    EVP_CIPHER_CTX_free(c);
    if (!ok && pt_out && pl) OPENSSL_cleanse(pt_out, pl);   /* never leave unauthenticated plaintext behind */
    return ok ? 0 : -1;
}
