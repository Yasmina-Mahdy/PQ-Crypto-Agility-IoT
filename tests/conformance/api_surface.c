/*
 * api_surface.c - compile-time and link-time check of the Crypto API surface, linked once per implementation
 * (crypto_api.c and crypto_api_wolf.c, see tools/check_api_surface.sh).
 *
 * Every function declared in Crypto/include/crypto_api.h is assigned to a function pointer whose type is spelled out
 * here, independently of the header: if an implementation defines a function with another signature the compiler
 * rejects the assignment (header and definition are compiled together in the implementation's own translation unit
 * only through the header, so a mismatch between this file's type and the header's prototype fails here), and if an
 * implementation lacks a function the link fails. At run time it prints one line per constant so the two builds can be
 * diffed (tools/check_api_surface.sh does that).
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "Crypto/include/crypto_api.h"

#define PTR(ret, name, args) static ret (*const p_##name) args = name
PTR(int, session_init, (session_ctx_t *, kem_mode_t, sig_mode_t, uint8_t *));
PTR(void, crypto_set_default_backend, (backend_t));
PTR(int, session_rekey, (session_ctx_t *, kem_mode_t, sig_mode_t));
PTR(int, session_destroy, (session_ctx_t *));
PTR(int, kem_encapsulate, (session_ctx_t *, uint8_t *, uint8_t *, uint8_t *));
PTR(int, kem_keypair, (session_ctx_t *, uint8_t *, uint8_t *));
PTR(int, kem_decapsulate, (session_ctx_t *, uint8_t *, uint8_t *, uint8_t *));
PTR(int, kdf_derive, (session_ctx_t *, uint8_t *, size_t, uint8_t *, uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, party_t));
PTR(int, generate_nonce, (uint8_t *));
PTR(int, hmac_sha256, (const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *));
PTR(int, sign, (session_ctx_t *, uint8_t *, size_t, uint8_t *, uint8_t *, size_t *));
PTR(int, sig_keygen, (session_ctx_t *, uint8_t *, uint8_t *));
PTR(int, verify, (session_ctx_t *, uint8_t *, size_t, uint8_t *, uint8_t *, size_t));
PTR(int, aead_encrypt, (session_ctx_t *, uint8_t *, size_t, uint8_t *, size_t *, uint8_t *, size_t));
PTR(int, aead_decrypt, (session_ctx_t *, uint8_t *, size_t, uint8_t *, size_t *, uint8_t *, size_t));

#define SHOW(x) printf("CONST %-24s %llu\n", #x, (unsigned long long)(x))
int main(void) {
    const void *all[] = { (const void *)p_session_init, (const void *)p_crypto_set_default_backend, (const void *)p_session_rekey, (const void *)p_session_destroy,
        (const void *)p_kem_encapsulate, (const void *)p_kem_keypair, (const void *)p_kem_decapsulate, (const void *)p_kdf_derive, (const void *)p_generate_nonce,
        (const void *)p_hmac_sha256, (const void *)p_sign, (const void *)p_sig_keygen, (const void *)p_verify, (const void *)p_aead_encrypt, (const void *)p_aead_decrypt };
    int n = 0;
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) n += all[i] != NULL;
    printf("FUNCTIONS %d of %zu resolved\n", n, sizeof all / sizeof *all);
    SHOW(CRYPTO_OK); SHOW((unsigned long long)(-CRYPTO_ERR_GENERAL)); SHOW((unsigned long long)(-CRYPTO_ERR_INVALID)); SHOW((unsigned long long)(-CRYPTO_ERR_AUTH));
    SHOW((unsigned long long)(-CRYPTO_ERR_BACKEND)); SHOW((unsigned long long)(-CRYPTO_ERR_UNSUPPORTED));
    SHOW(X25519_PK_SIZE); SHOW(X25519_SK_SIZE); SHOW(X25519_SHARED_SIZE); SHOW(X25519_CT_SIZE);
    SHOW(KYBER768_PK_SIZE); SHOW(KYBER768_SK_SIZE); SHOW(KYBER768_CT_SIZE); SHOW(KYBER768_SHARED_SIZE);
    SHOW(ECDSA_SIG_MAX_SIZE); SHOW(ECDSA_PK_SIZE); SHOW(ECDSA_SK_SIZE); SHOW(DILITHIUM_SIG_SIZE); SHOW(DILITHIUM_PK_SIZE); SHOW(DILITHIUM_SK_SIZE);
    SHOW(AES_GCM_TAG_SIZE); SHOW(NONCE_SIZE); SHOW(AEAD_MAX_PLAINTEXT_BYTES);
    SHOW(sizeof(session_ctx_t)); SHOW(offsetof(session_ctx_t, seq_num_enc)); SHOW(offsetof(session_ctx_t, seq_num_dec)); SHOW(offsetof(session_ctx_t, backend));
    SHOW(KEM_CLASSICAL); SHOW(KEM_PQ); SHOW(SIG_CLASSICAL); SHOW(SIG_PQ); SHOW(BACKEND_SW); SHOW(BACKEND_HW); SHOW(PARTY_GATEWAY); SHOW(PARTY_PEER);
    return n == (int)(sizeof all / sizeof *all) ? 0 : 1;
}
