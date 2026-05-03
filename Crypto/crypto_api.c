#include <stdint.h>
#include <stddef.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session_ctx.h"

int sign(session_ctx_t *ctx,
         uint8_t *message,
         size_t msg_len,
         uint8_t *sk,
         uint8_t *signature_out,
         size_t *signature_len_out)
{
    int error_check;

    if(ctx->sig_mode == SIG_PQ){

        OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");

        if(sig == NULL)
            return CRYPTO_ERR_BACKEND;

        error_check = OQS_SIG_sign(sig, signature_out, signature_len_out, message, msg_len, sk);
        OQS_SIG_free(sig);

        if(error_check == OQS_SUCCESS)
            return CRYPTO_OK;
        else
            return CRYPTO_ERR_GENERAL;
    }
    else if(ctx->sig_mode == SIG_CLASSICAL){
        error_check = crypto_sign_detached(signature_out, signature_len_out, message, msg_len, sk);

        if(error_check == 0)
            return CRYPTO_OK;
        else
            return CRYPTO_ERR_GENERAL;
    }
    else{
        return CRYPTO_ERR_INVALID;
    }
 
}

int verify(session_ctx_t *ctx,
           uint8_t *message,
           size_t msg_len,
           uint8_t *pk,
           uint8_t *signature,
           size_t signature_len)
{
     int error_check;

    if(ctx->sig_mode == SIG_PQ){

    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");

    if(sig == NULL)
        return CRYPTO_ERR_BACKEND;

    error_check = OQS_SIG_verify(sig, message, msg_len, signature, signature_len, pk);
    OQS_SIG_free(sig);

    if(error_check == OQS_SUCCESS)
        return CRYPTO_OK;
    else
        return CRYPTO_ERR_AUTH;
    }
    else if(ctx->sig_mode == SIG_CLASSICAL){
        error_check = crypto_sign_verify_detached(signature, message, msg_len, pk);

        if(error_check == 0)
            return CRYPTO_OK;
        else
            return CRYPTO_ERR_AUTH;

    }
    else{
        return CRYPTO_ERR_INVALID;
    }
 
}

int aead_encrypt(session_ctx_t *ctx,
                 uint8_t *plaintext,
                 size_t plaintext_len,
                 uint8_t *ciphertext_out,
                 size_t *ciphertext_len_out,
                 uint8_t *ad,
                 size_t ad_len)

{
     int error_check;
     uint8_t iv[12];
     memcpy(iv, ctx->iv_seed, 12);
     for(int i =0; i<8; i++ )
         iv[4 + i] ^= (ctx->seq_num >> (i * 8)) & 0xFF;
     error_check = crypto_aead_aes256gcm_encrypt(ciphertext_out, ciphertext_len_out, plaintext, plaintext_len, ad, ad_len, NULL,iv, ctx->aes_key);

     ctx->seq_num++;

    if(error_check == 0)
        return CRYPTO_OK;
    else
        return CRYPTO_ERR_AUTH;

}                 

int aead_decrypt(session_ctx_t *ctx,
                 uint8_t *ciphertext,
                 size_t ciphertext_len,
                 uint8_t *plaintext_out,
                 size_t *plaintext_len_out,
                 uint8_t *ad,
                 size_t ad_len)

{
    int error_check;
    uint8_t iv[12];

    memcpy(iv, ctx->iv_seed, 12);
    for(int i =0; i<8; i++ )
        iv[4 + i] ^= (ctx->seq_num >> (i * 8)) & 0xFF;

    error_check = crypto_aead_aes256gcm_decrypt(plaintext_out, plaintext_len_out, NULL, ciphertext, ciphertext_len, ad, ad_len, iv, ctx->aes_key);

    ctx->seq_num++;

    if(error_check == 0)
        return CRYPTO_OK;
    else
        return CRYPTO_ERR_AUTH;

}