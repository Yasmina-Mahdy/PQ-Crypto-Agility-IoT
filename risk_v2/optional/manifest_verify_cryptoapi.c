/* Optional adapter: manifest_verifier backed by the repo's Crypto/crypto_api.h verify() (Ed25519, SIG_CLASSICAL).
 * NOT part of the default v2 build (needs libsodium). Compile-checked by `make check-adapter`; run by the crypto tests (`make test-crypto`).
 * Signature is hex in the manifest; the issuer's raw 32-byte public key is held by the caller. */
#include <stdint.h>
#include <string.h>
#include "rv2_registry.h"
#include "manifest_verify_cryptoapi.h"

static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

int rv2_cryptoapi_verify(void *vctx, const char *msg, size_t msg_len, const char *sig_hex, const char *issued_by) {
    rv2_cryptoapi_verifier_ctx *c = vctx; uint8_t sig[64]; (void)issued_by;   /* ponytail: single issuer key; map issued_by->key when several CAs exist */
    if (strlen(sig_hex) != 128) return 0;
    for (int i = 0; i < 64; i++) { int h = hexval(sig_hex[2 * i]), l = hexval(sig_hex[2 * i + 1]); if (h < 0 || l < 0) return 0; sig[i] = (uint8_t)(h << 4 | l); }
    c->sctx.sig_mode = SIG_CLASSICAL;
    return verify(&c->sctx, (uint8_t *)msg, msg_len, c->issuer_pk, sig, sizeof sig) == CRYPTO_OK;
}
