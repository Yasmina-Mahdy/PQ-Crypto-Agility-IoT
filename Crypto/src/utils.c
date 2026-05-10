/**
 * utils.c — Cryptographic utility functions
 *
 * Standalone primitives used by the Crypto API and (potentially) by
 * handshake code.
 * because they're independent of session state and key agreement.
 *
 * Currently:
 *   - generate_nonce: fresh random nonce for handshake KDF inputs
 */

#include <string.h>
#include <sodium.h>
#include "crypto_api.h"


/**
 * generate_nonce — generate a fresh random handshake nonce
 *
 * Produces NONCE_SIZE bytes of cryptographically secure random data
 * via libsodium's randombytes_buf. On Linux this draws from
 * getrandom(2) or /dev/urandom; on other platforms libsodium uses
 * the platform's CSPRNG (BCryptGenRandom on Windows, getentropy on
 * macOS/BSD).
 *
 * Caller must have called sodium_init() before invoking this !!
 * Calling generate_nonce before sodium_init() is undefined.
 *
 * randombytes_buf returns void — it cannot fail (libsodium aborts
 * the process if the underlying CSPRNG is unavailable, which is the
 * correct behavior for a security-critical primitive).
 *
 * @param nonce_out     output buffer (must be NONCE_SIZE bytes)
 * @return              CRYPTO_OK on success
 *                      CRYPTO_ERR_INVALID on NULL input
 */
int generate_nonce(uint8_t *nonce_out) {
    if (!nonce_out)
        return CRYPTO_ERR_INVALID;

    randombytes_buf(nonce_out, NONCE_SIZE);
    return CRYPTO_OK;
}