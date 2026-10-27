# kdf_derive public-key binding

HKDF info (per direction) = `label || nonce_gw || nonce_peer || pk_gateway || pk_peer`.

- Order is fixed, gateway first, on both sides. Never local-then-peer: a mixed order
  gives different keys and every packet fails with `CRYPTO_ERR_AUTH`.
- `pk_gateway` = the gateway's KEM contribution as sent on the wire (`kem_ct`):
  X25519 ephemeral pk (32 B) or ML-KEM-768 ciphertext (1088 B).
- `pk_peer` = the server's KEM public key (32 B or 1184 B).
- Lengths follow `kem_mode` (`X25519_*` / `KYBER768_*`). NULL or length 0 or
  > `KYBER768_PK_SIZE` returns `CRYPTO_ERR_INVALID`. `session_id` is not used.
- Gateway: `kem_ct` + saved `peer_kem_pk` (gateway.c). Server: saved `gw_kem_ct` + own
  `local_pk` (server.c).

```c
int kdf_derive(session_ctx_t *ctx, uint8_t *shared_secret, size_t secret_len,
               uint8_t *nonce_gw, uint8_t *nonce_peer,
               const uint8_t *pk_gateway, size_t pk_gateway_len,
               const uint8_t *pk_peer, size_t pk_peer_len, party_t party);
```

Tests: `Crypto/tests/test_kdf_binding.c` (X25519 and ML-KEM-768).
