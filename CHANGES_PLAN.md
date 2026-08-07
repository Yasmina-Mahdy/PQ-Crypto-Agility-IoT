# Certificate & Protocol Changes — Planning Context

## Project Overview

Post-quantum crypto agility system for IoT. Components (from graphify, 491 nodes across 49 project files):

- **gateway.c** — IoT gateway, runs handshake, sends cert (step 12), receives server cert (step 10-11)
- **server.c** — TLS server, sends cert (step 10), receives gateway cert (step 12-13)
- **ca/src/ca.c** — Certificate Authority: keypair gen, X.509 DER issuance, cert verification
- **session-management/protocol.h** — All wire structs and message type tags
- **Crypto/** — KEM (Kyber/X25519), signatures (ML-DSA-65/Ed25519), KDF
- **risk_engine/** — ERS scoring → crypto mode decision (classical vs PQ)

---

## Current State (Stub)

`msg_signed_certificate_t` in [protocol.h:132-135](session-management/protocol.h#L132-L135):
```c
typedef struct __attribute__((packed)) {
    uint8_t certificate[STUB_CERT_SIZE]; /* 2048 B — raw PK jammed in front, rest 0xAA */
    uint8_t signature[STUB_SIG_SIZE];    /* 64 B  — sign(certificate, sig_sk)          */
} msg_signed_certificate_t;
```

Always sends 2112 bytes regardless of actual content. Sender embeds `sig_pk` at byte 0 of `certificate[]`, signs the whole blob with `sig_sk`, receiver extracts `sig_pk` from byte 0 and verifies — proof-of-possession accidentally works here.

CA in [ca/src/ca.c](ca/src/ca.c):
- Serial: `ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(NULL))` — time-based, collides within same second
- Issuer == subject (self-signed: `X509_set_issuer_name(x, name)` using the same name as subject)
- `ca_verify_peer_cert` calls `X509_verify(x, pk)` where `pk` came from `X509_get_pubkey(x)` — proves cert is internally consistent, not that sender holds the private key

---

## Planned Changes

### Step 1 — Replace `msg_signed_certificate_t` with real X.509 DER struct

**In [session-management/protocol.h](session-management/protocol.h):**

```c
#define MAX_CERT_DER_SIZE 8192

typedef struct __attribute__((packed)) {
    uint32_t cert_len;
    uint8_t  cert_der[MAX_CERT_DER_SIZE];
} msg_signed_certificate_t;
```

Remove `STUB_CERT_SIZE` (2048) and `STUB_SIG_SIZE` (64). Keep all other `STUB_*` constants.

X.509 DER already contains the CA's signature internally — the separate `signature[]` field is redundant.

**Wire-framing impact:**
- Send must use `sizeof(cert_len) + cert_len` bytes, not `sizeof(msg)` — need a variable-length send variant
- `recv_expect` must: accept payload ≥ 4 bytes, read `cert_len`, validate `cert_len <= MAX_CERT_DER_SIZE`, not use bytes beyond `cert_len`
- `NET_SEND` (currently sends `sizeof(msg)`) needs a per-cert variant or the framing layer must honor the length field

Files: [gateway.c:401-442](gateway.c#L401-L442), [server.c:328-376](server.c#L328-L376), net utility for `NET_SEND`/`recv_expect`

---

### Step 2 — Random CA serial number

**In [ca/src/ca.c:98](ca/src/ca.c#L98), replace:**
```c
ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(NULL));
```
**With:**
```c
BIGNUM *serial_bn = BN_new();
BN_rand(serial_bn, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
BN_to_ASN1_INTEGER(serial_bn, X509_get_serialNumber(x));
BN_free(serial_bn);
```

`openssl/bn.h` is already available transitively via `openssl/x509.h`.

---

### Step 3 — Fix issuer = subject (proper CA hierarchy)

**Current problem in [ca/src/ca.c:104-107](ca/src/ca.c#L104-L107):**
Subject name and issuer name are set to the same value (`X509_set_issuer_name(x, name)` where `name` is the subject). Every node self-signs its own cert — no actual CA hierarchy.

**Fix — rename + new signature for `ca_issue_cert`:**
```c
int ca_issue_cert(session_ctx_t *ctx,
                  ca_identity_t *ca_id,       /* CA's signing identity (issuer) */
                  EVP_PKEY *subject_pkey,      /* endpoint's public key to embed */
                  const char *issuer_cn,       /* e.g. "IoT-Local-CA"           */
                  const char *subject_cn,      /* e.g. "Gateway-Node-01"        */
                  uint8_t *cert_der_out, size_t cert_der_max, size_t *cert_der_len_out);
```

Inside:
- `X509_set_pubkey(x, subject_pkey)` — embed the subject's key (not the CA's)
- `X509_NAME` for subject uses `subject_cn`, issuer uses `issuer_cn` — they differ
- `X509_sign(x, ca_id->pkey, NULL)` — signed by CA's private key

Callers must generate their session signing keypair separately, then pass `subject_pkey` to `ca_issue_cert`.

Files: [ca/include/ca.h](ca/include/ca.h), [ca/src/ca.c](ca/src/ca.c), callers in [gateway.c](gateway.c) and [server.c](server.c)

---

### Step 4 — DER format (explanation only, no code change)

DER is the canonical binary encoding of ASN.1. X.509 structs cannot be sent directly over the wire — `X509*` is a heap object full of internal pointers. DER is the universal, standard wire format used by every TLS library and OS cert store. PEM is just base64(DER) with headers, so DER is more compact. No change needed here.

---

### Step 5 — Proof of possession + real cert verification

#### 5a — What `ca_verify_peer_cert` currently checks and what it misses

`X509_verify(x, pk)` where `pk = X509_get_pubkey(x)` — verifies the cert's internal self-signature only. After Step 3 (CA hierarchy), this verifies the CA's signature on the cert. Neither check proves the **sender holds the private key** matching the embedded public key.

#### 5b — Add date validation (easy)

In [ca/src/ca.c:ca_verify_peer_cert](ca/src/ca.c#L133):
```c
if (X509_cmp_current_time(X509_get0_notBefore(x)) >= 0 ||
    X509_cmp_current_time(X509_get0_notAfter(x))  <= 0)
    return CRYPTO_ERR_AUTH;
```

#### 5c — Add CA chain verification (medium, after Step 3)

Replace bare `X509_verify` with `X509_STORE`-based chain validation:
```c
X509_STORE *store = X509_STORE_new();
X509_STORE_add_cert(store, ca_cert);       /* trust anchor */
X509_STORE_CTX *sctx = X509_STORE_CTX_new();
X509_STORE_CTX_init(sctx, store, peer_cert, NULL);
int ok = X509_verify_cert(sctx);          /* validates chain + expiry */
```

#### 5d — Add `MSG_CERT_VERIFY` for proof-of-possession (core fix)

**New message in [protocol.h](session-management/protocol.h):**
```c
MSG_CERT_VERIFY = 0x0D,   /* step 10b / 12b: signing-key possession proof */

#define MAX_SIG_SIZE 3309  /* ML-DSA-65 signature size */

typedef struct __attribute__((packed)) {
    uint32_t sig_len;
    uint8_t  sig[MAX_SIG_SIZE];
} msg_cert_verify_t;
```

**Updated handshake sequence:**
```
Step 10:  Server → Gateway   MSG_SIGNED_CERTIFICATE   (X.509 DER, CA-signed)
Step 10b: Server → Gateway   MSG_CERT_VERIFY          sign(transcript_hash, sig_sk)
Step 11:  Gateway            ca_verify_peer_cert(cert_der)   ← CA chain + expiry
                             verify(transcript_hash, peer_pk, cv.sig) ← possession
Step 12:  Gateway → Server   MSG_SIGNED_CERTIFICATE
Step 12b: Gateway → Server   MSG_CERT_VERIFY          sign(transcript_hash, sig_sk)
Step 13:  Server             same two checks
Steps 14/15: FINISHED HMAC  (proves shared KEM secret — orthogonal)
```

**Sender side** (after `transcript_update` for the cert):
```c
msg_cert_verify_t cv;
uint8_t thash[crypto_hash_sha256_BYTES];
transcript_hash(ctx, thash);          /* hash AFTER cert is in transcript */
sign(&sess, thash, sizeof(thash), sig_sk, cv.sig, &cv.sig_len);
NET_SEND(conn_fd, MSG_CERT_VERIFY, &cv);
transcript_update(ctx, MSG_CERT_VERIFY, &cv, sizeof(uint32_t) + cv.sig_len);
```

**Receiver side** (after `ca_verify_peer_cert` extracts `peer_pk`):
```c
msg_cert_verify_t cv;
recv_expect(ctx, MSG_CERT_VERIFY, &cv, sizeof(cv), &cv_len);

/* Snapshot transcript BEFORE appending cert_verify — must match what sender signed */
uint8_t thash[crypto_hash_sha256_BYTES];
transcript_hash(ctx, thash);
transcript_update(ctx, MSG_CERT_VERIFY, &cv, sizeof(uint32_t) + cv.sig_len);

if (verify(&sess, thash, sizeof(thash), peer_pk, peer_pk_len,
           cv.sig, cv.sig_len) != CRYPTO_OK) {
    log_err("CertificateVerify FAILED — sender does not hold private key");
    return -1;
}
```

**Why this is sufficient:** The transcript includes the nonces from GatewayHello/ServerHello — it's session-unique. A replayed cert-verify from a different session has a different transcript hash and the signature fails.

---

## Files Touched Summary

| File | Steps |
|---|---|
| [session-management/protocol.h](session-management/protocol.h) | 1, 5d |
| [ca/include/ca.h](ca/include/ca.h) | 2, 3 |
| [ca/src/ca.c](ca/src/ca.c) | 2, 3, 5b, 5c |
| [gateway.c](gateway.c) | 1, 3, 5d |
| [server.c](server.c) | 1, 3, 5d |
| net utility (`NET_SEND`/`recv_expect`) | 1 |
