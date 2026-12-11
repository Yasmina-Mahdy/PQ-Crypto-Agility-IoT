# Trust: certificates and enrolment

## Trust and identities (PKI, enrolment)

- Each node (gateway, server, device) has **two key pairs and two CA-issued certificates**: Classical (Ed25519)
  and PQ (ML-DSA-65). The certificate in use follows the negotiated signature mode.
- The **CA public key and the node's own certificate are compiled in** (`trust/generated/`, written by
  `ca_tool embed`). The secret key is a 0600 file under `$PQ_PKI_DIR` (default `./pki`). The running gateway holds
  no CA key and issues nothing.
- **Names are roles and addresses:** `Gateway-Node-01` / `gateway-*`, `Server-Node-01` / `server-*`,
  `Client-Node-01` / `device-*` (`trust/include/trust_anchor.h`). A peer whose certificate does not carry an
  allowed name for its role is rejected.
- **Enrolment:** `ca_tool keygen` → CSR → a human approves with `ca_tool sign` → `ca_tool embed`. For demos,
  `make pki-demo` auto-approves. Self-enrolling builds (`server_store`, `client_store`, ESP32) fetch their
  certificate over the network (`ca/tools/enroll_server.py`).
- PQ certificates need OpenSSL ≥ 3.5 or the oqs-provider (`make deps-oqsprovider`).

**Go deeper:** `README.md` ("Trust"), `trust/include/*.h`, `ca/tools/ca_tool.c`, `scripts/test_trust.sh`, `scripts/test_enroll.sh`.
