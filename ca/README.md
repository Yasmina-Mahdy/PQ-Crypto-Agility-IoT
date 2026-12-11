# ca/

The certificate authority: a library (`src/`, `include/`) with an OpenSSL and a wolfSSL backend, and the `ca_tool` command (`tools/`) used to create the CA, sign node certificates and embed trust into builds. Build with `make ca_tool`. Test with `make test-ca-interop`.
