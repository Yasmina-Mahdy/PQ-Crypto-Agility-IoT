# trust/

Certificate parsing and verification used by every node: `src/` (DER reader, chain check, CSR, codec), `port/` (platform code for POSIX and ESP32), `ca_public/` (public CA keys) and `node_certs/` (see its README). `trust/generated/` is created per deployment by `ca_tool embed` and is not committed.
