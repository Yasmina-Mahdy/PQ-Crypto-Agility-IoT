# Node certificates (public)

Certificates issued by the project CA (public key in `../ca_public/`) for the cloud server nodes, committed so a
node can fetch its certificate with `git pull`. They are public; the matching private keys
(`pki/<node>_identity_*.key`) stay on each node and are never committed.

| File | Node name | CN | Key fingerprint (SHA-256 of the public key) |
|---|---|---|---|
| `server_{classical,pq}.crt.der` | `server` | `Server-Node-01` | Ed25519 `dc714e08…`, ML-DSA-65 `0d31eae2…` |
| `server3_{classical,pq}.crt.der` | `server3` | `server-03` | Ed25519 `ba525f65…`, ML-DSA-65 `37ccb371…` |

On the node: `cp trust/node_certs/<node>_*.crt.der pki/ && cp trust/ca_public/ca_pk_*.bin pki/`,
then `./ca_tool embed --node <node>` and rebuild.
