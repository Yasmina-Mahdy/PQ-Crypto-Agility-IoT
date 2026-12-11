# Gateway and server

## Many devices, many servers

`gateway --router --l2 <iface> --servers FILE`: devices connect over layer 2 (one session each); servers are
reached over TCP with **at most one Classical and one PQ connection per server**, opened when first needed.
Messages carry a routing label inside the encryption (`route.h`): the sender writes "to: server-a", and the gateway
rewrites it to "from: device-01" (the name the certificate proved, plus how the sender's hop was protected) and
re-encrypts on the destination's session.

- **PQ data never travels over a Classical connection**; Classical data uses the PQ connection when it is up.
- Idle timeouts adapt: they start at 120 s × the PQ/Classical handshake cost ratio for PQ, double when closed too
  early, halve when idle repeatedly, and stay within 10 s – 30 min. Keep-alives do not count as use.
- Offline devices: messages are queued (TTL), and the gateway finds the device through the AP's station list.
- **Risk (P1-1):** a device hop is decided from `--manifest-dir` ([risk.md](risk.md)) or fixed by `--device-mode`. A device that
  offers the stream layer gets **per-stream decisions on its own hop**: records are `[stream_id][route label][payload]`
  (stream outermost); each OPEN is decided by rho for that device's session; escalation rekeys only that hop; wear counts
  both directions on every hop. Replies from a server ride on the device's first open stream (messages wait queued until
  one is open). JEV labelling works per device: one shared, locked JEV queue, tickets carry the session, each device
  thread collects its own result. A device without the stream layer keeps the manifest rule. Server connections never
  use the stream layer.
- **Why `rv2_relay` (RELAY-1) is not joined:** the server hop keeps its rule "PQ data never travels over a Classical
  connection". A device hop is PQ as soon as any of its streams needs PQ, and everything it sends then goes over the PQ
  server connection, so no PQ stream's record is ever on a Classical connection (a Classical stream on a PQ hop is
  over-protected, never under-protected). A per-stream split of the server connections would only save bytes.
- **Hardware:** `--aes-hw` / `--aes-sw` (records on the AES-GCM accelerator / in software) and `--fpga-swap` (switch
  AES ↔ Keccak bitstreams); router and single-peer mode take the same flags. With the combined design (state file
  `combined`, `PQ_BOARD=kr260_combined` or `pynqz2`) AES-GCM is on the hardware **by default**; `--aes-sw` turns it off.

**Go deeper:** `README.md` ("Many Devices and Servers"), `session-management/route.h`, `idle_timeout.h`, `scripts/test_router_e2e.sh`, `test_router_load.sh`, **`scripts/test_router_streams.sh`** (`make test-router-streams`: 4 devices, per-stream decisions, JEV behind the router), **`scripts/sim_fleet.sh`** (`make sim-fleet`, `make test-fleet`).
