# 2026-11-15: real ESP32 -> KR260 router gateway -> two cloud servers, risk engine chose PQ

First run of the full chain on hardware: a real ESP32 over Wi-Fi (layer 2), the gateway in router mode on the
KR260, and the two cloud servers over TCP. Every hop ran PQ, as decided by the risk engine. All crypto ran in
software. The FPGA was not loaded (see "Not covered").

## Setup
| Part | Where | Details |
|---|---|---|
| Device | ESP32-D0WD-V3 rev 3.1, MAC f4:2d:c9:8a:85:64 | `esp32_l2spike`, profile `pq_kem_sig` (X25519/ML-KEM-768 + Ed25519/ML-DSA-65), `CONFIG_L2_DEST_NAME="Server-Node-01,server-03"` (messages alternate between the two), CA key = project CA (`trust/ca_public/`) |
| Wi-Fi | KR260, USB RTL8188FU (`wlx00e030939878`), AP `KriaAP`, channel 1 | ESP32 associated at -56 dBm |
| Gateway | KR260, repo @ ff7a8f5, kernel 6.8.0-1036-xilinx | `gateway --router --l2 wlx00e030939878 --servers servers.txt --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk --console` (no `--aes-hw`/`--fpga-swap`) |
| Manifest | `rv2/Client-Node-01.json` (in `board_context.txt`) | `bedside-monitor`, stream types `device-heartbeat`, `patient-vitals-numerics` |
| Servers | AWS: Server-Node-01 50.17.44.43:9000, server-03 184.73.16.11:9000, @ 9b09c40 | `server 9000 --router --echo`. The KR260 reached them through NAT on the lab PC |

## Results
- **Risk decision** (`gateway.log` lines 989-992): session opened with `device_pq=1 upstream_pq=1`.
  `device-heartbeat`: rho = 0.0013 -> classical. `patient-vitals-numerics`: rho = 19.71 -> PQ. Highest over the manifest = PQ.
  Gateway: `device Client-Node-01 connected ... KEM=PQ SIG=PQ`.
- **ESP32 handshake** (`esp32_serial.log`): ML-KEM-768 + ML-DSA-65, gateway certificate verified against the
  built-in CA key, step 1 -> step 13c in about 0.63 s (135864 -> 136494 ms).
- **Gateway -> servers**: PQ connections, handshake 769 ms (Server-Node-01) and 761 ms (server-03), idle timeout
  848.5 s (7.07 x the classical handshake cost).
- **Traffic**: 191 messages sent (#0-#190). 59 echoes came back, alternating between both servers. Echo round trip
  ESP32 -> gateway -> AWS -> ESP32: min 160 ms, median 230 ms. The max of 30.25 s is a message that waited in the
  gateway queue while the server connection opened.
- **Dropped messages (expected)**: the servers were down for the first ~9 minutes while their certificates were
  being fixed. The gateway queued 132 messages for 30 s each, then dropped them and told the sender
  (`a message for ... waited 30 s -- dropped, sender told`). PQ data was never sent over a classical connection.
- **Startup**: the ESP32's first two handshake attempts timed out (no gateway running yet); the third succeeded
  without a reset.

## Files
- `gateway.log`: full gateway output (handshake traces, RV2 risk events, routing).
- `esp32_serial.log`: ESP32 serial output from flash to the end of the run.
- `board_context.txt`: board commit, manifest, kernel, time.
- `board_local_server_unused.log`: the local test server on the board (port 9000). Not used in this run
  (`servers.txt` points to the cloud servers).
- Server-side logs were not collected (they are on the VMs).

## Not covered
- FPGA (AES-GCM / Keccak). Loading a bitstream drops the KR260's `eth1` (SGMII through the PL), which cut SSH and
  rebooted the board. Rerun with the cable on `eth0`.
- The classical decision path for the same device (manifest with classical types only).
