# Notes for session management (Team C): what to run, and when

From the hardware group, 21 Nov 2026. Code tip: `fa09b25` on `pynqz2-w5-board-config` (checkpoint PR #11 into `staging`).
`staging` (79a00bb) already has your `e2e-implementation`, merged through PR #10.

## What changed under you

- **`session_ctx_t` grew.** It has two new fields, `l2_key_enc[32]` and `l2_key_dec[32]` (64c0941).
- **The layer-2 frame header changed.** The epoch went from 2 to 4 bytes, so the header grew from 7 to 9 bytes, and there is no version field. An old build and a new build can't talk over layer 2 in either direction.
- **The tracked `gateway`, `server` and `gateway_dbg` binaries are deleted** from the repo (they came out with 056d00e). Build them; don't use old copies.
- **`PQ_BOARD` is now mandatory on the boards.** If the state file says "combined" and `PQ_BOARD` isn't `kr260_combined` or `pynqz2`, both engines run in **software**, and one line in the log says so:
  `fpga_state: ... says "combined" but PQ_BOARD=... is not a combined preset`
- **Unchanged:** the bitstreams, overlays, clocks, addresses and UIO names.

## When you need to run what

| When | Run | Why |
|---|---|---|
| **Before any ESP32 ↔ gateway handshake** | Rebuild and reflash the ESP32 (`esp32_l2spike`) from `staging` at 79a00bb or later, with your usual `sdkconfig.profile.*`. Use the project CA's `trust/generated/ca_pk.h` (the board CA, `trust/ca_public/`). | The L2 frame header and `session_ctx_t` changed. Until you reflash, **no ESP32 handshakes**: the current firmware can't talk to the new gateway. |
| **Every time you pull past 79a00bb** | Rebuild `gateway`, `server`, and anything else that uses `session_ctx_t`: PC `make gateway server`; KR260 `make KECCAK_HW=1 gateway server`. Run a clean build if you have old objects lying around. | Objects and binaries from before the merge have the old struct layout. |
| **Before you push to `staging`** | `./tools/run_all_checks.sh` (with `EXTERN_DIR=<a checkout with built extern/>` if your `extern/` isn't built). | It now also covers the L2 frame keys in the crypto API conformance tests (both backends, both directions) and the KDF known-answer tests (libsodium and wolfCrypt). It has to be all green. |
| **Every run on a board** | Start it with `sudo env PQ_BOARD=kr260_combined ...` (KR260) or `sudo env PQ_BOARD=pynqz2 ...` (PYNQ-Z2), then check the log for the `fpga_state: ... not a combined preset` line. | If that line is there, the run used software only, and its numbers aren't hardware numbers. |
| **Gateway-level results from before today** | Re-run them on `fa09b25` or later. | The gateway changed: e2e merge, rekey from the gateway only, L2 authentication, the guard fix. Accelerator and HAL results from earlier today are still valid. |

## Layer-2 frame authentication: what to expect

- The gateway installs the frame keys without tagging and starts requiring tags after the device's first valid tagged frame. The device tags at once. A peer that never installs keys stays unauthenticated, as before.
- In practice every current device build installs the keys. Because of the header change, **devices and gateways on layer 2 must be upgraded together.** TCP peers are not affected.

## Board status (21 Nov, 16:30)

- **KR260:** rebuilt natively at `fa09b25`.
  - The old binaries are backed up in `~/bin_backup_20261121/`.
  - The HAL test binaries are in `build/fa09b25/`.
  - With the combined bitstream loaded and `PQ_BOARD=kr260_combined`: `hal_hw_test 20 1` passed 88/88 on AXI-Lite and 88/88 on DMA; `keccak_board_test` passed all stages; `hw_concurrent_test` passed with 0 mismatches and 0 unexpected software fallbacks; the gateway reported "AES-GCM and Keccak both on the hardware".
  - The guard check (state "combined" with `PQ_BOARD=kr260`) passed: `strace` recorded 0 opens of `/dev/mem`, `/dev/udmabuf*` or `/dev/uio*`, the log had one `fpga_state` line, and the gateway printed its own mismatch message and stayed in software.
  - The Wi-Fi stick (`wlx…`, AP `pq-ap`) wasn't plugged in when we checked. Check it before an ESP32 run.
- **PYNQ-Z2:** not reachable (probably powered off). It still has old binaries. When it's back, rebuild it from `fa09b25` the same way.
