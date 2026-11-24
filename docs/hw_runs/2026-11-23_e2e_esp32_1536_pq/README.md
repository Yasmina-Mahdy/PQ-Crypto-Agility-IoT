# 2026-11-23_e2e_esp32_1536_pq

Real ESP32 over Wi-Fi to the KR260 gateway (not the local rig), run on 2026-11-23 at 2026-11-23 15:36:35 from the PC with
`make stats-l2-esp32` (tools/l2stats/run.py esp32: the ESP32 on /dev/ttyUSB0 is reset 30 times, each boot followed for 40 s).
Copied as-is on 2026-11-24 from the PC's build/l2stats/esp32-20261123-153635/ (gitignored); numbers not changed.

- Result: 30/30 handshakes, modes ['ML-KEM-768 / ML-DSA-65'], handshake p50 1095.0 ms (summary.json, boots.csv, steps.csv).
- Firmware (from the board's own start-up lines in logs/serial.log): I (27) boot: compile time Nov 23 2026 15:14:05 | I (481) app_init: App version:      fd9478c-dirty.
  App version = git describe of the firmware tree; "-dirty" = uncommitted changes at build time. The 13:21 / 13:42 runs used the build of
  2026-11-15 (wolfCrypt curve code, which wolfSSL forces to its small, slow variant on Xtensa); the later runs a rebuild of 2026-11-23 (the
  libsodium X25519/Ed25519 device code that became commit d6be810).
- Gateway: the router gateway on the KR260 at that time; its commit and command line were not recorded with these runs (not known).
- Not part of the 2026-11-24 session; committed so that nothing stays only on the PC.
