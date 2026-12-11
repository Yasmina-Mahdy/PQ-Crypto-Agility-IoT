# firmware/

Two separate ESP-IDF projects for the ESP32 device. Each has its own `CMakeLists.txt`, `sdkconfig.defaults` and partition table.

| Folder | What it is |
|---|---|
| `esp32_console/` | Serial console client: key generation, enrollment and certificate handling. Uses `apps/client_console.c`. |
| `esp32_l2/` | The device side of the secure handshake over raw layer-2 frames (EtherType 0x88B5), plus an on-device crypto benchmark. One `sdkconfig.profile.*` file per build variant. |

Both reuse the shared components in `esp32_console/components/`. Build: `cd firmware/esp32_l2 && idf.py set-target esp32 && idf.py build`. Enroll the device first (see `docs/esp32_pq_bringup.md`).
