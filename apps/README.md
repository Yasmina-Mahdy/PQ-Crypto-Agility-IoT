# apps/

The programs you run.

- `gateway.c`: the security gateway. It sits between devices and servers, picks classical (X25519) or post-quantum (ML-KEM-768) per data stream using `risk_v2/`, and relays the traffic.
- `server.c`: the server side. With `--l2` it also acts as a PC stand-in for a device.
- `client.c`, `client_console.c`: the device client and its command console. The same console source runs on the ESP32 (`firmware/esp32_console/`).

Build with `make gateway server client` from the repo root. The root `README.md` shows how to run the demo.
