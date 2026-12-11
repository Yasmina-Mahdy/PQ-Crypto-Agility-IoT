# session-management/

The wire protocol and session code shared by gateway, server and devices.

- `l2_link.c`, `l2_stream.c`: raw layer-2 frames and the reliable stream on top of them (needs Linux).
- `device_session.c`: the device-side handshake, also built for the ESP32.
- `protocol.h`, `session_ctx.h`, `data_channel.h`: message formats and per-session state.
- `synth_data.c`: synthetic traffic for tests and demos.
