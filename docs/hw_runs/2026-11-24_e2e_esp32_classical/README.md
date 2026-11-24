# 2026-11-24_e2e_esp32_classical

Real ESP32 (not the local rig): ESP32-D0WD-V3 on /dev/ttyUSB0 of the PC, identity Client-Node-01, firmware esp32_l2spike build_sodium
(sdkconfig_pqks_sodium: CONFIG_DEVICE_CLASSICAL_SODIUM=y, CONFIG_DEVICE_PQ_KEM=y, CONFIG_DEVICE_PQ_SIG=y, L2_SERIAL_TRIGGER off), built on the PC
from merge/staging-demo-ui 830de06 plus another session's uncommitted esp32_l2spike/main changes (the firmware reports "-dirty"; the changed code is
only active with L2_SERIAL_TRIGGER, which is off). Wi-Fi AP KriaAP on the KR260 (wlx00e030939878), gateway -> AWS echo servers
(servers.txt in 2026-11-24_e2e_runner: Server-Node-01 52.1.28.31:9000, server-03 184.73.16.11:9000).
Gateway (board, root): `env PQ_BOARD=kr260_combined PQ_STATS=1 ./gateway --router --l2 wlx00e030939878 --servers /home/ubuntu/runs/servers.txt
--device-mode classical --aes-hw`, built at merge/staging-demo-ui 0d4d669 with the baseline prefixes (verified=yes); gateway.log = its full log incl.
the exit statistics (SIGTERM).
Test (PC): `make stats-l2-esp32 L2STATS_ARGS="--port /dev/ttyUSB0 --reps 10 --secs 40"`; console.txt = its output; the other files are what it
wrote to build/l2stats/esp32-20261124-101455/ on the PC (gitignored there). Copied as-is.
