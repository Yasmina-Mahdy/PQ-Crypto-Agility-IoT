# Real ESP32 on the new gateway (staging 284243e, --aes-hw), 2026-11-24 add-on (Part C4)

Real device, not the local rig: ESP32-D0WD-V3 on the PC's /dev/ttyUSB0 (Client-Node-01), firmware esp32_l2spike build_sodium (the same binary
as the morning's runs, 2026-11-24_e2e_esp32_*; reflashed by USB from the PC because another session had put its demo image on it; nobody
touched the hardware), over Wi-Fi (KriaAP, wlx00e030939878) to the router gateway on the KR260 and on to the AWS echo servers
(Server-Node-01 52.1.28.31:9000, server-03 184.73.16.11:9000).
Gateway: ~/w/s3 = origin/staging 284243e built with the baseline prefixes (verified=yes, AES known-answer test passed at start), root,
`env PQ_BOARD=kr260_combined PQ_STATS=1 PQ_PKI_DIR=<main checkout>/pki ./gateway --router --l2 wlx00e030939878 --servers servers.txt
--device-mode classical|pq --aes-hw` (gateway_classical.log / gateway_pq.log; gateway_classical_attempt1_no_pki.log = the first start, which
stopped because this worktree has no pki/). With the 64 B AES cut-off, records >= 64 B use the AES core. The staging gateway prints no HAL
counters (the exit statistics are in d25067a, not on staging), so FPGA/software call counts are not available for this run.
Test (PC): `make stats-l2-esp32 L2STATS_ARGS="--port /dev/ttyUSB0 --reps 10 --secs 40"`; classical/ and pq/ hold what it wrote
(summary.json, boots.csv, steps.csv, logs/serial.log) and its console output.
