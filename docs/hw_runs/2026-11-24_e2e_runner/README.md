# Driver of the overnight L2 evaluation (2026-11-23 22:55 -> 2026-11-24 08:10 UTC)

full_suite.sh: the root script that ran e2e, overhead, latency, impair, attacks, scale, resources and the stream bench one after another on
the KR260 (board main checkout ~/PQ-Crypto-Agility-IoT, merge/staging-demo-ui at 830de06); full_suite.log: its console output (every test
exit 0; DONE 08:10:54 UTC). e2e_quick.sh / e2e_quick.log: the earlier quick-mode validation run (stopped, see 2026-11-23_e2e_e1_e8_partial_stopped).
servers.txt: the cloud servers file used by the ESP32 runs (2026-11-24_e2e_esp32_*). Original location: board ~/runs/.
