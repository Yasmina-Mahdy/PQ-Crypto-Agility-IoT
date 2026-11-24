# Session B (2026-11-24 afternoon): where it stopped and why

Board parts B, C1, C3, C4 and the hardware half of C2 were NOT run: they need root on the board (/dev/mem for the FPGA, debugfs for the
clock check, raw sockets / the Wi-Fi AP for the gateway), and passwordless sudo was gone. /etc/sudoers.d/90-pq-bench was removed at the end
of the morning session as instructed; recreating it needs root, i.e. the sudo password, which this session does not have and must not handle.
Nobody was available to run it. This is not one of the stop conditions (the board was reachable, nothing mismatched); the safest choice was
to run nothing as root, keep the board untouched, and do what needs no root.

Done: Part A (fix + host tests, PC only); Part C2 software rows (normal user, 2026-11-24_kr260_aes_sw_decrypt); Part C5 (the six ESP32 runs of
2026-11-23, 2026-11-23_e2e_esp32_*).
Not done (need root on the board): B (board two-process check of the fix), C1 (PQC default routing on 288 B), C2 hardware decrypt rows,
C3 (single-device end-to-end with --aes-hw), C4 (ESP32 with the new gateway).
To finish them: someone with the password runs, on the board,
  echo 'ubuntu ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/90-pq-bench && sudo chmod 440 /etc/sudoers.d/90-pq-bench
(or the narrower entry used before, if it was narrower), then the session is rerun; the entry is removed again at the end.
Part A merged: PR #25, merge commit 3df5858 (checks 69/69). Board state left: no process of this session running, state file `combined`, the session's board worktree removed.
