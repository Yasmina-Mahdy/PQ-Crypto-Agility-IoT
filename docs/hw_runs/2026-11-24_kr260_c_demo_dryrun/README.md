# Demo dry run on the staging build (item 10), 2026-11-24 add-on

Demo = the board demo of merge/staging-demo-ui (demo-ui/ bridge + scenario config/scenarios/board.json, five steps) brought up by
scripts/demo_board.sh, which exists only as an UNTRACKED file in the PC's checkout (not committed on any branch). Nothing was merged.
How it was run (hands-off, no one touched hardware):
- ESP32-01 (/dev/ttyUSB0) reflashed by USB with the demo image build_demo_c1 (the image another session had on it before C4); ESP32-02/03
  untouched (demo images, associated to KriaAP).
- A COPY of scripts/demo_board.sh with one line changed, RDIR=w/s3 (demo_board_copy.diff), so the KR260 part ran from the staging worktree
  ~/w/s3 = origin/staging 284243e built with the baseline prefixes (gateway, rv2_manifest_tool); that worktree's pki/ got links to the main
  checkout's untracked identity files (gateway/device keys and certificates). `--no-ui` brought up servers (left running), manifests, JEV
  (the real labeller, reachable) and the gateway (infra2.log; infra.log = the first attempt, stopped for the missing gateway identity).
  The gateway process ran /home/ubuntu/w/s3/gateway (cwd ~/w/s3), combined bitstream, --aes-hw.
- The bridge from a copy of the PC's demo-ui/ (working tree of merge/staging-demo-ui), WITHOUT --reset-gateway (its restart hook would call
  the shared checkout's script), driven over its HTTP API exactly as the UI buttons do: drive.py (reset, then run 1..5, each until it ended).

Result (demo_dryrun.txt, demo_dryrun_final_state.json):
| step | result |
|---|---|
| 1 Connect device 1, classical stream | PASS (677 ms) |
| 2 Device 1, 2nd stream stays classical | PASS (160 ms) |
| 3 Device 1, new stream -> PQ escalation (rekey to PQ) | PASS (510 ms) |
| 4 Device 2, unknown type -> JEV | FAIL: ESP32-02 handshake failed (i/o error or timeout) |
| 5 Device 3, refused (no PQ support) | FAIL: ESP32-03 handshake failed (i/o error or timeout) |

Why 4 and 5 fail on staging (gateway_demo.log.xz, step 11): the staging gateway rejects the device certificates of Client-Node-02 and
Client-Node-03: "subject CN=Client-Node-02, expected CN=Client-Node-01|device-*". The demo works on the demo checkout only because of an
UNCOMMITTED one-line change in trust/include/trust_anchor.h (TRUST_ROLE_DEVICE "Client-Node-01|Client-Node-*|device-*";
uncommitted_trust_anchor_change.diff, present in the PC's and the KR260's main checkouts, on no branch). Steps 4 and 5 need that change (or
device certificates named device-*) on staging. Not changed here.
