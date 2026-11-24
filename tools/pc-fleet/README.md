# pc-fleet: simulated devices on the PC, only the gateway on the board

Multi-session tests (E4 session ramp, E8 hold load, scale churn) where the board runs **only the gateway**. The
simulated devices (`tools/l2_device_pc.c`, the ESP32's session code) and the 3 echo servers run on the PC. Each device
is its own process bound to its own macvlan port (`mvd1..mvdN`, private mode) on the PC's Ethernet port, so the
gateway sees N distinct MACs on `eth1`. The numbers then measure the gateway, not the test rig.

| File | What it does | Root? |
|---|---|---|
| `build.py` | x86 builds from a snapshot of the board's commit (default `830de06`): N device identities in two builds, `small` (ESP32-like: repo `user_settings.h`, `_SMALL`, -O1) and `fast` (no `_SMALL`, fe/ge_operations, -O2), plus 3 echo servers and an x86 gateway for the dry run. Signed by the **board rig's CA** (`build/pc-fleet/board-ca/`, copied once from the board's `build/l2s/rig/pki/ca_*`). | no |
| `mkports.sh N PARENT` / `rmports.sh` | create / remove `mvd1..mvdN`: macvlan private, fixed MAC `02:50:46:00:HH:LL`, IPv6 off, no IP, up, NetworkManager-unmanaged (udev rule). Idempotent. | yes |
| `setcaps.sh` | `cap_net_raw+ep` on the device binaries and the x86 gateway. Run it again after every build. | yes |
| `dryrun_veth.sh up N / down` | a veth pair `pcf-gw` <-> `pcf-dev` with the macvlans on `pcf-dev`, for a dry run without the board | yes |
| `fleet.py e4/e8/scale` | runs the tests, see `--help` | no |
| `gwmon.py` | per-second gateway sampler (runs on the board over SSH as root, or locally) | - |

## Order of steps (after the cable swap)

```
python3 tools/pc-fleet/build.py --devices 1024              # already done once; relinking drops the caps
sudo tools/pc-fleet/setcaps.sh
sudo tools/pc-fleet/mkports.sh 1024 enp3s0
python3 tools/pc-fleet/fleet.py e4 --flavour small          # 128 -> 256 -> 512 -> 1024 ... (--max), pq then classical
python3 tools/pc-fleet/fleet.py e8 --from-e4 build/pc-fleet/runs/e4-<date> --minutes 30
python3 tools/pc-fleet/fleet.py scale --devices 512 --minutes 10 --churn-s 1
sudo tools/pc-fleet/rmports.sh --purge
```

Before it starts anything, `fleet.py` checks the board: the repo is at `--expect-commit` (default: this PC's
`origin/staging`, so `git fetch` first) and `build/l2s/rig/gateway` is newer than that commit, the FPGA state file says `combined`, no other
gateway / server / device / benchmark is running, `sudo -n` works, and the board rig's CA matches the PC identities.
It also checks that the gateway prints `verified=yes`. If any check fails, it stops.
On the PC it checks that every port exists, sits on `--parent`, is private and up, and has a distinct MAC, and that
every binary has `cap_net_raw`.

Each step starts a fresh gateway (`--l2 eth1 --aes-hw`, `PQ_BOARD=kr260_combined`) and ends it with SIGTERM, so the
HAL counters are printed. Break conditions are the same as E4's.

## Output

`build/pc-fleet/runs/<test>-<date>/` contains:

- `summary.json`, `commands.txt`, `env.txt`, `board_preflight.txt`
- `e4_ramp.csv` and `e4_limits.csv`, `e8_hold.csv`, or `scale_churn.csv` with `scale_restarts_*.csv`
- per step: `board_<tag>.csv` (gateway per-core CPU, RSS, fds, threads, MemAvailable, power) and `pc_<tag>.csv`
  (PC per-core CPU, the devices' CPU, link Mb/s and % of link speed)
- per step: `devices_<tag>.csv` and `rate_<tag>.csv`
- `logs/<tag>/` with every log

Two columns flag rows that may measure the rig rather than the gateway. `link_flag` means the link went above 80 % of
its speed. `rig_flag` means the PC went above 80 % CPU. `gw_distinct_macs` and `mac_mismatch` show whether every
device reached the gateway from its own port.

## Dry run without the board

```
sudo tools/pc-fleet/dryrun_veth.sh up 64
python3 tools/pc-fleet/fleet.py e4 --local-gateway pcf-gw --ramp 4,64 --modes pq
# the same against an x86 gateway built from latest staging (wire-format check):
python3 tools/pc-fleet/build.py --ref origin/staging --out build/pc-fleet/staging --ca build/pc-fleet/board-ca --devices 1 --flavours small
python3 tools/pc-fleet/fleet.py e4 --local-gateway pcf-gw --gw-rig build/pc-fleet/staging/rig --ramp 4 --modes pq,classical
sudo tools/pc-fleet/dryrun_veth.sh down
```

Note: the `[TIMING]` columns (gateway handshake wall/CPU) and the exit HAL counters (`aes_q`, `keccak`, ...) need
the router exit statistics from d25067a's `gateway.c`. Staging does not have them yet (284243e). A gateway without
them still runs, but those columns stay empty and `fleet.py` says so.
