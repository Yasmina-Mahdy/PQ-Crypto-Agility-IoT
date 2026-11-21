# Connecting the gateway machine to the JEV server on the Windows PC

Who calls JEV: `enroll_type.py`, a child process of the gateway. So **the machine that runs the gateway must reach
the JEV server**. Devices never talk to it. The JEV server has **no authentication**: never expose it to an open network.

## Option A: everything on the Windows PC (recommended)

JEV on Windows, Claude Code + gateway in WSL2 Ubuntu on the same PC.

**A1. Mirrored networking (Windows 11 22H2 or newer; simplest).** In `C:\Users\<you>\.wslconfig`:
```
[wsl2]
networkingMode=mirrored
```
Then in PowerShell: `wsl --shutdown`, reopen Ubuntu. Now `localhost` in WSL is the Windows host:
```bash
export JEV_URL=http://127.0.0.1:8791/v1/systemone
curl --fail http://127.0.0.1:8791/health
```
Start JEV normally (handbook §20.5, binds 127.0.0.1). No firewall change.

**A2. Default NAT networking (older Windows).** WSL cannot see the Windows `127.0.0.1`. Start JEV on all interfaces and use the host IP:
```powershell
python -m jev.server --checkpoint models\Open-Jev-9B\package\checkpoint --device cuda:0 --max-length 4096 --batch-size 1 --no-prefix-cache --host 0.0.0.0 --port 8791
```
```bash
WINHOST=$(ip route show default | awk '{print $3}')     # the Windows host as seen from WSL
export JEV_URL=http://$WINHOST:8791/v1/systemone
curl --fail http://$WINHOST:8791/health
```
Allow port 8791 only from the WSL subnet (PowerShell, admin; find the subnet with `ip -4 addr show eth0` in WSL):
```powershell
New-NetFirewallRule -DisplayName JEV-WSL -Direction Inbound -Protocol TCP -LocalPort 8791 -RemoteAddress <WSL_SUBNET e.g. 172.20.0.0/16> -Action Allow
```
The WSL address changes on reboot: re-run the `WINHOST` line each session.

## Option B: gateway on another PC on the same LAN

Start JEV with `--host 0.0.0.0 --port 8791`; allow 8791 only from that PC's IP (`-RemoteAddress <IP>`);
check from there: `curl --fail http://<WINDOWS_IP>:8791/health`; `export JEV_URL=http://<WINDOWS_IP>:8791/v1/systemone`.
Or use an SSH tunnel and no firewall change: on the gateway PC `ssh -L 8791:127.0.0.1:8791 <user>@<windows-pc>` and keep
`JEV_URL=http://127.0.0.1:8791/v1/systemone`.

## Option C: Claude Code or the gateway in the cloud (AWS or similar)

Does **not** work by default (a home PC is behind a router, and some cloud sandboxes only allow an outbound allowlist).
Do not open 8791 to the internet. If you must: a private tunnel (Tailscale or WireGuard), or an SSH reverse tunnel from
the Windows PC to a cloud host; then point `JEV_URL` at the tunnel end. Prefer Option A: the software profile needs no cloud.

A server on an AWS VM (the gateway-to-server hop, TCP 9000) is **separate**: the gateway dials out, so it may sit behind
NAT; open 9000 in the security group only to the gateway's address. This evaluation does not need it.

## Checks (any option)
```bash
curl --fail "${JEV_URL%/v1/systemone}/health"      # must succeed
```
If `/health` works but enrolment fails, read `<jev-work>/label-N.log` (handbook §20.12). Warm up once before timing:
the first request is slower (loads caches), so X4 discards the first run of each session.
