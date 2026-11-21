> **NOTE (2026-11-21):** this routine is the 19 Nov record for the retired AES-only bitstream (core 0x40000000). The `pynqz2` preset now holds
> the combined addresses; with `<combined .bit from B>` load it with `tools/load_overlay.py` (see docs/DMA_IRQ.md) instead of the script below.

# PYNQ-Z2 boot routine (AES-GCM design), rehearsed 2026-11-19

Rehearsed twice with `sudo reboot` (commit of the code under test: 80b7527). Logs: `boot_rehearsal/`.

## Timings (from the reboot command; board powered on is the same)
| Step | Time |
|---|---|
| reboot command -> ping drops | ~14 s |
| ping drops -> ssh answers | **97 to 99 s** total from the reboot command (ping back at ~94 s) |
| `sudo sh ~/setup.sh` | **10 s** |
| load the overlay (+ read fclk0, same process) | **37 to 42 s** (the `import pynq` is the slow part) |
| `pynq_smoke` | 4 to 9 s |
| `hal_hw_test 20 1` | 6 to 9 s |
| **Total, power on to "verified on hardware"** | **about 2 min 45 s** |

## The one rule that bit us
**After the AES overlay is loaded, do NOT start any other pynq process** (`python3 -c "from pynq import Clocks ..."`,
a second `Overlay(...)` script, notebooks...). A new pynq process downloads PYNQ's default `base.bin` over the AES design
(dmesg: `fpga_manager fpga0: writing base.bin`). fpga0 still says `operating` and fclk0 still reads 100 MHz, but the
AES core is gone: the probe fails (`hardware encrypt returned -4`) and `hal_hw_test` dies with **Bus error / exit 135**
when it touches the DMA registers. Read fclk0 **in the same script that loads the overlay** (below). Reproduced on purpose:
load -> separate `Clocks` process -> smoke FAILS; load again -> smoke passes. (Before the reboot the same sequence happened to
work; I could not explain why, so treat it as unsafe.) The runbook's "read fclk0 back" step must use the load script.
Recovery if it happens: run the load script again (nothing needs a reboot; a bus error is a clean fault, not a hang).

## Commands, in order

### PC (192.168.2.1)
    nmcli connection show --active | grep pynq || nmcli connection up pynq     # the Ethernet profile for the board
    sysctl net.ipv4.ip_forward                                                 # expect 1 (the board's internet goes through the PC)
    ping -c2 192.168.2.99                                                      # expect 0% loss
    ssh xilinx@192.168.2.99                                                    # password xilinx
(The PC has no sshpass; type the password, or use an SSH_ASKPASS helper.) Nothing else was needed on the PC in the
rehearsal: the board had internet for the clock with the PC's existing forwarding/NAT and its Wi-Fi uplink; I cannot
read the NAT rules without sudo, so if the clock step fails, check the PC's `ip_forward` and NAT first.

### Board, right after boot (expect: no default route, DNS is 127.0.0.53, no /dev/udmabuf*, fpga0 `unknown`)
    sudo sh ~/setup.sh
Expected: `date -s` prints the current date twice, then
`crw-rw-rw- ... /dev/udmabuf0` and `/dev/udmabuf1`. It sets the default route via 192.168.2.1, nameserver 8.8.8.8,
the clock from google.com's HTTP Date header (so the PC must be forwarding), loads u-dma-buf, sets udmabuf0 sync_mode 2.
(Its own `time` output is wrong, it reports ~1 min, because the clock jumps while it runs. Wall time is 10 s.)
The clock must be right BEFORE any `make` or `apt`.

### Load the overlay (ONLY via PYNQ, as root) and read BOTH PL clocks in the same process
(Updated 2026-11-21: the 19 Nov routine created ~/load_overlay.py for the retired AES-only bitstream. The repo script replaces it.)
Each boot (`<combined .bit from B>` / `<combined .dtbo from B>` = B's file names, placeholders):
    sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py --board pynqz2 --bit <combined .bit from B> --dtbo <combined .dtbo from B> | tee ~/results/overlay.log
    cat /sys/class/fpga_manager/fpga0/state
Expected: `fclk0 MHz 100.000000`, `fclk1 MHz 50.000000`, `clocks OK` and `operating`. A wrong clock makes the script refuse (exit 3): do not run
hardware tests. No other PYNQ process after it. Never a raw fpga_manager load.

### Hardware runs (ONLY through the wrapper)
    ~/run_hw.sh 300 ~/pq/build/pynq_smoke
    ~/run_hw.sh 300 ~/pq/build/hal_hw_test 20 1
`~/run_hw.sh` runs `sudo env PQ_BOARD=pynqz2 timeout <s> <prog>`. **PQ_BOARD must be pynqz2**: unset, the HAL uses the KR260
addresses (0xA0000000...), which can hang the bus on the Z2. **`sudo` drops environment variables**, so `PQ_BOARD=pynqz2 sudo ./prog`
does not work; `sudo PQ_BOARD=pynqz2 ./prog` does (the wrapper does this). Extra variables: `ENVX="PQ_ID_CHECK=warn" ~/run_hw.sh ...`.
Expected from `pynq_smoke`: `libsodium 1.0.22: crypto_aead_aes256gcm_is_available() = 0`, `hal_sw_aes_backend_name() = openssl`,
`hal_aes_gcm_hw_probe() = 0`, `PYNQ SMOKE: ALL PASSED`, exit 0.
Expected from `hal_hw_test 20 1`: `RESULT [AXI-Lite]: 88 pass, 0 fail`, `RESULT [DMA]: 88 pass, 0 fail`, exit 0
(64 KiB: OpenSSL ~15.7, AXI-Lite ~4.0, DMA ~131 MB/s).

### Shutdown
    sudo sync; sudo poweroff
Wait until ping stops, then ~10 s before unplugging.

## Other facts from the rehearsal
- After a reboot the clock was already roughly right (14:25 when it was 14:25); `setup.sh` still sets it from the web.
- The overlay does not survive a reboot (fpga0 `unknown` until it is loaded again), and neither do /dev/udmabuf*.
- ~/pq/build/{pynq_smoke,hal_hw_test} and the bitstream survive reboots. Free disk 7.1 GB.
- Board before the first reboot: up 1:34, fpga0 operating, fclk0 100.0, udmabuf0/1 present, ~/run_hw.sh present.
