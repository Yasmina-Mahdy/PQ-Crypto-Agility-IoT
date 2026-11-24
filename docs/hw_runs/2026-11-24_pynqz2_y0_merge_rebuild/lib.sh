# ~/lib.sh - shared by every overnight step script on the board (source it)
R=$HOME/pq; B=$R/build_y3; BIT=$HOME/pq-bit
reload() { ( cd $R; sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py --board pynqz2 --bit $BIT/pq_combined_z2.bit --dtbo $BIT/pq_combined_z2.dtbo ); }
kat_ok() { ( cd $R; sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 timeout 150 $B/hal_hw_test 20 1 2>&1 ) | tee /tmp/kat20.txt | grep -c -E "RESULT \[(AXI-Lite|DMA)\]: 88 pass, 0 fail" | grep -q '^2$'; }
# pre: quick KAT, reload with load_overlay.py if it fails (exit 97 if still failing, 98 if the loader refuses = wrong clocks)
pre() {
  echo "== pre-check $(date -u +%FT%TZ): fpga0=$(cat /sys/class/fpga_manager/fpga0/state) state_file=$(cat /run/pq_fpga_personality 2>&1)"
  if kat_ok; then echo "pre-check: hal_hw_test 20 1 = 88/88 + 88/88, bitstream is ours"; return 0; fi
  echo "pre-check FAILED, reloading with load_overlay.py"; reload; rc=$?; echo "load_overlay exit=$rc"
  [ $rc -eq 0 ] || { echo "HARD STOP: load_overlay.py exit $rc (wrong clocks or load error)"; exit 98; }
  kat_ok && { echo "pre-check after reload OK"; return 0; }
  echo "HARD STOP: known-answer test fails after reload"; exit 97
}
envinfo() {
  echo "date_utc=$(date -u +%FT%TZ)"; echo "kernel=$(uname -r)"; echo "commit=$(cat $R/.commit 2>/dev/null)"
  echo "bitstream=$(sha256sum $BIT/pq_combined_z2.bit | cut -d' ' -f1)"; echo "fpga0=$(cat /sys/class/fpga_manager/fpga0/state) state_file=$(cat /run/pq_fpga_personality 2>&1)"
  echo "clocks(last load_overlay.py output):"; grep -E "fclk|clocks OK" $HOME/results/y1/overlay.log $HOME/results/lastreload.log 2>/dev/null | tail -4
  echo "udmabuf0 sync_mode=$(cat /sys/class/u-dma-buf/udmabuf0/sync_mode) udmabuf1 sync_mode=$(cat /sys/class/u-dma-buf/udmabuf1/sync_mode)"
  echo "openssl=$($HOME/pq-deps/armv7/openssl/bin/openssl version | cut -c1-20) liboqs=0.15.0 (static, no NEON on armv7) gcc=$(gcc -dumpversion)"
  echo "mem: $(free -m | sed -n 2p)"; echo "cpu: 650 MHz fixed (no cpufreq); temp_C=$(python3 -c "print(round(($(cat /sys/bus/iio/devices/iio:device0/in_temp0_raw)-2219)*123.040771484/1000,1))")"
}
hw() { sudo env PQ_BOARD=pynqz2 "$@"; }
