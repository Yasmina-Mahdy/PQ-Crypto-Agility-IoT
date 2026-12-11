# KR260: restoring the accelerator setup after a reboot or power cycle

Everything below is **volatile**: after a reboot the board is stock (default FPGA image, no u-dma-buf, no `sync_mode`).
Nothing is installed persistently (no depmod, no overlay, nothing in `/boot`). Do the steps in this order.
Verified on the board on 2026-10-22 (stage 3b, kernel 6.8.0-1035-xilinx, u-dma-buf v5.6.0, commit c7b41f9f).

## 1. u-dma-buf (1 MiB buffer)
```
sudo insmod ~/stage2/udmabuf/u-dma-buf.ko udmabuf0=1048576
echo 2 | sudo tee /sys/class/u-dma-buf/udmabuf0/sync_mode
cat /sys/class/u-dma-buf/udmabuf0/sync_mode          # must print 2
```
The module is built from ikwzm/udmabuf v5.6.0 in `~/stage2/udmabuf/` (build, no `make install`: `git clone https://github.com/ikwzm/udmabuf.git ~/stage2/udmabuf && cd ~/stage2/udmabuf && make ARCH=arm64 KERNEL_SRC=/lib/modules/$(uname -r)/build`;
`modinfo ./u-dma-buf.ko` must show a vermagic equal to `uname -r`).
`sync_mode` defaults to 1 after `insmod`; with 1 the first DMA call dies with SIGBUS (`dc zva` on a Device-memory mapping), and the
HAL refuses the DMA backend unless the value is 2. Expected afterwards: `/dev/udmabuf0` exists, `size` = 1048576,
`phys_addr` = 0x43a00000 (it was on 2026-10-22), `quirk_mmap_mode` = 2, `dma_coherent` = 0.
If `insmod` says "File exists" the module is already loaded: just check `sync_mode`.

## 2. Bitstream (stage 3b)
Files (kept across reboots): `~/bitstreams/gcm_stage3b_pipe.bit` (sha256 starts `8af29de4`, full hash in `docs/hw_runs/MANIFEST.txt`),
`/lib/firmware/gcm_stage3b_bootgen.bin` (sha256 `539c7ce9...902f`, made with `bootgen -image bit2bin_stage3b.bif -arch zynqmp -o gcm_stage3b_bootgen.bin -w on`;
the .bif is `all: { [destination_device = pl] gcm_stage3b_pipe.bit }`). Do not delete anything in `/lib/firmware`.
```
sha256sum ~/bitstreams/gcm_stage3b_pipe.bit          # starts with 8af29de4
echo 0 | sudo tee /sys/class/fpga_manager/fpga0/flags
echo gcm_stage3b_bootgen.bin | sudo tee /sys/class/fpga_manager/fpga0/firmware
cat /sys/class/fpga_manager/fpga0/state              # must print: operating
```

## 3. test_standalone first, always
```
gcc -O0 -g -o /tmp/hw_check_build/test_standalone tools/test_standalone.c      # /tmp is cleared by a reboot
sudo /tmp/hw_check_build/test_standalone                                       # NIST TC14: CT and TAG must match on the first operation
```
If the first operation is wrong, reload the bitstream once (step 2) and tell the team (known issue B7). Also reload after a process was
killed in the middle of a DMA operation or after two processes used the accelerator at the same time (`docs/hw_runs/*_hd_part5/`): the core can be left
in a state where `test_standalone` fails or STATUS times out until the bitstream is loaded again.

## 4. Code and binaries
The board has no DNS (no `git pull`). Bring commits with a git bundle: on the PC `git bundle create x.bundle <old>..<branch>`, `scp` it to the board,
then on the board `git fetch /tmp/x.bundle <ref>:<branch>` and `git checkout <branch>`. Build lines are in the header of each tool/test
(`tools/run_hw_checks.sh`, `tests/hw_crypto_api_crosscheck.c`, `bench/*.c`).
Run scripts as root (`echo <pw> | sudo -S bash script.sh`): `sudo` inside a pipeline over ssh has no terminal.
