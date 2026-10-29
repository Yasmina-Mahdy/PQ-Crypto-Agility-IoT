# Keccak HAL quick start (KR260)

Separate from the AES-GCM HAL (`hal/`). Everything for Keccak lives in `hal_keccak/`.
Detail and error table: `KECCAK_BRINGUP.md`.

## A. On the PC (Windows, Vivado 2022.1 environment)
1. Make sure `Keccak_pipelining.runs/impl_1/keccakBD_wrapper.bit` is the bitstream you tested.
2. In a Linux/WSL shell with Vivado's `bootgen` and `dtc` on PATH:
   `cd hal_keccak/board && ./package_on_pc.sh`   -> creates `board/out/{keccak.bit.bin,keccak.dtbo,shell.json}`
3. Copy to the board: `scp -r out ubuntu@<kria-ip>:/tmp/keccak` and copy the whole `PQ-Crypto-Agility-IoT-hal` folder too (including `extern/`).

## B. On the KR260 (Ubuntu, root)
4. `sudo sh hal_keccak/board/setup_on_board.sh /tmp/keccak`
   expect: fpga state `operating`, `/dev/udmabuf0` present, phys_addr < 0x80000000.
5. `cd hal_keccak && make board`
6. Test one stage at a time, stop at the first FAIL (then see the table in KECCAK_BRINGUP.md section 7):
   - `sudo ./keccak_board_test -v --until 0`
   - if stage 1 returns a wrong digest: `make diag && sudo ./keccak_dma_diag` dumps the raw DMA output (independent of the HAL)
   - the PL clock on the board is set by `board/keccak.dtso` (`assigned-clock-rates`, now 250 MHz), not by Vivado: it must equal the frequency the bitstream was built for
   - `sudo ./keccak_board_test --until 1`
   - `sudo ./keccak_board_test --until 4`
   - `sudo ./keccak_board_test`   (all stages 0-7; stage 7 is the async submit/poll/wait API)
   - NIST vectors from your tb_sha3_nist.v (4412 CAVP records + Monte Carlo), run on the FPGA:
     `make nist && sudo ./keccak_nist_test --mct 5`   (full NIST Monte Carlo: `--mct 100`)
     `board/nist_vectors.bin` is extracted from the testbench by `board/extract_nist_vectors.py`.
## C. Connect liboqs (only after step 6 passes)
7. Build liboqs/libsodium per the main README, then:
   `make oqs OQS=../extern/liboqs/build && sudo KECCAK_STRICT=1 ./keccak_oqs_test --expect-hw`
   Speed, liboqs software vs FPGA: `make bench OQS=../extern/liboqs/build && sudo ./keccak_oqs_bench`
8. Build the app with the FPGA hash: from the repo root `make KECCAK_HW=1 gateway server`
   (switch off at run time with `KECCAK_BACKEND=sw`).
