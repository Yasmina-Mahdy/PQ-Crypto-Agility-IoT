# PYNQ-Z2 Y1 bring-up, 2026-11-24. Commit under test: 198cb09d89a73a0d2e0ba70d2610d740ac3f6264 (origin/staging)
# PC: worktree off origin/staging, git archive -> scp to board ~/pq (old ~/pq moved to ~/pq.bak-20261124)
git archive --format=tar.gz -o pq_198cb09.tgz HEAD            # sha256 7f49a082...971a (identical on PC and board)
# board: removed tracked x86 ELF files: hal/hal_test test_risk golden/aes_vector_dump golden/gcm_test golden/aes_test
# bitstream: hw/release/pynq_z2/pq_combined_z2.{bit,hwh,dtbo} -> ~/pq-bit/ (sha256 == hw/release/MANIFEST.txt)
sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py --board pynqz2 \
     --bit ~/pq-bit/pq_combined_z2.bit --dtbo ~/pq-bit/pq_combined_z2.dtbo        # only PYNQ process; exit 0
P=~/pq-deps/armv7
gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAVE_SODIUM -Ihal -I$P/libsodium/include hal/hal_hw_test.c hal/aes_gcm_hw.c \
    hal/aes_gcm_dma.c $P/libsodium/lib/libsodium.a -lcrypto -lpthread -o build/hal_hw_test      # system OpenSSL 3.0.2 (bring-up only)
gcc -O2 -Wall -Wextra -std=gnu11 -D_FILE_OFFSET_BITS=64 -Ihal -Ihal_keccak hal_keccak/keccak_board_test.c hal_keccak/keccak_sw.c \
    hal_keccak/keccak_hw.c hal_keccak/hal_keccak.c -lpthread -o build/keccak_board_test
sudo env PQ_BOARD=pynqz2 timeout 300 ./build/hal_hw_test 20 1
sudo env PQ_BOARD=pynqz2 KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 timeout 600 ./build/keccak_board_test -v
# NOTE: both ran while the Y2 OpenSSL build used both cores, so the throughput lines are NOT benchmark numbers.
