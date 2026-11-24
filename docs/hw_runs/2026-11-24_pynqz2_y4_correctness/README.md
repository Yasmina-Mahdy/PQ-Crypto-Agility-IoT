# Y4 correctness, 2026-11-24 (staging 2ea1b72 built on the board, combined bitstream sha256 058509b7..., fpga0 operating, state combined)
All runs `sudo env PQ_BOARD=pynqz2 ...`, one process at a time; script y4.sh, env.txt, pre-check = precheck.txt. Start 17:58, end 18:00 UTC.
| test | result |
|---|---|
| hal_hw_test 200 1 (PQ_HW_QUEUE=0) | AXI-Lite 808/808, DMA 808/808 |
| keccak_board_test -v, KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 | ALL REQUESTED STAGES PASSED |
| hw_concurrent_test --seconds 10 --seed 1 | PASS: 0 mismatches, 0 auth-check failures, 0 unexpected SW fallbacks, 0 HW failures; AES calls overlapping a Keccak call 20.2 % |
| AES DMA sweep, fast copy (default), sizes 257,512,1000,2048,3000,8192,16384,32768,50000, 100 seeds, enc+dec+tampered, CPU offsets 0..3, buffer offsets 0..7 | 8,190 checks, 0 mismatches |
| same, extended list (+258,259,300,511,513,1023,1025,1501,2047,2049,4095,4097,5000,8191,8193,10000,16385,20000,32769,65535,65536), 60 seeds | 16,380 checks, 0 mismatches |
Routing: AES = DMA backend directly (hal_aes_gcm_dma_*), fast copy = board default (log line "memcpy copies (default for board pynqz2)"); Keccak = forced hardware; concurrent test = both engines through the HAL, queue default.
