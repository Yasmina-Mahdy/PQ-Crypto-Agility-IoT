# KR260 hw_crypto_api_crosscheck in single-owner mode (item 7), 2026-11-24 add-on

The board-only check of aead_encrypt/aead_decrypt through the real crypto_api with BACKEND_HW against BACKEND_SW (four HW/SW combinations,
negatives that must give CRYPTO_ERR_AUTH with no plaintext released, seq_num checks, and per-path proof via hal_get_stats that every hardware
call was served by the predicted path and NEVER by the software fallback). Run in single-owner mode (PQ_SINGLE_OWNER=1, the kr260_combined
default, which enables the INIT->STREAM busy-poll skip: docs/PERCALL_OVERHEAD.md (c)) with PQ_HW_QUEUE=0 (otherwise the 64 B cut-off sends
small calls to software, which the test counts as failure B6). staging 284243e, built against the baseline OpenSSL/liboqs (BUILD.txt);
item7_8.sh. Result: seeds 1, 2, 3: PASS (3654 checks each, SW fallback 0); seed 4 repeated for 30 s: PASS, 205 rounds, 749,070 checks.
