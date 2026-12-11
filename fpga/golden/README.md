# fpga/golden/

A plain C model of AES-256 and AES-256-GCM, used to produce and check the test vectors for the RTL in `fpga/aes_gcm_merge/`. `make` builds `aes_test`, `gcm_test` and `aes_vector_dump`; `verify_vs_libsodium.c` cross-checks the model against libsodium. `fpga/golden/vectors.txt` holds the generated vectors.
