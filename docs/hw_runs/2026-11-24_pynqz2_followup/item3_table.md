| operation | calibrated default median us (between-run min-max) | forced hardware median us (between-run min-max) | forced vs default | ranges overlap? | HW / SW Keccak calls per op (default) | (forced) |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | 858.2 (856.9-860.5) | 845.8 (844.7-850.2) | -1.4 % | NO (separate) | 19.00 / 0.26 | 19.00 / 0.32 |
| ML-KEM-768 encaps | 984.4 (982.4-990.4) | 972.4 (971.3-973.0) | -1.2 % | NO (separate) | 19.00 / 0.00 | 19.00 / 0.00 |
| ML-KEM-768 decaps | 1176.9 (1172.5-1178.8) | 1166.4 (1162.0-1451.7) | -0.9 % | yes | 20.00 / 0.00 | 20.00 / 0.00 |
| ML-DSA-65 keygen | 2861.9 (2854.4-2871.1) | 2834.2 (2829.2-2845.2) | -1.0 % | NO (separate) | 43.00 / 0.00 | 43.00 / 0.00 |
| ML-DSA-65 sign | 9659.2 (9263.2-10014.9) | 8959.1 (8441.5-9987.6) | -7.2 % | yes | 67.76 / 0.00 | 67.46 / 0.00 |
| ML-DSA-65 verify | 2858.5 (2854.4-2866.0) | 2840.8 (2836.2-2854.3) | -0.6 % | NO (separate) | 34.00 / 0.00 | 34.00 / 0.00 |
