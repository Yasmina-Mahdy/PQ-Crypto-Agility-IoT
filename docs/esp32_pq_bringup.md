# ESP32: bringing up the post-quantum handshake

The crypto measurements below were taken on a real board (ESP32-D0WD-V3 rev 3.1, 160 MHz, 4 MB flash, ESP-IDF 6.1,
`pq_bench` profile, 2026-10-27). The full handshake over Wi-Fi with a gateway has NOT been run yet (it needs a
2.4 GHz network the board can join and a gateway running as root, see sections 3-4).

## Measured on the board (three boots; every row n/n ok)
| Operation | ms (min / avg / max) | Peak stack | Peak heap* |
|---|---|---|---|
| X25519 keypair | 889 / 891 / 898 | 1,260 B | 132 B |
| X25519 decapsulate | 883 / 888 / 889 | 1,180 B | 132 B |
| Ed25519 keygen | 897 / 898 / 899 | 9,308 B | 492 B |
| Ed25519 sign (96 B) | 1,805 / 1,808 / 1,809 | 9,852 B | 492 B |
| Ed25519 verify (96 B) | 2,057 / 2,059 / 2,059 | 9,804 B | 492 B |
| ML-KEM-768 keypair | 16 / 20 / 24 | 1,404 B | 6,288 B |
| ML-KEM-768 decapsulate | 18 / 20 / 23 | 1,804 B | 10,452 B |
| ML-DSA-65 keygen | 68 / 69 / 70 | 9,308 B | 19,592 B |
| ML-DSA-65 sign (96 B) | 110 to 1,090 over 6 signatures (it varies with the randomness) | 9,548 B | 22,668 B |
| ML-DSA-65 verify (96 B) | 69 / 71 / 78 | 9,356 B | 9,352 B |

\* peak heap taken by the operation itself, without the 28,672 B stack of its measuring task (FreeRTOS allocates task
stacks from the heap; the first harness version did not subtract it and showed 28,804 B for the cheapest rows).
Free heap before Wi-Fi: 227,992 B, lowest since boot 170,320 B, largest free block 110,592 B. On this board the PQ
operations are much faster than the classical ones: the classical code is the small-footprint Ed25519/X25519 build
(`ED25519_SMALL`, `CURVE25519_SMALL`), so one classical handshake costs about 7.6 s of CPU (keypair + decaps 1.8 s,
two Ed25519 verifies 4.1 s, one sign 1.8 s) against roughly 0.5 to 1.3 s for the PQ one (ML-KEM 40 ms, two ML-DSA
verifies 0.15 s, one sign 0.1 to 1.1 s), before hashing and Wi-Fi time.

## What is being tested
The device (`firmware/esp32_l2/`, code in `session-management/device_session.c`, `Crypto/src/crypto_api_wolf.c`)
does the gateway's handshake over layer 2 (EtherType 0x88B5). Three build profiles:

| Profile | Offers | Image (measured, `idf.py size`) | Static RAM |
|---|---|---|---|
| `classical` (default) | X25519, Ed25519 | 848,116 B | 57,991 B (.data 17,959 + .bss 40,032) |
| `pq_kem` | + ML-KEM-768 | 863,324 B (+15,208) | unchanged |
| `pq_kem_sig` | + ML-KEM-768, ML-DSA-65 | 863,324 B | unchanged |
| `pq_bench` | `pq_kem_sig` + the harness | 870,600 B | .bss +11.5 KB (harness buffers) |

The app partition is 1 MB (`partitions.csv`), so all of them fit with about 17-19% free. ML-DSA-65 is already
in every build (about 17.5 KB of code); `DEVICE_PQ_SIG` only decides whether the device offers it.
ML-KEM adds about 16 KB (`wc_mlkem` 2,956 B + `wc_mlkem_poly` 13,219 B).

**Important:** the gateway makes ONE risk decision and applies it to both the key exchange and the
signatures. When it recommends PQ, a device must offer both ML-KEM and ML-DSA or the gateway rejects it
(`GW_ERR_PEER_SIG_CAP` / `GW_ERR_PEER_KEM_CAP`). So the profile that gets a full PQ session is `pq_kem_sig`.
`pq_kem` alone only gets a PQ key exchange against a gateway that proposes classical signatures.

## 1. Build
```sh
. ~/.espressif/tools/activate_idf_v6.1.sh          # ESP-IDF v6.1.0, xtensa-esp-elf GCC 15.2.0
# the CA public key and the device's node id must be generated first (once per PKI):
#   ./ca_tool embed --node client --ca-only        # writes trust/generated/ca_pk.h and client/node_id.h
cd firmware/esp32_l2
idf.py -B build_bench -DSDKCONFIG=sdkconfig_bench \
       -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.profile.pq_bench" set-target esp32
idf.py -B build_bench -DSDKCONFIG=sdkconfig_bench build
```
Other profiles: replace `pq_bench` with `classical`, `pq_kem` or `pq_kem_sig` (and use a different `-B` /
`-DSDKCONFIG` name per profile so the builds do not overwrite each other). wolfSSL sources come from
`~/.cache/pq-crypto-agility-iot/wolfssl-src` (`make deps-wolfssl`). The partition table is the same as
`../esp32`, so flashing does not move or erase the `pq_keys` partition.

## 2. The device needs its keys and certificates first
`idf.py flash` never writes `pq_keys`. A device that offers ML-DSA needs BOTH an Ed25519 and an ML-DSA-65
identity (key + CA-issued certificate) in that partition. Enrol it with the `esp32/` console firmware
(`keygen`, `csr`, then `install-cert classical` and `install-cert pq`, or `enroll`) before flashing
`l2spike`. `selftest` in that console checks both modes. A missing PQ identity shows up as
`no usable ML-DSA-65 identity (enroll this device first)` in the l2spike log.

## 3. The PC / gateway side
Build the gateway with the same PKI the device was enrolled against, then run it on the interface the board
joins (raw frames need root):
```sh
make pki-demo && make gateway rv2_manifest_tool  # or your own PKI via ca_tool
# the risk engine (risk_v2) decides from the device's signed manifest: the highest mode over its stream types
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"device-heartbeat", "time-sync"' rv2/cls.json
sh scripts/rv2_test_manifest.sh rv2 Client-Node-01 bedside-monitor '"patient-vitals-numerics"' rv2/pq.json
sudo PQ_PKI_DIR=pki ./gateway --l2 <interface> --manifest rv2/cls.json --manifest-issuer-pk rv2/issuer.pk   # Classical
sudo PQ_PKI_DIR=pki ./gateway --l2 <interface> --manifest rv2/pq.json  --manifest-issuer-pk rv2/issuer.pk   # PQ
```
`main.c` hard-codes the Wi-Fi network (`KriaAP`, `kria1234`); change it there if yours differs.

## 4. Flash and run
```sh
idf.py -B build_bench -DSDKCONFIG=sdkconfig_bench -p /dev/ttyUSB0 flash monitor
```
(The exact `esptool` line the build prints is also valid: `python -m esptool --chip esp32 -b 460800 ... write-flash
... 0x1000 bootloader.bin 0x8000 partition-table.bin 0x20000 l2_spike.bin`.) Leave the monitor running; the
table prints twice: once after the crypto timings at boot, once after the first handshake.

## 5. Expected output
Boot, before Wi-Fi (`pq_bench` profile only), one line per repetition then the table:
```
I (...) pq_bench: ML-DSA-65 sign (96 B)        run 1/2: <n> ms, rc 0
...
=========================== PQ-IoT on-device results ===========================
operation                     ok/n    min ms    avg ms    max ms    stack B     heap B
X25519 keypair                 5/5 ...
X25519 decapsulate ...   Ed25519 keygen / sign / verify ...
ML-KEM-768 keypair  /  decapsulate      (only if DEVICE_PQ_KEM)
ML-DSA-65 keygen / sign (96 B) / verify (96 B)
-------------------------------------------------------------------------------
full handshake with the PC gateway over L2: OK (rc 0), <n> ms
  free heap before <n> B, after <n> B, lowest during <n> B (peak use <n> B)
  handshake task stack: <n> B still free at its lowest (the main task stack is 16384 B)
free heap now <n> B, lowest since boot <n> B, largest free block <n> B
================================================================================
```
`ok/n` must be `n/n`. Handshake log lines for a full PQ session, in order:
```
l2spike: step 1: GatewayHello sent
l2spike: step 3: ServerHello received (KEM: ML-KEM-768)
l2spike: step 3: signatures: ML-DSA-65
l2spike: step 8: session keys derived
l2spike: step 13: gateway certificate verified against the baked-in CA key
l2spike: step 13c: gateway proved possession of its certificate's key
```
then `sent encrypted record: hello from the ESP32 #0` and, on the PC, `HANDSHAKE COMPLETE` and the decrypted
records. A classical session says `KEM: X25519` and `signatures: Ed25519`.

PC-side reference (x86-64, not the board, for orientation only): ML-DSA-65 sign needs about 9 KB of stack and
22 KB of heap, verify about 9 KB of each, ML-KEM-768 decapsulate about 1.4 KB of stack and 10 KB of heap, and
a full PQ handshake moves about 22 KB through the L2 stream (certificates 5.4 KB each, CertVerify 3.3 KB each,
KeyExchange 2.3 KB each).

## 6. Failure signs, and what to send back
| You see | Likely cause | What to report |
|---|---|---|
| `Task watchdog got triggered. The following tasks/users did not reset the watchdog in time:` naming `IDLE0`, then a reboot | A long CPU-bound call in the main task (priority above idle) starves the idle task; the default timeout is 5 s. Measured: the longest single operation is an ML-DSA sign at 1.1 s (the classical Ed25519 verify is 2.1 s), so a single operation should not trip it; a run of operations without any wait might. The `pq_bench` profile sets 60 s as a measuring aid. | the table (how long sign/verify really take) and the line before the reset |
| `***ERROR*** A stack overflow in task <name> has been detected.` or a Guru Meditation panic right after `step 13b`/during sign | ML-DSA-65 needs about 9 KB of stack on the PC proxy; the main task has 16 KB, but the board build is `-Og` and may use more | the task name, the backtrace, and the `stack B` column |
| an ESP-IDF heap line saying it `failed to allocate` N bytes, then `handshake failed: crypto error (-3)` | heap exhausted: ML-DSA sign needs about 22 KB at once (PC proxy), the ML-KEM key about 4 KB | free heap before, lowest during and the largest free block from the table |
| `handshake failed: gateway proposed a mode this build did not offer (-7)` | the profile does not match what the gateway proposed (for example a classical-only build against a PQ recommendation, or the reverse tampering) | the profile and the gateway's `Risk engine recommends KEM=...` line |
| gateway log `GW_ERR_PEER_KEM_CAP` or `GW_ERR_PEER_SIG_CAP`, device `i/o error or timeout` | PQ was recommended but the device build does not offer it (use `pq_kem_sig`) | the gateway line, it names the capabilities it saw |
| `no usable ML-DSA-65 identity (enroll this device first)` | the PQ key/certificate is not in `pq_keys` (step 2) | the console `selftest` output |
| `gateway certificate REJECTED` | the CA the device was built with is not the one that signed the gateway's certificate | which `ca_pk.h` the image was built with |
| `i/o error or timeout` with the table's handshake row `FAILED` and no gateway error | frames lost on Wi-Fi: the stream retransmits for about 6 s before giving up, and a PQ handshake is about 22 KB | the `frames rx/tx/txfail` line printed after the session |

Send back: the whole serial log from boot, the results table, the profile used, the gateway log, and
`idf.py size` for the image.
