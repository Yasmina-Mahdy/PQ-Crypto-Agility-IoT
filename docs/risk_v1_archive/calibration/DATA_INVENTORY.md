# CICIoMT2024 data inventory (for ERS logit calibration)

Date: 2026-10-24. Analysis only: nothing was trained, `risk_engine/` sources, `gateway.c`,
`session-management/` and every config are untouched, no traffic was sent anywhere.
Contains statistics and a file map only; no packets or rows. Raw outputs live in
`data/_analysis/` (gitignored). Scripts: `risk_engine/calibration/inventory/`.
File map: `risk_engine/calibration/inventory/file_map.csv` (250 files).

**V** = measured by me on the data. **I** = inferred (reasoning or heuristic), says why.

## 1. Inventory

| Item | Value | |
|---|---|---|
| Total size in `data/` | 69 GB (disk: 3.0 GiB free of 460 GiB after installing wireshark) | V |
| Files | 128 pcap, 114 csv, 4 pdf (READMEs), 4 zip | V |
| zips | exact duplicates of the extracted files (all 160 members match by name+size); ~0.95 GB removable | V |
| Wi-Fi/MQTT pcaps | 114, linktype Ethernet (1), 2 files snaplen 65535, rest 262144 | V |
| Bluetooth pcaps | 14, linktype 201 = `bluetooth-h4-linux` (HCI H4) | V |
| CSVs | 114, Wi-Fi/MQTT only, 45 feature columns, identical header in all | V |
| Time zone of capinfos times | local (+03); only differences matter | V |

| Folder | pcaps | csvs | Split / label encoding |
|---|---|---|---|
| `WiFI_and_MQTT/attacks/pcap/{train,test}` | 51 train + 21 test = 72 | 114 − 42 = 72 (`attacks/csv/`) | Split = folder. Label = **file name only** (`<Class>[<n>]_{train,test}`). Numbered chunks (`ICMP1..8`) are consecutive time slices of one class |
| `WiFI_and_MQTT/profiling/PCAP/` | 42 (Power 7, Idle 1, Active 1, Broker 1, Interactions 32) | 42 (`profiling/CSV/`) | Scenario = folder, device and LAN/WAN/interaction = file name. No attacker, all benign. No split |
| `Bluetooth/attacks/pcap/{train,test}` | 4 (Benign/DoS × train/test) | none | Label = file name. README: "pcap files were merged, then divided into train and test" |
| `Bluetooth/profiling/pcap/` | 10 (one `_Power` per device) | none | Benign power-on captures |

Wi-Fi attack classes (19, V): ARP_Spoofing; MQTT-DDoS-Connect_Flood, MQTT-DDoS-Publish_Flood,
MQTT-DoS-Connect_Flood, MQTT-DoS-Publish_Flood, MQTT-Malformed_Data; Recon-OS_Scan,
Ping_Sweep, Port_Scan, VulScan; TCP_IP-DDoS-{ICMP,SYN,TCP,UDP}, TCP_IP-DoS-{ICMP,SYN,TCP,UDP}; plus Benign.
Files per class (train/test): ICMP 8/2, DDoS-SYN 4/1, DDoS-TCP 4/1, DDoS-UDP 8/2, DoS-* 4/1, all others 1/1.

**File-map uncertainty (V):** only one flag. `M1T_Camera_LAN_PRECORDING` (pcap and csv): the
README lists `RECORDING`; I treat it as a typo of RECORDING (I). Everything else classifies
unambiguously from path + name. 114/114 CSVs pair to a pcap by name.

## 2. Per-file capture facts (capinfos, all 128 files, V)

| Group | Files | Packets | Duration | Avg pps (whole capture) | Strict time order |
|---|---|---|---|---|---|
| Wi-Fi flood classes (DoS/DDoS × ICMP/SYN/TCP/UDP, MQTT floods) | 58 | 0.3–21 M each | 2 min–21 h (see merges) | 0.1–4 M | **No**, 0.0–0.8% of packets step backwards by < 1 ms |
| Recon / ARP / Malformed | 12 | 1.8 k–840 k | 0.5–43 min (ARP train 103 min) | 4 k–116 k | mostly no (sub-ms) |
| Benign train / test | 2 | 1.94 M / 0.38 M | 22.1 h / 3.95 h | 4.6 k / 6.5 k (capinfos); 20 pps median in 10 s windows | no (Benign_train: one 12.8 s backwards jump) |
| Profiling Power | 7 | 352–2651 | 19–35 min | 28–794 | yes |
| Profiling Interactions | 32 | 91–40 k | 2–19 min | 40–98 k | yes |
| Profiling Idle / Active / Broker | 3 | 0.33 M / 1.04 M / 1.98 M | capture span 37 h / 435 h / 435 h | 514 / 248 / 101 | no (sub-ms) |
| Bluetooth attacks | 4 | 65 k–998 k | spans 0.6 h–333 h | see §7 | no (DoS_train, 1 step) |
| Bluetooth Power | 10 | 1.2 k–2.9 k | 5–7 min | 61–184 | yes |

capinfos "average pps" is `packets / (last − first)`; for merged files it is meaningless
(see below), and `Data byte rate`/pps columns in capinfos' CSV are not comparable across
files. I use per-10 s windows instead.

**Merged captures (V).** Several pcaps are concatenations of separate captures:
`TCP_IP-DDoS-ICMP2_test` has one 21.05 h gap, `TCP_IP-DoS-UDP2_train` one 18.9 h gap,
`TCP_IP-DoS-UDP_test` a 1.45 h gap, `Idle` an 11 h gap, `Active`/`ActiveBroker` eight gaps up
to 142.7 h, `Benign_*` BT files up to 120–188 h. All Wi-Fi attack files otherwise have only a
handful of gaps > 60 s (0–4 per file, largest mostly < 20 min). Any timeline must be built
from per-second counts, never from `last − first`.

**Train and test are consecutive time slices of one capture (V).** For all 19 Wi-Fi classes the
test file starts exactly where the last train chunk ends (≤ 1 s). Dataset README says the
same for the CSVs.

## 3. Identity: who is a device, who attacks (Ethernet files)

Packets carry Ethernet + IPv4 (Wi-Fi traffic bridged to wired capture, so the capture sees
every host on the segment, not one device's link). Roles below come from traffic patterns, not
from any ground-truth file (**I**; the dataset ships none).

| Role | How it shows up | Evidence (V) |
|---|---|---|
| Simulated MQTT devices | `10.0.0.{2,3,7,8,9,12,14,…}` talk TCP/1883 to **one** broker `10.0.0.254`; steady, low rate, last the whole capture | In `Benign_test` 3 pairs hold 15.3% of packets each, duration 14190 s (whole file); in `ActiveBroker` 21 pairs span all 435 h |
| Real IoT devices | `192.168.137.0/24` (hotspot subnet), mostly TLS 443, UDP, MQTT 1883/8883 to cloud | Profiling files: per-device MACs, dozens of public peers per device |
| Attack victim / MQTT target | `192.168.137.250`, port 1883 | Receives 99.6% of packets in `MQTT-DoS-Publish_Flood_test`; 91.8% in `Recon-Port_Scan_test` |
| Single attacker | `192.168.137.48` | `.48 ↔ .250` is the dominant pair in every DoS / Recon / Publish flood file I checked |
| DDoS attackers | several hosts: `.156 .180 .212 .48 (+ .37 .235 in ICMP)` | Each of 4–5 attacker IPs carries 5–15% of packets to one target |
| Gateway / DHCP / DNS | `192.168.137.1`, `255.255.255.255`, `8.8.8.8` | Small shares |

* **Attribution is reliable at IP-pair level (V/I).** Inside any file, the unordered IPv4 pair
  gives a stable key with 20–356 pairs per file (Active.pcap: 356). MAC is stable per host but
  hosts behind the bridge can share the egress MAC; IP is better. Spoofed-source floods
  (ICMP/SYN/UDP) inflate the pair count (`distinct src_ip` is 40–54 in all flood files I
  checked, so spoofing is **not** significant here, V).
* **What the dataset does not give you:** no host table, no attacker list, no per-packet label.
  The label is per file. Mapping a file to "attack pair vs. background pair" needs the role
  heuristic above.
* **Attack pcaps contain concurrent benign device traffic (V).** In every flood file the
  `10.0.0.x ↔ 10.0.0.254` MQTT pairs keep running for the whole capture (≈0.1% of packets,
  ~2–5 pps each). They are real benign negatives that share the attack's capture, which a
  per-pair labelling can use.

## 4. Protocol mix and TCP-analysis feasibility (tshark 4.6.9, first 300 k packets per file, V)

| Class (test file) | TCP | UDP | ICMP | `tcp.analysis.retransmission` | `lost_segment` | `ack_rtt` samples |
|---|---|---|---|---|---|---|
| Benign_test | 91.6% | 6.5% | 0 | 2596 (0.9%) | 1336 | 114,727 |
| MQTT-DoS-Publish_Flood | 100% | 0 | 0 | 82 | 310 | 136,736 |
| MQTT-DoS-Connect_Flood | 99.9% | 0.1% | 0 | 31,571 (10.5%) | 6 | 138,058 |
| MQTT-DDoS-Publish_Flood | 99.9% | 0 | 0 | 150,222 (50%) | 7 | 4,034 |
| MQTT-DDoS-Connect_Flood | 100% | 0 | 0 | 16,647 (5.5%) | 4 | 10,551 |
| TCP_IP-DDoS-SYN / DoS-SYN | 100% | 0 | 0 | 40 / 209 | 1 / 1 | 97,585 / 363 |
| TCP_IP-DDoS-TCP / DoS-TCP | 100% | 0 | 0 | 4 / 37 | **18,877 / 77,898** (artefact: flood skips sequence numbers) | 59 / 806 |
| TCP_IP-*-UDP, *-ICMP (4 files×2) | < 1% | 99–100% | 0–100% | < 400 | < 20 | < 600 |
| Recon-* (4) | 29–98% (Ping_Sweep is 29%) | 1–6% | ≤ 2% | 5–423 | 1–43 | 259–2857 |
| ARP_Spoofing | 29.8% | 69.0% | 0 | 245 | 3 | 2,377 |
| Profiling Active / Idle | 73% / 60% | 23% / 34% | 1% / 2% | 67,052 (22%) / 31,493 (10.5%) | 808 / 239 | 45.8 k / 59.8 k |
| Profiling Broker (MQTT only) | 97% | 0.4% | 0 | **0** | 60 | 146,004 (mean RTT 2 ms) |
| Profiling Interactions (Owltron WATCH) | 6% | 94% | 0.3% | 469 | 9 | 389 |

* tshark does produce retransmission, lost_segment, duplicate_ack and ack_rtt on this data (V).
  This is *passive-capture* analysis seen from the bridge, not the endpoint's `TCP_INFO`:
  retransmission counts are plausible for benign (0.9% of packets in Benign_test), but `lost_segment`
  is dominated by flood artefacts and by capture drops, so loss as defined by `tcpi_lost` is
  **not** observable (I). RTT is the passive ack_rtt (sniffer-to-ack), not the sender's SRTT.
  `rttvar` is not provided; it would have to be derived from ack_rtt samples (I).
* Fraction of flows that are TCP vs UDP vs ICMP: TCP is the majority only for benign MQTT, MQTT
  floods, SYN/TCP floods and Recon; UDP/ICMP floods and the camera-streaming profiling files
  are UDP/ICMP with almost no TCP-analysis signal (V, table above).

## 5. Time structure of attack files (where the attack starts)

Whole-capture 10 s-window pps, `Benign_{train,test}`: p50 20, p90 29, p99 82 (V). Attack onset =
first 10 s window above 410 pps (5 × benign p99). Wi-Fi attack files (train+test, 70 files, V):

| Onset | Files | Remarks |
|---|---|---|
| 0 s (flood from first window) | 49 | Almost always a partial first window, then the flood plateau |
| 10–59 s | 9 | e.g. DoS-Publish_Flood_train 10 s, DDoS-SYN4_train 30 s, DoS-SYN4_train 40 s |
| 60–299 s | 3 | MQTT-DDoS-Publish_train 60 s, DDoS-TCP3_train 200 s, Recon-VulScan_train 250 s |
| ≥ 300 s | 2 | Recon-OS_Scan_train 390 s, Recon-Port_Scan_train 1440 s |
| none (never above threshold) | 7 | ARP_Spoofing (both), MQTT-Malformed (both), Ping_Sweep (both), Recon-VulScan_test |

So **most flood files start attacking at t = 0** (the pre-onset benign part is ≤ a few
thousand packets in the 14 files that have one). A flood file is therefore not a
"benign then attack" session, and the benign part of a flood file carried by the *same pair*
is essentially empty. The benign background that does exist in the same files is on different
IP pairs (§3). A late onset can be wrongly missed in `none` files: those are low-rate attacks
whose rate is inside the benign range, so threshold-based onset is undefined for them (I).

Per-class whole-capture 10 s-window statistics (train+test pooled, V):

| Class | pps p10 | p50 | p90 | bytes/pkt p50 |
|---|---|---|---|---|
| Benign (Wi-Fi) | 17 | 20 | 29 | 94 |
| Recon-VulScan | 5 | 12 | 123 | 141 |
| ARP_Spoofing | 18 | 45 | 185 | 236 |
| Recon-Ping_Sweep | 8 | 78 | 96 | 71 |
| MQTT-Malformed_Data | 26 | 124 | 172 | 640 |
| Recon-OS_Scan | 25 | 127 | 439 | 71 |
| Recon-Port_Scan | 17 | 155 | 1,744 | 83 |
| MQTT-DoS-Connect_Flood | 1,031 | 1,437 | 5,226 | 71 |
| TCP_IP-DoS-ICMP | 18 | 1,505 | 25,733 | 69 |
| MQTT-DDoS-Publish_Flood | 26 | 5,819 | 8,361 | 541 |
| MQTT-DoS-Publish_Flood | 6,807 | 7,834 | 10,045 | 256 |
| TCP_IP-DoS-{UDP,TCP,SYN} | 17–181 | 9–16 k | 24 k | 64–65 |
| TCP_IP-DDoS-{SYN,TCP,ICMP,UDP} | 23–128 | 24–52 k | 52–66 k | 61–62 |
| MQTT-DDoS-Connect_Flood | 27,548 | 33,489 | 34,754 | 69 |

These are whole-capture figures (all hosts in the capture). Per-pair figures for the attack
pair would be ≥ the whole-file figure (the pair holds 90–99% of packets in the single-pair floods).

## 6. Session shape vs. the engine's 60 s window / 10 s cycle

"Session" = unordered IPv4 pair; top 300 pairs by packets per file; pairs with ≥ 2 packets (V,
approximate because a pair is not a TCP flow and I keep only the top 300 per file).

| Source | Pairs | Last ≥ 60 s | Last ≥ 300 s | Pairs ≥ 60 s with only **1** non-empty 10 s window in their first 60 s | with ≥ 6 |
|---|---|---|---|---|---|
| Benign (attacks/ train+test) | 480 | 76% | 293 | 162 (44% of those ≥ 60 s) | 44 (12%) |
| Profiling Active | 300 | 90% | 248 | 66 (24%) | 47 (17%) |
| Profiling Idle | 71 | 92% | 64 | 22 (34%) | 7 (11%) |
| Profiling Broker | 21 | 100% | 21 | 4 (19%) | 8 (38%) |
| Profiling Interactions | 291 | 60% | 75 | 10 (6%) | 81 (46%) |
| Profiling Power | 56 | 86% | 44 | 21 (44%) | 6 (12%) |

Share of a pair's non-empty 10 s windows holding ≥ 20 packets (`anomaly_min_packet_sample`):
median 0.00–0.06 for every benign source (V). Intra-pair gaps (benign): 62% < 1 ms
(bursts), 12% 1–10 s, 3% 10–60 s, 0.5% > 60 s.

* A one-sample baseline (the §4.5d "burst/sparse" case) **does occur** and is common:
  24–44% of benign pairs lasting ≥ 60 s (Benign, Active, Idle, Power; 19% Broker, 6%
  Interactions) deliver traffic in only one 10 s window during their first minute (V, under the
  approximations above).
* Almost every benign per-pair 10 s window has < 20 packets, so with `anomaly_min_packet_sample
  = 20` the TCP-style anomaly channel would be held at 0 for nearly all benign windows and
  would only wake up under flood (V for the share; the consequence is I).

## 7. CSVs and Bluetooth

**CSVs (V).** 114 files, 45 columns (`Header_Length, Protocol Type, Duration, Rate, Srate,
Drate, flag numbers/counts, protocol booleans, Tot sum, Min, Max, AVG, Std, Tot size, IAT,
Number, Magnitue, Radius, Covariance, Variance, Weight`). **No label column, no IP/port/MAC,
no packet/flow id.** Class comes from the filename. Rows: train 7,160,831 (Benign 2.7%),
test 1,614,182 (Benign 2.3%).

*What a row is*: pcap packets per CSV row = **10.0** for Benign, ARP, Recon, MQTT-Malformed
and profiling (9.1–10.7); **≈100** for every DoS/DDoS/MQTT-flood file (99.7–100.0). So the
"10-packet window" assumption holds for benign/low-rate files but **not for floods**,
where a row spans ~100 packets (V; the cause, sub-sampling during extraction, is I).

*Joining to pcap time*: `IAT` is not an inter-arrival time. In half the rows of the
benign/scan files `IAT × 10` falls inside the pcap's own capture interval, in flood files
`IAT × 20` does for 99.8% of rows, consistently with `IAT ≈ epoch / 10` or `/ 20` for the
first packet of a window (V for the ranges, I for the formula). Rows are not monotone in
time, Benign_train even has a negative IAT. **Conclusion: CSVs cannot be joined to pcap time
reliably, and their features are not the engine's inputs anyway** (V/I). Use pcaps.

**Bluetooth (V).** Linktype `bluetooth-h4-linux`: HCI H4 frames (HCI events, HCI commands,
ACL data → L2CAP → ATT). No Ethernet, no IP, no TCP/UDP, no ports. In the DoS test file
125,731 ACL packets, 125,607 of them ATT opcode 0x52 (Write Command) on connection handle 0x10,
benign test has ATT notifications 0x1b on many handles. A "device" is a connection handle
(only meaningful per file; handles are reused), not an address. There is no retransmit/loss/RTT
counter, no seq/ack. `tcp.analysis.*` counts are 0 in every Bluetooth file. Usable signals: packet
count and size per connection handle per 10 s (rate/size, as in tx_pattern).

**Verdict: not usable for the anomaly / link channels; marginal for tx_pattern.**
Reasons: (1) no TCP-style link statistics, (2) benign-train and DoS-train are *merged* captures
spanning 215 h / 333 h with multi-day gaps (V), so they are not sessions, (3) DoS = one
attack type (ATT write flood), classes differ by file only, (4) profiling has no attack. If
used at all: tx_pattern only, one attack type, treat as a side experiment.

## 8. Class balance (Wi-Fi, packets and 10 s windows; V)

| Split | Class group | Files | Packets | 10 s windows (non-empty) |
|---|---|---|---|---|
| train | Benign | 1 | 1.94 M | 7,940 |
| train | DDoS (ICMP, SYN, TCP, UDP) | 24 | 478 M | 1,451 |
| train | DoS (ICMP, SYN, TCP, UDP) | 16 | 180 M | 1,639 |
| train | MQTT (4 flood + Malformed) | 5 | 25.8 M | 249 |
| train | Recon (4) | 4 | 1.04 M | 251 |
| train | ARP_Spoofing | 1 | 0.16 M | 198 |
| test | Benign | 1 | 0.38 M | 1,422 |
| test | DDoS | 6 | 107 M | 450 |
| test | DoS | 4 | 41.6 M | 314 |
| test | MQTT | 5 | 6.2 M | 91 |
| test | Recon | 4 | 0.28 M | 83 |
| test | ARP_Spoofing | 1 | 0.02 M | 24 |
| profiling | Active / Broker / Idle | 3 | 3.35 M | 10,374 / 10,379 / 9,361 |
| profiling | Interactions / Power | 32 / 7 | 0.55 M / 6.4 k | 829 / 390 |

By packets the attack folders are ≈ 99.7% attack (≈ 840 M attack vs 2.3 M benign packets); by
non-empty 10 s windows (what the engine scores) benign is 9,362 against 4,750 attack windows
(train 3,788 + test 962), i.e. **66% benign / 34% attack** at window level (V, from the
table); profiling adds 31,333 further benign windows.
Window counts are whole-capture, not per-session, and the benign windows are the
whole-LAN background, not one device. Bluetooth: Benign train 1,023 / test 165, DoS train 551 / test 175 non-empty 10 s windows.

## 9. Anything that contradicts the brief

1. "~10-packet CSV windows": true for benign/Recon/ARP/Malformed (10.0), **false for floods (~100)**.
2. Attack pcaps are **not** benign-then-attack: 49 of 70 start at full rate in the first 10 s window.
   They do contain concurrent benign MQTT-device traffic on separate pairs.
3. Train/test are **time-contiguous slices of the same capture, same hosts** (see §10 Q4), not independent captures.
4. CSV has **no label column** and is not joinable to pcap time.
5. Bluetooth is HCI/ATT, not IP-based; its DoS and benign files are merged multi-day captures.
6. tshark `lost_segment` is not `tcpi_lost`: flood TCP files report 19–78 k "lost" segments from
   sequence-number gaps in crafted floods; benign MQTT broker capture reports 0 retransmissions.

## 10. Feasibility answers

1. **Attribution to (device, peer).** Yes at IPv4-pair level (§3): 20–356 stable pairs per file;
   simulated devices `10.0.0.x ↔ 10.0.0.254`, real devices `192.168.137.x ↔ cloud/app`, attack
   `attacker ↔ .250`. Not per TCP flow, not per MAC. No ground-truth role table exists, roles
   are inferred (I). Background pairs inside attack files are benign by construction (I).
2. **Channels.** Feedable: `tx_pattern` (rate, size per pair, V). Partially: TCP-style anomaly,
   only for TCP pairs via passive tshark analysis (retransmit, ack_rtt; `rttvar` derivable; `loss`
   only as unreliable `lost_segment`), nothing for UDP/ICMP pairs. `declaration_mismatch`:
   direction/rate/size are measurable, but a declared envelope per session type does not
   exist in the data (would be synthetic). Not feedable: `link_health` (needs `LinkStats` from
   a transport; no 802.11/radiotap, Ethernet only), `integrity` (no AEAD/seq/peer-lock events
   in any file), `key_wear` and `age` (derivable from counts/time but are policy functions,
   not signal), `dss` (no session types). Bluetooth: none except tx_pattern (§7).
3. **Attacks from t = 0?** Mostly yes: 49 of 70 Wi-Fi attack files exceed the threshold in the
   first 10 s window, 9 more within 60 s, 5 later (Recon, DDoS-TCP3, DDoS-Publish-train), 7 never
   (low-rate classes). A benign prefix must be spliced for most files. Benign material
   is plentiful: 366 benign pairs ≥ 60 s in Benign files, ~600 more in profiling, with the
   simulated devices running steady 14,190 s sessions (V). The splice partner (benign pair)
   is a different device than the attack victim (I).
4. **Leakage-free split.** The dataset's own split is **not** device- or capture-disjoint:
   train/test are contiguous slices of the same capture (19/19 classes, V) and 83% (mean) of
   each class' test top-10 source IPs also appear in train (31 of 35 test IPs overall, V).
   Attacker and victim hosts are shared by all classes. A defensible alternative is grouped
   splitting by capture file / time block (e.g. hold out whole numbered chunks such as
   `ICMP7–8`, and hold out whole profiling devices), and keeping identity (IP/MAC) out of the features (I).
5. **Detectable by rate/size/anomaly alone (V, whole-capture numbers).** Floods: yes
   (DoS 1.4–16 k pps, DDoS 24–52 k pps, MQTT floods 1.4–33 k pps vs 20 pps benign; 61–71 B/pkt vs
   94 B benign, Publish floods 256–541 B). Marginal: Recon-Port_Scan (p50 155, p90 1.7 k pps),
   OS_Scan (127 pps), MQTT-Malformed (124 pps but 640 B/pkt, so size helps), Ping_Sweep (78 pps, 4
   windows). Not detectable: Recon-VulScan (p50 12 pps, below benign), ARP_Spoofing (45 pps, and
   the elevated rate comes from an unrelated UDP stream, not the spoofing itself; ARP frames are
   ~1% of the file).
6. **Cost of full conversion to `risk_replay` traces.** Measured: capinfos over all 69 GB 23 s;
   my streaming scanner ≈ 1 M packets/s/core, whole dataset (~1.2 G packets) 4 min 15 s on 6
   cores with flow tracking capped at 2 M packets per file (V); RSS ~1 GB per worker on large
   files. tshark was ~9 M packets in 107 s for the 300 k-packet samples, so full tshark TCP
   analysis would be ~1–2 h on 6 cores (I). Output is a few MB, no extraction needed (do not
   unzip anything; delete the 4 duplicate zips if disk is needed, 0.95 GB). Recommended subset
   if conversion is slow: Benign train+test, profiling Active/Broker/Idle/Interactions/Power,
   one train chunk plus the test file for each of the 19 classes, TCP analysis only on
   the first 5 min of each file.

## 11. What I could not check

* No ground-truth host/role file: roles in §3 are inferred from traffic.
* tcp.analysis counts are from the first 300 k packets per file, not the whole file (floods
  start at full rate, so they are representative for floods; for benign files they cover the first
  ~1/6 to 1/2 of the capture).
* Flow/pair statistics for files > 2 M packets cover the first 2 M packets only (timeline
  statistics cover the whole file); top 300 pairs per file only.
* `rttvar`, true endpoint loss and sender retransmits are not observable passively (I).
* Did not parse 802.11 or BLE link-layer details: none present (Ethernet / HCI only).
