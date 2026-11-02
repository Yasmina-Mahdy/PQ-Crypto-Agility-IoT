# Phase F report: key_wear construct check and operating-point cost tables

Date: 2026-10-24. Costs only; **no operating point is chosen or recommended.** `risk_engine/src` unchanged; shipped configs untouched; no dataset content committed. **V** = measured, **I** = inferred. `risk_logit_fitted_candidate.json` is a **likelihood optimum that does not improve matched-budget detection**; it is not shipped or promoted.

## 1. key_wear construct check

**1a. Do spliced attack packets feed key_wear in the replay? Yes (V).** Trace rows carry `time_s,bytes,pkts,...`; a spliced trace is the donor trace plus the attack packets (gate (c): donor packets and bytes preserved, attack added on top). `tools/risk_replay.c:197` calls `risk_report_tx(sid, r->pkts, r->bytes)` for every row; `src/risk_api.c:753-776` adds those into both `tx_app_*` (rate/size) and `bytes_under_current_key` / `messages_under_current_key`; `score_key_wear` = 100 x max(bytes / 4 GiB, messages / 1,048,576). There is no way in the replay to count a packet for the tx pattern but not for key_wear.

**1b. End-of-session key_wear, spliced vs donor-only (V).** The donor-only value is the donor session's own key_wear at the same window (key_wear is a pure function of the cumulative counters, and the donor trace is the spliced trace minus the attack). Over 205,087 attack-session windows the spliced value is never below the donor value (min difference 0).

| m | sessions | median end-of-session key_wear as constructed | donor-only | mean added (points) | sessions where attack adds > 1 point |
|---|---|---|---|---|---|
| 0.5 | 252 | 0.014 | 0.005 | 0.02 | 0% |
| 0.7 | 252 | 0.018 | 0.005 | 0.02 | 0% |
| 1 | 252 | 0.017 | 0.004 | 0.06 | 1% |
| 1.4 | 252 | 0.026 | 0.005 | 0.04 | 0% |
| 2 | 252 | 0.032 | 0.004 | 0.07 | 1% |
| 2.8 | 252 | 0.043 | 0.005 | 0.15 | 2% |
| 3.5 | 252 | 0.061 | 0.005 | 0.19 | 2% |
| 5 | 252 | 0.067 | 0.005 | 0.15 | 2% |
| 7 | 252 | 0.097 | 0.005 | 0.17 | 2% |
| 10 | 252 | 0.142 | 0.005 | 0.43 | 7% |
| 30 | 252 | 0.387 | 0.005 | 1.25 | 23% |
| 100 | 252 | 1.264 | 0.004 | 3.49 | 57% |
| 300 | 243 | 3.142 | 0.005 | 6.72 | 83% |
| 1000 | 234 | 12.166 | 0.005 | 21.84 | 95% |

All 3501 spliced sessions: attack adds > 1 key_wear point in 19.0%, mean 2.36 points; min(spliced - donor) over 205087 attack-session windows = 0 (never negative). Donor row found for every window.

**1c/1e. Matched-budget detection, as constructed vs key_wear corrected (V).** Corrected = key_wear taken from the donor-only session; every other sub-score unchanged. TB2 equals TB1 under matched false escalation (the boundary only shifts the threshold; verified numerically).
**age-independent (primary), TB1** (prior-weighted session detection [95% session-block bootstrap]; attained benign false-escalation; benign sessions = 5,167 with a post-baseline window)

| model | budget | as constructed: FPR / detection | key_wear corrected (attack packets excluded): FPR / detection |
|---|---|---|---|
| tx-only | 1% | 0.00% / 0.0% [0.0, 0.0] | 0.00% / 0.0% [0.0, 0.0] |
| tx-only | 2% | 0.00% / 0.0% [0.0, 7.6] | 0.00% / 0.0% [0.0, 7.6] |
| tx-only | 5% | 4.12% / 9.3% [8.1, 10.3] | 4.12% / 9.3% [8.1, 10.3] |
| placeholder logit | 1% | 2.38% / 7.5% [6.5, 8.5] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| placeholder logit | 2% | 2.38% / 7.5% [6.5, 10.2] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| placeholder logit | 5% | 4.99% / 64.6% [46.7, 74.9] | 4.99% / 12.8% [9.4, 17.8] |
| linear | 1% | 2.38% / 7.5% [6.5, 8.5] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| linear | 2% | 2.38% / 7.5% [6.5, 10.2] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| linear | 5% | 4.99% / 64.6% [46.7, 74.9] | 4.99% / 12.8% [9.4, 17.8] |
| fitted (rate-only, cross-fit) | 1% | 2.38% / 7.5% [6.5, 8.5] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| fitted (rate-only, cross-fit) | 2% | 2.38% / 7.5% [6.5, 9.2] (unattainable: override floor) | 2.38% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| fitted (rate-only, cross-fit) | 5% | 4.99% / 29.1% [27.3, 37.7] | 4.99% / 14.7% [10.9, 21.4] |

**with age, TB1** (prior-weighted session detection [95% session-block bootstrap]; attained benign false-escalation; benign sessions = 5,167 with a post-baseline window)

| model | budget | as constructed: FPR / detection | key_wear corrected (attack packets excluded): FPR / detection |
|---|---|---|---|
| tx-only | 1% | 0.00% / 0.0% [0.0, 0.0] | 0.00% / 0.0% [0.0, 0.0] |
| tx-only | 2% | 0.00% / 0.0% [0.0, 7.6] | 0.00% / 0.0% [0.0, 7.6] |
| tx-only | 5% | 4.12% / 9.3% [8.1, 10.3] | 4.12% / 9.3% [8.1, 10.3] |
| placeholder logit | 1% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| placeholder logit | 2% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| placeholder logit | 5% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| linear | 1% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| linear | 2% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| linear | 5% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| fitted (rate-only, cross-fit) | 1% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| fitted (rate-only, cross-fit) | 2% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |
| fitted (rate-only, cross-fit) | 5% | 12.68% / 7.5% [6.5, 8.5] (unattainable: override floor) | 12.68% / 7.0% [6.0, 7.9] (unattainable: override floor) |

Paired difference fitted - placeholder, age-independent (points, 95%): 1%: as constructed +0.0 [+0.0, +0.0], corrected +0.0 [+0.0, +0.0]; 2%: as constructed +0.0 [-0.7, +0.0], corrected +0.0 [+0.0, +0.0]; 5%: as constructed -35.6 [-43.4, -18.6], corrected +1.9 [-1.5, +7.7].

Detection by m, placeholder, age-independent, 5% budget (%): as constructed 4 8 8 12 20 27 38 42 54 62 81 97 98 98; corrected 3 8 7 7 12 12 14 12 13 15 15 14 15 12  (m = 0.5, 0.7, 1, 1.4, 2, 2.8, 3.5, 5, 7, 10, 30, 100, 300, 1000).
TB2 vs TB1, placeholder, 5%: as constructed 64.6% vs 64.6%; corrected 12.8% vs 12.8% (identical by construction).

Refit with corrected key_wear in the offset: w_rate = 9.502 (lam 3.2e-05), 95% CI [8.84, 10.28], at lam/10 9.723; still identified.

Bootstrap: 2,000 resamples of whole sessions within donor blocks. A caveat about the Phase E numbers: the first version of Phase E section 10 used a 7,700-session benign denominator; only 5,167 sessions can be scored. Corrected in `PHASE_E_REPORT.md` (see its erratum) and used here.

**First-cause attribution, as constructed vs corrected (V; shipped threshold 25, with age; table re-derivation, not engine replay):**
| run (shipped threshold 25, with age) | variant | detected / spliced sessions | tx override | age override | key_wear override | threshold, tx-led | threshold, key_wear-led | threshold, age-led | not detected if age and key_wear zeroed |
|---|---|---|---|---|---|---|---|---|---|
| logit TB1 | as constructed | 2861 / 3501 | 156 | 0 | 0 | 2705 | 0 | 0 | 2596 |
| logit TB1 | corrected | 2860 / 3501 | 156 | 0 | 0 | 2704 | 0 | 0 | 2595 |
| logit TB2 | as constructed | 2879 / 3501 | 154 | 0 | 0 | 2725 | 0 | 0 | 11 |
| logit TB2 | corrected | 2879 / 3501 | 154 | 0 | 0 | 2725 | 0 | 0 | 11 |
| linear TB1 | as constructed | 255 / 3501 | 209 | 0 | 0 | 46 | 0 | 0 | 45 |
| linear TB1 | corrected | 210 / 3501 | 210 | 0 | 0 | 0 | 0 | 0 | 0 |
| linear TB2 | as constructed | 383 / 3501 | 185 | 0 | 0 | 198 | 0 | 0 | 144 |
| linear TB2 | corrected | 245 / 3501 | 185 | 0 | 0 | 60 | 0 | 0 | 6 |

For the placeholder logit, detections are threshold crossings that the tx term alone would not produce (2,595 of 2,860 at TB1 need age or key_wear; at TB2 the offset lifts a saturated rate clear of the threshold and 11 need them). Zeroing the attack bytes in key_wear removes only 1 detection at the shipped threshold, because the shipped threshold is crossed through the age term (F8); the dependence on attack bytes appears at the *matched-budget* operating points, where the threshold is above that crossing (section 1c: 64.6% -> 12.8%).

**Intercept sweep, as constructed vs corrected (V; shipped threshold 25, TB1):**
| shift | placeholder, age-independent: FPR / detection, as constructed | corrected | placeholder, with age: as constructed | corrected |
|---|---|---|---|---|
| -1.0 | 2.98% / 13.1% [11.8, 14.3] | 2.98% / 8.0% [6.9, 9.0] | 13.61% / 14.0% [12.7, 15.3] | 13.61% / 8.2% [7.1, 9.3] |
| -0.5 | 3.46% / 17.3% [16.1, 18.8] | 3.46% / 8.6% [7.5, 9.7] | 14.61% / 21.2% [19.8, 22.7] | 14.61% / 8.7% [7.6, 9.8] |
| 0.0 | 4.51% / 49.3% [47.9, 50.9] | 4.51% / 9.7% [8.6, 10.8] | 19.04% / 89.1% [88.3, 89.9] | 19.04% / 89.1% [88.3, 89.9] |
| 0.5 | 10.55% / 89.4% [88.6, 90.2] | 10.55% / 89.4% [88.6, 90.2] | 20.09% / 89.6% [88.8, 90.4] | 20.09% / 89.6% [88.8, 90.4] |
| 1.0 | 11.63% / 90.0% [89.2, 90.8] | 11.63% / 90.0% [89.2, 90.8] | 21.85% / 90.4% [89.6, 91.2] | 21.85% / 90.4% [89.6, 91.2] |

**1d. Does key_wear in the replay measure session traffic or attack volume? Attack volume plus benign pair volume, not encrypted session traffic.** In `gateway.c`, `risk_report_tx` is called only (i) at line 1063 after `recv_encrypted_payload` succeeds on the session's own connection, reporting **1 message and 0 bytes**, and (ii) at lines 1085 and 1121 after `send_encrypted_payload`, reporting the payload bytes. `recv_encrypted_payload` reads framed records from `g->conn_fd` and decrypts them (`net_recv_frame` then `deliver_payload`); a failure returns -1 and ends the loop. Flood packets aimed at the device (SYN, ICMP, UDP and TCP floods, port scans, and MQTT connect/publish floods that are not frames of this session) are not records of that AEAD session and would **not** be counted by the real gateway; only in-session records from the authenticated peer would be (I: from reading the code path; not run on Linux). In the replay, key_wear is the cumulative pcap volume of an IPv4 pair, so the as-constructed detection numbers that rely on it overstate what the gateway would see for external floods. Corrected numbers are the better estimate for floods outside the session; as-constructed numbers apply only to a flood sent by the authenticated peer inside the session.

**Verdict.** The placeholder's matched-budget detection (64.6% at 5%) is largely an artifact of attack bytes in key_wear; with them excluded it is 12.8% [9.4, 17.8], and the fitted rate slope is no longer worse (+1.9 points [-1.5, +7.7]). The refit with corrected key_wear gives w_rate = 9.50 (CI [8.84, 10.28], lam/10 value 9.72): identification is unchanged.

## 2. Operating-point cost tables (V; point estimates on this dataset, benign denominator 5,167)

Engine support (read from `risk_config.c` and `risk_decision.c`): `threshold_classical` is a single CRS threshold (CRS > threshold => PQ). **There is one shared `saturation_override_threshold` applied to age, anomaly, tx, key_wear and declaration; `link_health` and `integrity` have their own (default 101 = never). There are no per-channel override thresholds for age, tx or key_wear, so per-channel override sweeps and "age override excluded, rest live" are not supported by the config and were not emulated.** The "age-independent" columns throughout are analysis counterfactuals, not configs. What is supported and shown: the shared threshold 80..100, threshold_classical 15..40, and `w_age` -> 0 (removes the age term, not the override; not tabulated separately because the override dominates the age cost).

**2a. Benign false-escalation floors by override channel** (benign sessions with at least one window at or above the shared threshold S; TB1 and TB2 identical, overrides precede the boundary term; key_wear identical for both variants). Exact binomial 95%: tx at 90: 2.38% [1.98, 2.83]; age at 90: 10.90% [10.06, 11.78]; union with age at 90: 12.68% [11.78, 13.61].
Benign sessions with a post-baseline window: 5,167 of 7,700 (the other 2,533 are < 60 s and cannot be scored). Rates below use 5,167.

| override threshold S | age | tx | key_wear | anomaly / declaration / link_health / integrity | union, age-independent | union, with age |
|---|---|---|---|---|---|---|
| 80 (as constructed) | 735 = 14.22% | 147 = 2.84% | 0 = 0.00% | 0 / 0 / 0 / 0 | 147 = 2.84% | 834 = 16.14% |
| 90 (as constructed) | 563 = 10.90% | 123 = 2.38% | 0 = 0.00% | 0 / 0 / 0 / 0 | 123 = 2.38% | 655 = 12.68% |
| 95 (as constructed) | 446 = 8.63% | 111 = 2.15% | 0 = 0.00% | 0 / 0 / 0 / 0 | 111 = 2.15% | 531 = 10.28% |
| 100 (as constructed) | 43 = 0.83% | 104 = 2.01% | 0 = 0.00% | 0 / 0 / 0 / 0 | 104 = 2.01% | 145 = 2.81% |
| 80 (key_wear corrected) | 735 = 14.22% | 147 = 2.84% | 0 = 0.00% | 0 / 0 / 0 / 0 | 147 = 2.84% | 834 = 16.14% |
| 90 (key_wear corrected) | 563 = 10.90% | 123 = 2.38% | 0 = 0.00% | 0 / 0 / 0 / 0 | 123 = 2.38% | 655 = 12.68% |
| 95 (key_wear corrected) | 446 = 8.63% | 111 = 2.15% | 0 = 0.00% | 0 / 0 / 0 / 0 | 111 = 2.15% | 531 = 10.28% |
| 100 (key_wear corrected) | 43 = 0.83% | 104 = 2.01% | 0 = 0.00% | 0 / 0 / 0 / 0 | 104 = 2.01% | 145 = 2.81% |

Anomaly, declaration, link_health and integrity are zero in every replay window (no producers in these captures), so their floors are 0 by construction, not evidence of safety. (I) The age override at S = 100 fires in 43 sessions, presumably where the float score reaches exactly 100.

**2b-d. Threshold and shared-override sweeps; TB1 vs TB2.** Cells are benign false escalation % / detection % (prior-weighted over m); as constructed `\|` key_wear corrected. `candidate` is the candidate JSON as written (w_tx = 15.756, w0 = -4.6); its high false escalation shows the shipped intercept is not paired with that slope.
**age-independent, TB1, shared override threshold 90**: benign false escalation % / detection % (prior-weighted) at threshold_classical = 15..40; as constructed | corrected

| model | 15 | 20 | 25 | 30 | 35 | 40 |
|---|---|---|---|---|---|---|
| logit | 10.8/90 \| 10.8/90 | 10.4/89 \| 10.4/89 | 4.5/49 \| 4.5/10 | 3.7/22 \| 3.7/9 | 3.5/17 \| 3.5/8 | 3.2/15 \| 3.2/8 |
| linear | 10.2/89 \| 10.2/89 | 2.8/12 \| 2.8/8 | 2.4/9 \| 2.4/7 | 2.4/8 \| 2.4/7 | 2.4/8 \| 2.4/7 | 2.4/8 \| 2.4/7 |
| candidate | 22.1/88 \| 22.1/88 | 20.2/88 \| 20.2/88 | 19.8/89 \| 19.8/89 | 19.5/89 \| 19.5/89 | 19.1/88 \| 19.1/88 | 18.8/89 \| 18.8/89 |

**age-independent, TB2, shared override threshold 90**: benign false escalation % / detection % (prior-weighted) at threshold_classical = 15..40; as constructed | corrected

| model | 15 | 20 | 25 | 30 | 35 | 40 |
|---|---|---|---|---|---|---|
| logit | 11.5/90 \| 11.5/90 | 10.6/89 \| 10.6/89 | 10.4/89 \| 10.4/89 | 4.7/58 \| 4.7/11 | 3.8/23 \| 3.8/9 | 3.6/18 \| 3.6/9 |
| linear | 11.1/90 \| 11.1/90 | 4.1/34 \| 4.1/9 | 3.0/13 \| 3.0/8 | 2.4/10 \| 2.4/7 | 2.4/8 \| 2.4/7 | 2.4/8 \| 2.4/7 |
| candidate | 22.8/88 \| 22.8/88 | 21.9/89 \| 21.9/89 | 20.1/88 \| 20.1/88 | 19.8/89 \| 19.8/89 | 19.5/89 \| 19.5/89 | 19.1/88 \| 19.1/88 |

**with age, TB1, shared override threshold 90**: benign false escalation % / detection % (prior-weighted) at threshold_classical = 15..40; as constructed | corrected

| model | 15 | 20 | 25 | 30 | 35 | 40 |
|---|---|---|---|---|---|---|
| logit | 20.4/90 \| 20.4/90 | 19.4/89 \| 19.4/89 | 19.0/89 \| 19.0/89 | 15.4/41 \| 15.4/18 | 14.6/22 \| 14.6/9 | 14.2/18 \| 14.2/9 |
| linear | 19.0/89 \| 19.0/89 | 13.3/13 \| 13.3/8 | 12.7/9 \| 12.7/7 | 12.7/8 \| 12.7/7 | 12.7/8 \| 12.7/7 | 12.7/8 \| 12.7/7 |
| candidate | 29.4/88 \| 29.4/88 | 28.3/89 \| 28.3/89 | 27.4/89 \| 27.4/89 | 26.9/89 \| 26.9/89 | 26.5/89 \| 26.5/89 | 26.2/88 \| 26.2/88 |

**with age, TB2, shared override threshold 90**: benign false escalation % / detection % (prior-weighted) at threshold_classical = 15..40; as constructed | corrected

| model | 15 | 20 | 25 | 30 | 35 | 40 |
|---|---|---|---|---|---|---|
| logit | 21.4/90 \| 21.4/90 | 20.2/90 \| 20.2/90 | 19.3/89 \| 19.3/89 | 19.1/89 \| 19.1/89 | 15.6/50 \| 15.6/29 | 14.8/23 \| 14.8/9 |
| linear | 20.7/90 \| 20.7/90 | 17.4/83 \| 17.4/78 | 13.4/14 \| 13.4/8 | 12.7/10 \| 12.7/7 | 12.7/8 \| 12.7/7 | 12.7/8 \| 12.7/7 |
| candidate | 29.9/88 \| 29.9/88 | 29.2/89 \| 29.2/89 | 28.1/89 \| 28.1/89 | 27.4/89 \| 27.4/89 | 26.9/89 \| 26.9/89 | 26.6/89 \| 26.6/89 |

**Shared override threshold 80..100 at threshold_classical = 25, TB1, age-independent: benign false escalation % / detection %** (as constructed | corrected)

| model | 80 | 85 | 90 | 95 | 100 |
|---|---|---|---|---|---|
| logit | 4.5/49 \| 4.5/10 | 4.5/49 \| 4.5/10 | 4.5/49 \| 4.5/10 | 4.5/49 \| 4.5/10 | 4.5/49 \| 4.5/10 |
| linear | 2.8/9 \| 2.8/8 | 2.6/9 \| 2.6/7 | 2.4/9 \| 2.4/7 | 2.1/8 \| 2.1/7 | 2.0/8 \| 2.0/6 |
| candidate | 19.8/89 \| 19.8/89 | 19.8/89 \| 19.8/89 | 19.8/89 \| 19.8/89 | 19.8/89 \| 19.8/89 | 19.8/89 \| 19.8/89 |

TB2 price (shipped logit, threshold 25, age-independent): TB1 -> TB2 changes benign false escalation 4.5% -> 10.4% and detection 49.3% -> 89.2% (as constructed); corrected 4.5% -> 10.4% and 9.7% -> 89.2%. The offset +0.2624 is exactly a threshold shift of 25 -> 20.5 on TB1 (linear: x1.3 = 25 -> 19.2), so at matched detection TB2 and TB1 cost the same by construction; the price is the move along the curve.

Reading the table (costs only): the logit cliff sits at a threshold equal to the saturated-flood CRS (24.6 at TB1; 29.8 at TB2); thresholds above it detect only what other terms push over it; thresholds below it escalate every saturated-rate window and benign false escalation rises to about 10% (TB1, thresholds 15 and 20; TB2, 15 to 25). The shared override threshold has no effect on the logit rows because the logit crossing precedes it, and a modest effect on linear.

**2e. F8 margin: saturated-rate flood vs session age, real engine (V).** Flood starts at session age t0 (1 pps / 200 B baseline, then 100x rate, size unchanged); first flood window; thresholds at the shipped 25 (F1 configs). kw-excluded column = closed form with key_wear from pre-flood packets only.
| flood start (session age s) | age score | key_wear (flood counted / excluded) | logit TB1 CRS engine / kw-excluded | TB1 PQ? | logit TB2 CRS engine / kw-excluded | TB2 PQ? | linear TB1 CRS | PQ? | linear TB2 CRS | PQ? |
|---|---|---|---|---|---|---|---|---|---|---|
| 60 | 1.9 | 0.101 / 0.006 | 25.25 / 25.15 | PQ | 30.52 / 30.40 | PQ | 15.12 | classical | 19.66 | classical |
| 120 | 3.5 | 0.107 / 0.011 | 25.72 / 25.61 | PQ | 31.04 / 30.92 | PQ | 15.20 | classical | 19.77 | classical |
| 300 | 8.3 | 0.124 / 0.029 | 27.11 / 27.00 | PQ | 32.59 / 32.47 | PQ | 15.44 | classical | 20.08 | classical |
| 600 | 15.6 | 0.153 / 0.057 | 29.37 / 29.26 | PQ | 35.09 / 34.97 | PQ | 15.82 | classical | 20.56 | classical |
| 1200 | 28.5 | 0.210 / 0.114 | 33.63 / 33.51 | PQ | 39.72 / 39.59 | PQ | 16.48 | classical | 21.42 | classical |
| 1800 | 39.5 | 0.267 / 0.172 | 37.48 / 37.35 | PQ | 43.80 / 43.66 | PQ | 17.04 | classical | 22.16 | classical |
| 3600 | 63.3 | 0.439 / 0.343 | 46.39 / 46.25 | PQ | 52.94 / 52.80 | PQ | 18.28 | classical | 23.76 | classical |
| 7200 | 86.5 | 0.782 / 0.687 | 55.55 / 55.41 | PQ | 61.90 / 61.77 | PQ | 19.52 | classical | 25.38 | PQ |
| 8000 | 89.2 | 0.858 / 0.763 | 56.65 / 56.52 | PQ | 62.95 / 62.82 | PQ | 19.67 | classical | 25.58 | PQ |

Shipped thresholds: logit 25 (config risk_config_logit_f1.json); linear per risk_config_f1.json.

At TB1 the saturated flood (24.60 with age = key_wear = 0) is below 25 by 0.40 points and crosses only through the age term, from a session age of about 80 s (age score about 2.2); the key_wear contribution is not needed (kw-excluded column also crosses). The linear model never escalates a saturated flood at TB1 (CRS 15 to 20) and at TB2 only after about 2 h.

## 3. Contradictions with earlier reports
1. Phase E Part 2 benign rates used a 7,700 denominator (5,167 correct). Floors 1.60% -> 2.38% and 8.51% -> 12.68%; placeholder 5% detection 86.1% -> 64.6%. Fixed in `PHASE_E_REPORT.md`.
2. Phase E's reading that key_wear is a "volume proxy that helps detection" is now explained: it is attack volume counted by the replay and is not what the gateway would count for external floods.

## 4. Reproduce
```
python3 risk_engine/calibration/phase_f_kw.py                    # data/_analysis/c/kw_corr.npy
PHASE_E_VARIANT=corr python3 risk_engine/calibration/phase_e_rate.py main; ... boot within 2000
PHASE_E_VARIANT=corr python3 risk_engine/calibration/phase_e_eval.py crossfit; ... run 2000; ... sweep 1000
python3 risk_engine/calibration/phase_f_op.py; PHASE_E_VARIANT=corr python3 risk_engine/calibration/phase_f_op.py
python3 risk_engine/calibration/phase_f_f8.py; python3 risk_engine/calibration/phase_f_tables.py
```
