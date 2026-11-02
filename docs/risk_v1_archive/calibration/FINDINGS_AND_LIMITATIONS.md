# Findings and limitations: risk-score calibration from passive captures

Date 2026-10-24. Detail and provenance: `PHASE_E_REPORT.md`, `PHASE_F_REPORT.md`, `PREREGISTRATION.md` (amendments 1 and 2). V = measured on this dataset, I = inferred. All rates are on benign sessions with a post-baseline window (n = 5,167); intervals are 95% (Clopper-Pearson for rates, session-block bootstrap for detection and fits).

## Supported findings

| # | Finding | Number | Status |
|---|---|---|---|
| 1 | tx-only separation band: attacks from m of about 2.8 up sit at tx = 60, between benign p99 (50.7) and p99.9 (100) | window TPR above p99: 58% (m 2.8), 86% (m 5), >= 93% (m >= 7); session cut at 50.7 costs 10.5% benign false escalation for 89.5% detection | V |
| 2 | The informative step is the saturated rate deviation, not the mid-range | rate_dev >= 95 in 65.8% of positives vs 0.31% of benign; only 6.3% of prior-weighted positives lie in (5, 95) | V |
| 3 | w_rate (rate component, offset at shipped other weights) is identified | 9.45, CI [8.77, 10.25] (shipped 3.48); lam/10 change 2.3%; LOFO 8.56 to 9.79; with key_wear corrected 9.50 [8.84, 10.28] | V |
| 4 | ...but it does not improve matched-budget detection | fitted minus placeholder at 5% benign: -35.6 points [-43.4, -18.6] as constructed; +1.9 [-1.5, +7.7] key_wear corrected | V |
| 5 | w_rate depends on the placeholder weights of the other channels | -13% (age, key_wear removed) / +21% (doubled); priors 9.05 to 10.73, all identified | V |
| 6 | Override-driven false-escalation floors (shared threshold 90) | tx 2.38% [1.98, 2.83]; age 10.90% [10.06, 11.78]; union with age 12.68% [11.78, 13.61]; key_wear and others 0 | V |
| 7 | F6: age saturates (score >= 90) at 8,290 s; long benign sessions then escalate by override | 563 of 5,167 benign sessions | V |
| 8 | F7: size deviation is one-sided; it is zero for most attack windows | 85.0% of fit-positive positive windows (25,316 / 29,785); baseline size approximated (I) | V/I |
| 9 | F8: a saturated-rate flood at TB1 sits 0.40 CRS points under the threshold (24.60 vs 25) and crosses only through the age term, from about 80 s of session age | engine runs, PHASE_F section 2e | V |
| 10 | At matched budgets the placeholder's detection is carried by attack bytes counted in key_wear | placeholder at 5% benign: 64.6% [46.7, 74.9] as constructed, 12.8% [9.4, 17.8] with attack packets excluded | V |
| 11 | 1% and 2% benign budgets cannot be met with the shipped overrides; with the age override live, not even 5% | floors 2.38% / 12.68% above | V |
| 12 | Scaled-byte thinning does not change session-level decisions | 0 of 187 sessions differ; 1 to 15 of 11,208 windows | V |

## What the data cannot support
Boundary (TB1 vs TB2) effect (TB2 is a threshold shift; no benign traffic crosses TB2 here). Size slope (size_dev is 0 for most attacks). Weights of anomaly, link_health, integrity, key_wear, age and DSS (no producers or no independent labels; they are zero in every replay window or confounded). Attack prevalence. Quiet-adversary detection (below m of about 2 the positives overlap benign, AUC 0.62 to 0.83). ARP and other L2 attacks (the IPv4-pair session model cannot represent them; no claim).

## Threats to validity
* Proxy label: a window is positive if the dataset labelled an attack packet in it; not an operator-confirmed compromise.
* Synthetic splice: attack packets are superposed on benign donor sessions at multiples m of a donor-rate; real attacks do not arrive on top of a matching benign session.
* Thinning approximation: per-second byte scaling; validated on a 5% subsample (no decision changes), but size results carry error (I).
* Attacker roles are inferred from traffic, not ground truth. Lab traffic, not ESP32 hardware; one dataset; passive capture only (no gateway-side counters, no TLS/AEAD view).
* **key_wear construct:** the replay counts attack packets in key_wear (pcap pair volume). The real gateway counts only in-session AEAD records (rx as 1 message and 0 bytes; tx payload bytes), so external floods would not raise key_wear (I, read from `gateway.c`, not run on Linux). Any as-constructed detection that relies on key_wear is an overestimate for external floods.
* Benign denominator: 2,533 of 7,700 benign entries have no post-baseline window and were excluded (an earlier Phase E table had included them; corrected).

## Policy decisions the team must own (costs, no recommendation)

| Decision | Cost shown by the data |
|---|---|
| Age override (F6) | Alone gives 10.90% benign false escalation at S = 90 (0.83% at S = 100, a float-saturation edge); union with age 12.68% vs 2.38% without. The config has one shared override threshold, so age cannot be excluded alone. |
| TB2 offset price | +0.2624 logit = threshold 25 -> 20.5 on TB1: benign false escalation 4.5% -> 10.4%, detection 49.3% -> 89.2% (as constructed) or 9.7% -> 89.2% (key_wear corrected). Same cost as lowering the TB1 threshold; at matched detection the two boundaries cost the same. |
| key_wear as evidence | With attack bytes counted it lifts 5% budget detection from 12.8% to 64.6%; the gateway would not count external flood bytes. Treating it as evidence of attack volume needs a different counter. |
| Threshold and override operating point | PHASE_F section 2b-d: for the logit the detection cliff is at the saturated-flood CRS; thresholds below it cost about 10% benign false escalation; the candidate fit with the shipped intercept costs about 20%. |

## Recommended next work
* Add producers for the integrity (and link_health) channels so their weights can be tested; today they are zero in every window.
* Capture real ESP32 sessions (benign and induced attacks) and run the Linux replay to fill the "verified on Linux" column and test the key_wear and rate findings off the lab splice.
* Add per-channel override thresholds to the engine (the config offers one shared threshold for age, tx and key_wear) so the age override can be decided separately from the tx override.
