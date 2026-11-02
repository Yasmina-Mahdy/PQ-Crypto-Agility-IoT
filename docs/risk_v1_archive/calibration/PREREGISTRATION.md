# Pre-registration for Phases C-D (labelled sessions, folds, separability gate)

Written and committed before any labelled data is built. Decisions only; no results. Anything not
listed here that turns out to matter is reported as a deviation in `PHASE_CD_REPORT.md`, not silently fixed.

Fixed upstream decisions (from the Phase A/B review): fit target = logit model; one shared set of slopes,
boundary stays a fixed log-odds offset; `learning_stddev_floor_frac = 0.05` for everything from here on;
primary splice = superposition. `risk_engine/src` is unchanged by this work. No weight is tuned or fitted in C-D.

## a. Label

* Window label `y = 1` iff the session's 10 s window, at or after the attack onset, contains at least one
  attack packet (a packet taken from the donor attack pair). Windows before onset are `y = 0`. After the attack
  ends, windows are `y = 0` again. Session label = any `y = 1` window.
* This is a proxy for **active intrusion presence on the link**, not a confidentiality-loss or
  key-compromise label. The model is therefore calibrated to "traffic looks like an attack", and results must
  not be read as a probability of data loss.

## b. Classes

* **Fit-positive set** (classes whose own measured pps / packet size differ from benign): TCP_IP-DoS-{ICMP,SYN,TCP,UDP},
  TCP_IP-DDoS-{ICMP,SYN,TCP,UDP}, MQTT-DoS-{Connect_Flood,Publish_Flood}, MQTT-DDoS-{Connect_Flood,Publish_Flood},
  Recon-Port_Scan, Recon-OS_Scan, MQTT-Malformed_Data.
* **Held out of the fit-positive set, reported in every evaluation as expected misses:** ARP_Spoofing,
  Recon-VulScan, Recon-Ping_Sweep (their rate and size sit inside the benign range in the inventory).
* Bias: restricting positives to classes that differ from benign makes any detection rate optimistic for the
  full attack set; the held-out classes are reported separately so the optimism is visible.

## c. Intensity prior

* Attacker rate multiplier `m = attack_pps / benign_pair_baseline_pps`, where the benign baseline pps is the
  mean packet rate of the donor pair over its first 120 s of non-empty 10 s windows (the quantity the engine
  learns).
* Grid `m` in {0.5, 1, 2, 5, 10, 30, 100, 300, 1000}, log-uniform weights (equal weight per grid point).
* Reached by Bernoulli thinning of the real attack pair's packets with a fixed seed per (class, cell, donor draw).
  Thinning probability = target pps / source pps over the attack span. Cells whose source rate is below the target
  are skipped and counted (reported per class).
* Sensitivity priors, reported later: log-uniform on [1, 100] and on [10, 1000] (grid points inside the range).

## d. Splice

* Benign prefix of at least 120 s taken from a benign donor pair (guarantees the 60 s learning window closes
  with margin). Attack onset at a uniformly random offset in [120 s, 600 s] (seeded). The attack lasts 300 s or
  until the source attack pair ends, whichever is first.
* **Primary = superposition:** the benign pair's own packets continue unchanged; thinned attack packets, shifted
  to the onset, are merged by time into the same pair. **Secondary = replacement:** after onset the benign
  packets are dropped and only thinned attack packets remain (run on a 10% random subsample of cells).
* **Unspliced attack-from-start** sessions (the attacker pair as captured, no thinning) form a separate
  evaluation set, labelled `y = 1` from the first window containing attack packets.
* At least 5 benign donors per (class, intensity cell), matched on the donor's baseline-rate decile.

## e. Negatives

* (i) Real benign sessions (the Phase A set, 3600 s gap cut). (ii) Concurrent benign pairs inside attack files
  (the 10.0.0.x to 10.0.0.254 MQTT device pairs and other non-attacker pairs; real, no splice).
* Sessions shorter than 60 s are included only in session-level counts, never in window-level tables or Brier /
  reliability.

## f. Metrics

* Session level: detection rate and time-to-PQ per (class, intensity), where detection = the engine reaches PQ
  at or after onset through any cause. A session already in PQ before onset is counted as a false escalation,
  not a detection.
* Session-level false-escalation rate on held-out benign with 95% Clopper-Pearson and rule-of-three when zero.
* Brier score and reliability (10 equal-count bins) on post-baseline windows, using the engine's CRS / 100 as the
  predicted probability.
* Uncertainty by resampling whole sessions, and where applicable whole capture blocks / groups (bootstrap, 2,000
  resamples, seed fixed), never individual windows.
* Everything is reported with and without the age trigger (F6): "with" is the engine as shipped; "without" counts
  a session as escalated only if a non-age sub-score is >= 90 or the CRS with the age term zeroed exceeds the
  threshold.

## g. False-positive budget (operating-point rule for the later fitting phase)

* Candidate budgets: 1%, 2%, 5% of held-out benign sessions escalating on age-independent causes.
* Rule: choose the most sensitive setting (highest mean session detection over the fit-positive set, equal weight
  per class-intensity cell) whose held-out-fold benign false-escalation rate is within the budget. Ties go to the
  setting with the smaller departure from the placeholder weights.

## h. Folds (Phase D, for the record)

* Groups: benign real devices by device (profiling file / device name / MAC-IP identity); all simulated
  10.0.0.x to 10.0.0.254 pairs together as one group; attack sessions by (class family, chunk). A benign donor and
  the attack spliced onto it are in the same fold role.
* Benign folds: grouped K-fold, K = 5, fixed seed. Attack generalisation: leave-one-attack-family-out over
  {TCP_IP-DoS, TCP_IP-DDoS, MQTT-DoS, MQTT-DDoS, Recon-scan, MQTT-Malformed}. The dataset's own train/test
  split is not used as a boundary.
* No identity feature (IP, MAC, port, file name) enters the fit table.

## i. Separability gate (before any fitting)

* Per intensity cell: median, p10, p90 of `rate_dev` and `size_dev` for positive vs benign windows, and the
  fraction of positive windows with tx score in the informative middle region (10, 90).
* If the middle region holds less than 10% of positive windows overall, say so and propose a wider grid; fitting
  does not start in this phase either way.

---

# Amendment 1 (Phase E; written before any new construction or fitting)

Decisions only; no results. Supersedes the earlier text where it conflicts.

## a. Family changes

* **Reported-only (never in the fit-positive set, never in a headline number):** ARP_Spoofing, Recon-VulScan, Recon-Ping_Sweep, MQTT-Malformed_Data. ARP: no detection claim is made; the IPv4-pair session model cannot represent it.
* **Fit-positive families:** TCP_IP-DoS, TCP_IP-DDoS, MQTT-DoS, MQTT-DDoS, Recon-scan (Recon-OS_Scan and Recon-Port_Scan only).
* Primary generalisation measure: leave-one-family-out (LOFO) with train and test donors disjoint (test = family f with donor fold k; train = other families with donor fold != k). Grouped K-fold (K = 5) is secondary.
* Thinning: fixed-count sampling (approved), validated against exact per-packet thinning on a 5% subsample.

## b. Grid

The intensity grid is extended to m in {0.5, 0.7, 1, 1.4, 2, 2.8, 3.5, 5, 7, 10, 30, 100, 300, 1000}. New cells use the same constructor, seed scheme, donor rule and fold assignment (donor and attack in the same fold role).

## c. Prior weights

Prior weights are proportional to log-interval width (trapezoid rule in log m over [0.5, 1000]), not equal per cell, so adding grid points does not change the prior. Sensitivity priors: log-uniform on [1, 100] and on [10, 1000] (same trapezoid weights restricted to the range).

## d. Fit design

* One slope (`w_tx`) plus a nuisance intercept `a`; `P(y = 1) = sigmoid(a + w_tx * z_tx + offset)`, `z_tx = tx / 100`. The offset is the sum of every other channel's logit contribution at shipped weights (age, key_wear, declaration, dss, anomaly, link_health, integrity) plus the boundary bias, fixed at the TB1 value 0. The 0.6 / 0.4 rate/size split, `w_age`, `w_key_wear`, `w_dss`, `w_decl`, `w_anomaly`, `w_link_health`, `w_integrity` and every override threshold stay at shipped values. F1 floor 0.05 throughout. TB2 keeps the fixed offset ln 1.3; it is not fitted.
* Weighted logistic regression: sample weights = cell prior weight x class weight, where class weights balance total positive and negative weight within each fold. L2 penalty toward the shipped 5.8 (penalty on `(w_tx - 5.8)`, intercept unpenalised), strength chosen by grouped CV nested inside LOFO (train side only). Constraint `w_tx >= 0` by projected gradient ascent.
* Only post-baseline windows (`baseline_closed = 1`); sessions shorter than 60 s are excluded from window-level tables.
* Any quasi-separation is reported, not hidden.

## e. Intercept

The intercept is a nuisance parameter. The final operating point is chosen later by a session-level benign false-escalation budget, so no claim is made that ERS is the probability of attack. No operating point is chosen in Phase E.

## f. Comparison rule

Before/after are compared at matched benign false-escalation rate (1%, 2%, 5% of benign sessions, age-independent), obtained by sweeping the intercept/threshold, never at each model's own operating point. Reported with and without the age trigger (F6). Uncertainty by session-level bootstrap within donor/capture blocks.

## g. Attribution

Detection is attributed by first-cause channel: tx override, key_wear override, age override, or threshold crossing (labelled with the channel contributing most to the crossing).

## h. Gate

If, on the extended grid, the share of fit-positive positive windows with `rate_dev` strictly in (5, 95) is below 10% overall, the fit is not run and the finding is reported.

---

# Amendment 2 (Phase E, steps 4+; dated 2026-10-24; written after the gate result, before any fit is run)

This amendment follows the Step 2 gate result and does not change it. Decisions only; no fit results.

## a. Gate record

The gate of Amendment 1 (h) **failed under the prior-weighted reading: 6.29%** of fit-positive positive windows have `rate_dev` strictly in (5, 95); the pooled (window-unweighted) reading is 10.19%. The prior is **not** amended to make the gate pass. The 10% heuristic is replaced by the direct identification criterion in (b), fixed here before fitting. The fit is run descriptively and the criterion decides how it is reported.

## b. Identification criterion for w_rate

`w_rate` is **identified** iff both hold: (1) the 95% session-block bootstrap CI (2,000 resamples, fixed seed, resampling whole sessions within donor blocks) excludes 0; (2) the estimate at the CV-chosen L2 strength is within 25% (relative) of the estimate at one-tenth of that strength. Otherwise it is reported as **"weakly identified"**: no point estimate is presented as a result, and the shipped value is retained. `risk_logit_fitted_candidate.json` is written only if identified.

## c. Fit feature

The fit feature is the rate component: `x = rate_dev / 100`; the fitted coefficient is `w_rate`, and the effective tx weight `w_tx = w_rate / 0.6` is for reporting only. The 0.6 / 0.4 rate/size split and the size term stay at shipped values and enter the offset (0.4 * size_dev term). Size is not fitted (85.0% of positive windows have `size_dev` = 0 by the one-sided deviation, F7). The shipped reference for the penalty is `w_rate_ref = 5.8 * 0.6 = 3.48`. No rebuild with per-packet bytes.

## d. Priors

Primary prior: log-width on [0.5, 1000], unchanged. Sensitivities only: log-uniform on [1, 100], log-uniform on [10, 1000], and a "quiet attacker" prior (m in [0.5, 5]); plus Variant B excluding DoS/DDoS families.

## e. Evaluation

tx-only ROC (invariant to `w_tx`) and full-score ROC; matched benign false-escalation at 1%, 2%, 5% age-independent; intercept shift sweep in {-1.0, -0.5, 0, +0.5, +1.0} logit units. The primary comparison is age-independent; with-age results are reported alongside. No operating point is chosen.
