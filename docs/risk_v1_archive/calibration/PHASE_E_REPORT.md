# Phase E report: attribution, grid extension, thinning validation; Part 2: the rate fit and its evaluation (Part 2 starts at section 8)

Date: 2026-10-24. Follows `PREREGISTRATION.md` including Amendment 1 (commit 92e7514, written before anything below was built).
Tables and findings only; no per-session data is committed. `risk_engine/src` unchanged. `make check` passes (run in this phase) and
`make equiv-dump` is byte-identical. **V** = measured, **I** = inferred. F1 floor 0.05 throughout.

## 0. Status

* Steps 1, 2 and 3 are done. **Step 4 (the fit) was not run**: the Step 2 gate is ambiguous at the boundary. The share of fit-positive positive windows with `rate_dev` strictly in (5, 95) is **10.19% pooled (windows unweighted) but 6.29% under the preregistered log-width prior weights**. The amendment says the fit uses those prior weights, so the weighted figure is what the fit would see; the instruction was "if < 10% overall, STOP". I stopped and report both readings (§3). The fit code and its tests exist (§5) and can be run immediately on your decision.
* Fit-positive set in this phase: TCP_IP-DoS, TCP_IP-DDoS, MQTT-DoS, MQTT-DDoS, Recon-scan (OS_Scan, Port_Scan). ARP_Spoofing, Recon-VulScan, Recon-Ping_Sweep, MQTT-Malformed_Data are reported-only and excluded from every number below. ARP: no detection claim.

## 1. Step 1: first-cause attribution of the existing results (V)

### 1.1 Saturated-rate flood with every other channel at 0, driven through the real engine

Constant 1 pps / 200 B for 60 s, then 100x rate with unchanged packet size (logit, F1 floor, scored at t = 80 s):

| Boundary | tx | rate_dev | size_dev | age | key_wear | Engine CRS | Formula with the actual age/key_wear | `100·sigmoid(−4.6 + 5.8·0.6 + bias)` |
|---|---|---|---|---|---|---|---|---|
| TB1 | 60.00 | 100 | 0 | 2.20 | 0.197 | 25.43 | 25.43 | **24.60** |
| TB2 | 60.00 | 100 | 0 | 2.20 | 0.197 | 30.72 | 30.72 | **29.78** |

The closed forms 24.6 (TB1) and 29.8 (TB2) are right for age = key_wear = 0. **They are not what the engine produces**: with the age term (`w_age` 1.5) the same flood scores 25.43 / 30.72 at t = 80 s. At TB1 the saturated flood sits 0.4 points below the threshold of 25 and only the tiny age/key_wear contributions push it over (finding **F8**: after 60 s, age ≥ ~1.5 (session age ≥ ~54 s) alone is enough). Practical consequence at TB1: any benign window with a saturated rate and unchanged size also crosses.

### 1.2 F7: `size_dev` is one-sided (V, baseline size approximated from the trace, I)

Share of fit-positive positive windows whose mean packet size is below the learned baseline size (which can only give size_dev = 0): **25,316 / 29,785 = 85.0%** (main grid). By family: TCP_IP-DDoS 98.2%, TCP_IP-DoS 96.9%, Recon-scan 96.9%, MQTT-DoS 61.0%, MQTT-DDoS 54.2%.

### 1.3 First cause of PQ among detections (fit-positive spliced sessions, main grid, 2,241 sessions)

"Threshold: X-led" = override_reason `threshold`, channel with the largest contribution at the crossing cycle (linear: weight x score x boundary weight; logit: slope x z). "Not by tx alone" = the session would not have been detected if age and key_wear were zeroed (re-scored from the dump for cycles at/after onset).

| Run | Detected | tx override | key_wear override | age override | Threshold, tx-led | Threshold, key_wear-led | Threshold, age-led | Not detected by tx alone |
|---|---|---|---|---|---|---|---|---|
| linear TB1 | 186 = 8.3% | 140 | 0 | 0 | 46 | 0 | 0 | 45 = 24.2% of detections |
| linear TB2 | 304 = 13.6% | 128 | 0 | 0 | 176 | 0 | 0 | 142 = 46.7% |
| logit TB1 | 1860 = 83.0% | 108 | 0 | 0 | 1752 | 0 | 0 | **1681 = 90.4%** |
| logit TB2 | 1869 = 83.4% | 107 | 0 | 0 | 1762 | 0 | 0 | 7 = 0.4% |

Per multiplier m, share of detections that need the age/key_wear term (logit TB1): 96.5% (m 0.5), 92.4% (1), 90.7% (2), 91.6% (5), 90.0% (10), 88.9% (30), 89.9% (100), 88.7% (300), 89.5% (1000). Logit TB2: 3.3%, 1.5%, 0.5%, 0.4%, then 0%. Linear TB1: 0% for m <= 10, 9% (30), 17% (100), 13% (300), 63% (1000). Linear TB2: 0% for m <= 5, rising to 82% at m = 1000.

Per family, logit TB1: detections TCP_IP-DoS 519/646, TCP_IP-DDoS 543/645, MQTT-DoS 265/321, MQTT-DDoS 268/321, Recon-scan 265/308; 516, 539, 188, 175, 263 of them respectively would not occur without the age/key_wear term.

**Reading.** Key_wear and the age *override* never fire as first cause. But the placeholder logit TB1's headline detection (83.0%) is carried by the small age/key_wear contributions on a rate-saturated tx = 60 (24.6 vs threshold 25), not by tx exceeding the threshold by itself: 90.4% of detections disappear if those two channels are zeroed. At TB2 the offset ln 1.3 lifts tx = 60 clear of the threshold (29.8), so detection is tx-led (0.4% need age). The linear model detects through the tx override (needs both rate and size to deviate) and, at TB2 and high m, through threshold crossings that depend on age/key_wear in about half the cases.

## 2. Step 2: grid extension (V)

Built with the same constructor, seed scheme, donor rule and fold assignment: m in {0.7, 1.4, 2.8, 3.5, 7} x 18 classes x 10 deciles x 2 reps = 1,800 draws; 1,561 superposed sessions (+158 replacement); 239 skipped (180 no donor in that decile/fold, 48 source rate below target, 11 target below one packet).

| Gate | Result |
|---|---|
| (a) achieved pps within 10% of target >= 95% | fixed-count 1512/1561 = **96.9% PASS** (preregistered Bernoulli 1234/1561 = 79.1%) |
| (b) baseline closed before onset >= 99% | 1561/1561 = 100% PASS |
| (c) donor packets/bytes preserved | 1561/1561 |
| (d) `anomaly_source` never `HOST_WIDE_DEGRADED` | 0 of 107,606 cycles |

## 3. Separability on the extended grid and the STOP gate (V)

Fit-positive families, positive = y = 1 windows, post-baseline; 45,906 positive windows over 14 multipliers. Benign reference (572,432 non-empty windows): `rate_dev` in (5, 95) 2.02%, `size_dev` > 5 2.50%, tx p99 50.7.

| m | Prior weight | Positive windows | `rate_dev` in (5,95) | `size_dev` > 5 | tx in (10,90) | tx = 60 | Positives with tx <= benign p99 |
|---|---|---|---|---|---|---|---|
| 0.5 | 0.022 | 2855 | 11.5% | 10.8% | 26.8% | 7.3% | 92% |
| 0.7 | 0.046 | 3090 | 13.1% | 10.1% | 26.4% | 8.0% | 90% |
| 1 | 0.046 | 3131 | 16.3% | 7.3% | 32.2% | 14.4% | 83% |
| 1.4 | 0.046 | 3259 | 24.5% | 9.1% | 52.3% | 25.8% | 71% |
| 2 | 0.046 | 3125 | 26.9% | 10.0% | 62.7% | 35.0% | 58% |
| 2.8 | 0.037 | 3295 | 23.4% | 6.0% | 75.8% | 52.5% | 42% |
| 3.5 | 0.038 | 3328 | 17.0% | 8.0% | 85.2% | 67.2% | 24% |
| 5 | 0.046 | 3064 | 7.6% | 6.8% | 87.0% | 79.2% | 14% |
| 7 | 0.046 | 3149 | 4.3% | 11.4% | 87.4% | 81.5% | 7% |
| 10 | 0.096 | 3583 | 1.5% | 8.2% | 90.6% | 87.4% | 4% |
| 30 | 0.151 | 3314 | 0.6% | 11.8% | 90.5% | 85.7% | 2% |
| 100 | 0.151 | 3613 | 0.4% | 9.9% | 91.7% | 89.3% | 1% |
| 300 | 0.151 | 3406 | 0.1% | 7.7% | 95.4% | 92.0% | 0% |
| 1000 | 0.079 | 3694 | 0.0% | 9.2% | 91.6% | 90.6% | 0% |

(Prior weights: trapezoid in log m over [0.5, 1000], normalised.) The informative rate region is m of about 0.5 to 3.5; positives overlap the benign range strongly up to m of about 2.

**Gate: `rate_dev` strictly in (5, 95).** Pooled over windows: **10.19%** (4,678 of 45,906) = PASS by 0.19 points. Under the preregistered prior weights: **6.29%** = FAIL. Per family under the prior weights: TCP_IP-DoS 6.7%, TCP_IP-DDoS 6.0%, MQTT-DoS 4.9%, MQTT-DDoS 7.4%, Recon-scan 6.4%. Under the sensitivity priors the weighted share is 8.29% (log-uniform on [1, 100]) and **0.44%** (log-uniform on [10, 1000]), so under the high-intensity prior there is essentially no information about the rate slope. 1,160 of 3,501 positive sessions contribute at least one window in (5, 95). Other overall shares (pooled): `size_dev` > 5: 9.00% (MQTT-DoS 23.1%, MQTT-DDoS 33.8%, every other family <= 0.6%); tx exactly 60: 59.9%.

I stopped here because the weighted reading is the one that defines what the fit optimises. Decision needed (§6).

## 4. Step 3: thinning validation (V)

224 hash-selected superposed sessions (5%: 150 main grid + 74 extension) re-thinned per packet: the same per-second kept counts, but the kept packets chosen at random inside each second and their true wire lengths summed (source pcaps rescanned). Both versions replayed (logit, TB1, F1). 13,118 post-baseline windows, 2,930 attack windows.

| Quantity | Scope | Mean abs diff | Max abs diff | Windows with diff > 1 |
|---|---|---|---|---|
| rate_dev | all / attack | 0.0000 / 0.0000 | 0 | 0 |
| size_dev | all post-baseline | 0.476 | 100 | 150 |
| size_dev | attack windows | 2.133 | 100 | 150 |
| tx | all post-baseline | 0.191 | 40 | 143 |
| tx | attack windows | 0.853 | 40 | 143 |
| CRS | all post-baseline | 0.149 | 51.9 | 129 |
| CRS | attack windows | 0.666 | 51.9 | 129 |

Mean relative difference of kept attack bytes per session 6.16% (max 119%). Rate is unaffected (counts are exact). **The per-second byte scaling is not harmless for size**: it changes `size_dev` in 150 of 2,930 attack windows (5.1%), always by a large amount (the deviation is saturating/threshold-like), which moves tx by up to 40 points. Largest effects are where packet sizes within a second are heterogeneous (MQTT classes; I). It does not change the rate-side conclusions, but any size-related result (size slope, MQTT-family tx >= 90 shares) carries this approximation error; it is a reason to keep size out of the fit (as decided) or to rebuild with exact per-packet bytes if size is ever fitted.

## 5. Fit tooling (built, tested on synthetic data only, not run on the real table)

* `phase_e_fit.py`: weighted, offset, L2-toward-5.8, `w_tx >= 0` logistic regression, intercept unpenalised. Deviation: **projected Newton ascent**, not plain projected gradient (gradient ascent did not converge in reasonable time on this ill-conditioned 2-parameter problem). `tests/test_fit.py` (in `make -C risk_engine/calibration test`): recovers generating parameters; agrees with scipy L-BFGS-B (offset, penalty, bound) to 1e-4 in `w` and `a`; agrees with sklearn `LogisticRegression` to 1e-4 for the zero-offset case; clips a negative true slope to 0; a strong penalty returns the reference slope. **statsmodels is not installed**, and sklearn has no offset term, so the offset case is cross-checked against scipy rather than sklearn/statsmodels.
* `build_fit_table.py` produces `data/_analysis/c/fit_table_e.npz` (1,880,892 post-baseline windows, 11,201 session entries: 7,700 negatives + 3,501 fit-positive spliced; only 5,167 of the negatives have a post-baseline window and appear in the rows). Columns: sub-scores (age, anomaly, tx, key_wear, declaration, link_health, integrity, rate_dev, size_dev), label y, window, nonempty, per-session fold / kind / family / m / onset / opaque block id. Asserted: no column name contains ip/mac/port/file/pair/host/addr; no identity values.

## 6. Contradictions with earlier reports, and decisions needed

**Contradictions / corrections**
1. The Phase C/D "logit TB1 detects 82.5%" is (with Malformed removed) 83.0%, and §1.3 shows it is carried by age/key_wear contributions on a saturated rate (24.6 < 25), not by tx alone. The earlier statement that the placeholder logit "turns mid-range tx into escalations" was incomplete: at TB1 the load-bearing term is age.
2. The Phase C/D claim that the size slope is unidentifiable stands, and §4 adds that size results are also affected by the per-second byte approximation.
3. The earlier closed-form expectation "ERS = 24.6 / 29.8" is correct only at age = key_wear = 0; the engine gives 25.43 / 30.72 at t = 80 s.

**Decisions needed**
1. **Gate reading.** Pooled windows (10.19%, PASS) or prior-weighted (6.29%, FAIL)? If prior-weighted is the rule, options: (a) accept the stop; (b) change the prior to emphasise m <= 5 (this is a modelling choice and needs a preregistration amendment, because it directly changes what the slope is fitted to); (c) proceed with the pooled reading and report the weighted fit as the primary with the identifiability warning. I recommend (b) or (c) with the warning, but not silently.
2. Because 90% of TB1 logit detection hinges on a 0.4-point margin, say whether the fit should be evaluated with and without the age term as the primary comparison (the "age-independent" reading), as the amendment's matched-FPR rule implies.
3. Whether to rebuild the spliced sessions with exact per-packet bytes (cost: rescanning the source pcaps for all ~4,200 sessions) before any size-involving analysis.

## 7. Reproduce

```
python3 risk_engine/calibration/build_sessions.py --extra [--record PATH]  # extension grid
bash risk_engine/calibration/run_c_ext.sh                                   # replay the extension
python3 risk_engine/calibration/build_fit_table.py
python3 risk_engine/calibration/phase_e_attr.py       # §1
python3 risk_engine/calibration/phase_e_sep.py        # §2, §3
python3 risk_engine/calibration/validate_thinning.py  # §4
make -C risk_engine/calibration test                  # includes tests/test_fit.py
```


---

# Part 2 (Amendment 2, commit 24ffb26): rate-component fit and evaluation

Date: 2026-10-24. Amendment 2 was committed alone before any fit was run. It records that the Step 2 gate **failed under the prior-weighted reading (6.29%; pooled 10.19%)** and replaces the 10% heuristic with the identification criterion fixed there. The prior was not changed. `risk_engine/src` unchanged (`git diff` empty); `make check` passes (3 passed); `make equiv-dump` runs and the sources are untouched. Aggregates only; nothing per-session is committed. **V** = measured, **I** = inferred.

## 8. Fit setup (V unless marked)

* Table: all 1,880,892 post-baseline windows of 11,201 sessions (earliest window index 5 = 60 s, so every session already exceeds 60 s). Rows: `x = rate_dev/100`, label, cell prior weight, donor fold, OFFSET = 1.5·age/100 + 5.8·key_wear/100 + 5.8·0.4·size_dev/100 (declaration/anomaly/link/integrity are 0 in every row; bias = TB1 = 0). Pre-onset windows of spliced sessions are negatives. Empty windows are kept (literal reading of "post-baseline windows"; all positives are non-empty).
* Weights: per donor fold, positives `prior_m / n(m, fold)` (cell mass = prior, renormalised over the m present in the fold), negatives uniform; fold and class masses equal. (I) The weighted gate share in this table is 6.30% (6.29% in §3; difference is the per-fold renormalisation).
* Penalty toward `w_rate_ref = 5.8·0.6 = 3.48`; intercept unpenalised and a nuisance. The L2 grid is positive only (1e-6 to 1), because lam = 0 would make the lam/10 criterion vacuous.
* Solver: the projected Newton of §5. Cross-check scipy L-BFGS-B (offset, penalty, bound) agrees to 3.5e-8 in w; sklearn (no-offset case, same data) agrees to 6e-8. **Finding:** the unscaled scipy check from the shipped start stopped 0.09 short in `w` because the likelihood is very flat in `w`; the check now uses scaled variables (`fit_newton_check`) and `trust-exact` from a default start also stops near 9.34, so the flat direction is a real property (see section 9 on what identifies `w`).

## 9. Step 1: the fit and the identification verdict

CV-chosen lam = 3.16e-05; w_rate = 9.453 (w_tx_eff = 15.76), intercept a = -2.852 (nuisance); shipped reference 3.48 (w_tx 5.8).
Criterion 1: 95% bootstrap CI (2,000, sessions within donor blocks) = [8.77, 10.25], excludes 0: True; block-cluster check [8.23, 11.20]. Criterion 2: w at lam/10 = 9.677, relative change 2.3% (<= 25%: True).
Verdict: **IDENTIFIED**.

| lam | w_rate | a | CV loss (sum over 5 folds) |
|---|---|---|---|
| 1.0e-06 | 9.696 | -2.858 | 1.51409 |
| 3.2e-06 | 9.677 | -2.858 | 1.51406 |
| 1.0e-05 | 9.619 | -2.856 | 1.51398 |
| 3.2e-05 | 9.453 | -2.852 | 1.51384 |
| 1.0e-04 | 9.047 | -2.842 | 1.51407 |
| 3.2e-04 | 8.302 | -2.817 | 1.51709 |
| 1.0e-03 | 7.326 | -2.770 | 1.52886 |
| 3.2e-03 | 6.303 | -2.685 | 1.55932 |
| 1.0e-02 | 5.336 | -2.547 | 1.62264 |
| 3.2e-02 | 4.512 | -2.370 | 1.72510 |
| 1.0e-01 | 3.943 | -2.215 | 1.83558 |
| 3.2e-01 | 3.653 | -2.126 | 1.90813 |
| 1.0e+00 | 3.538 | -2.089 | 1.94023 |

Cross-checks on the full table: scipy L-BFGS-B |dw| = 3.5e-08, |da| = 3.8e-10; no-offset case vs sklearn: w 8.148969 vs 8.148969, a -1.840002 vs -1.840002.
Quasi-separation: positives with rate_dev >= 95: 65.8% vs negatives 0.31%; rate_dev = 0: positives 23.6%, negatives 98.9%. w at lam = 1e-9: 9.704 (finite; no divergence).

**What identifies `w_rate` (I).** The positives are 65.8% saturated (`rate_dev` ≥ 95) against 0.31% of negatives, and 98.9% of negatives sit at `rate_dev` = 0. The slope is therefore determined mainly by the step between x = 0 and x = 1, not by the mid-range shape (only 6.3% of weight is in (5, 95), which is what the gate measured). The criterion is met, but it says nothing about whether the logit is linear in `rate_dev` in between.

### LOFO (five families, donors disjoint; 16 family x fold fits)

| held-out family | donor folds | w_rate (mean) | min..max | w_rate at lam/10 (mean) | lam (chosen) | held-out loss fitted | held-out loss, shipped slope (intercept refit) |
|---|---|---|---|---|---|---|---|
| TCP_IP-DoS | 5 | 8.93 | 8.56..9.23 | 9.41 | 1e-04, 3e-05, 1e-04, 1e-04, 1e-04 | 0.3194 | 0.4152 |
| TCP_IP-DDoS | 5 | 9.28 | 8.91..9.79 | 9.72 | 3e-05, 3e-06, 1e-04, 1e-04, 1e-04 | 0.3088 | 0.4052 |
| MQTT-DoS | 2 | 9.24 | 9.23..9.25 | 9.88 | 1e-04, 1e-04 | 0.3018 | 0.3765 |
| MQTT-DDoS | 2 | 9.06 | 8.97..9.16 | 9.39 | 1e-05, 1e-04 | 0.2358 | 0.3299 |
| Recon-scan | 2 | 9.01 | 8.90..9.11 | 9.33 | 1e-05, 1e-04 | 0.3434 | 0.4463 |

All 16 (family, fold) fits: w_rate min 8.56, max 9.79, sd 0.26; family means 8.93..9.28 (spread 0.34); any at the bound w = 0: False.

### Offset-conditionality (age and key_wear contributions to the offset)

| offset age + key_wear contribution | lam (CV) | w_rate | w_tx_eff | change vs shipped | w_rate at lam/10 |
|---|---|---|---|---|---|
| removed | 3.2e-05 | 8.20 | 13.67 | -13.2% | 8.33 |
| shipped | 3.2e-05 | 9.45 | 15.76 | +0.0% | 9.68 |
| doubled | 3.2e-05 | 11.40 | 19.00 | +20.6% | 11.84 |

The result moves by -13% / +21% when the other channels' placeholder contributions are removed / doubled. It stays far above the shipped 3.48 in all three, but the magnitude is conditional on placeholder values the fit cannot test.

### Prior sensitivities (each with 2,000-resample CI; Variant B excludes DoS and DDoS)

| prior | lam (CV) | w_rate | w_tx_eff | 95% CI | w_rate at lam/10 | criterion |
|---|---|---|---|---|---|---|
| primary: log-width [0.5, 1000] | 3.2e-05 | 9.45 | 15.76 | [8.77, 10.25] | 9.68 | identified |
| loguniform_1_100 | 3.2e-05 | 10.48 | 17.46 | [9.58, 11.47] | 10.82 | identified |
| loguniform_10_1000 | 3.2e-05 | 10.73 | 17.89 | [10.38, 11.05] | 10.88 | identified |
| quiet_0.5_5 | 3.2e-05 | 10.11 | 16.86 | [9.07, 11.26] | 10.46 | identified |
| variantB_no_DoS_DDoS | 1.0e-06 | 9.05 | 15.09 | [8.44, 9.90] | 9.06 | identified |

**Verdict (criterion of Amendment 2 b): `w_rate` is IDENTIFIED** (CI excludes 0, lam/10 change 2.3%). It holds under every sensitivity prior, including [10, 1000] (where the mid-range carries 0.44% of weight, which again shows the estimate is driven by the saturated step).

## 10. Step 2: evaluation

### 10.1 tx-only ROC and separation band

Benign reference: 572432 non-empty windows; tx p90 = 0.0, p99 = 50.7, p99.9 = 100.0.

| m | positive windows | attack tx p25 / median / p75 | TPR, tx > p90 | tx > p99 | tx > p99.9 | AUC tx-only (window) |
|---|---|---|---|---|---|---|
| 0.5 | 2855 | 0 / 0 / 20 | 30% | 8% | 0% | 0.624 |
| 0.7 | 3090 | 0 / 0 / 17 | 32% | 10% | 0% | 0.633 |
| 1 | 3131 | 0 / 0 / 25 | 38% | 17% | 0% | 0.664 |
| 1.4 | 3259 | 0 / 16 / 60 | 60% | 29% | 0% | 0.776 |
| 2 | 3125 | 0 / 40 / 60 | 70% | 42% | 0% | 0.834 |
| 2.8 | 3295 | 17 / 60 / 60 | 81% | 58% | 0% | 0.891 |
| 3.5 | 3328 | 56 / 60 / 60 | 91% | 76% | 0% | 0.944 |
| 5 | 3064 | 60 / 60 / 60 | 94% | 86% | 0% | 0.960 |
| 7 | 3149 | 60 / 60 / 60 | 97% | 93% | 0% | 0.977 |
| 10 | 3583 | 60 / 60 / 60 | 97% | 96% | 0% | 0.977 |
| 30 | 3314 | 60 / 60 / 60 | 99% | 98% | 0% | 0.986 |
| 100 | 3613 | 60 / 60 / 60 | 100% | 99% | 0% | 0.991 |
| 300 | 3406 | 60 / 60 / 60 | 100% | 100% | 0% | 0.993 |
| 1000 | 3694 | 60 / 60 / 60 | 100% | 100% | 0% | 0.993 |

Window-level AUC (age-independent), prior-weighted over m: tx 0.9255, placeholder 0.8872, fitted 0.8907, linear 0.8872.

Per (family, m) tx-only AUC / TPR at tx > p99 (selected m; all 70 cells are in the JSON):

| family | m=0.5 | m=1 | m=2 | m=5 | m=30 | m=1000 |
|---|---|---|---|---|---|---|
| TCP_IP-DoS | 0.55 / 5% | 0.60 / 11% | 0.81 / 39% | 0.94 / 79% | 0.99 / 98% | 0.99 / 100% |
| TCP_IP-DDoS | 0.59 / 10% | 0.66 / 21% | 0.82 / 41% | 0.97 / 92% | 0.99 / 99% | 0.99 / 100% |
| MQTT-DoS | 0.68 / 8% | 0.66 / 7% | 0.82 / 38% | 0.98 / 92% | 0.99 / 99% | 0.99 / 100% |
| MQTT-DDoS | 0.79 / 6% | 0.83 / 36% | 0.93 / 56% | 0.98 / 91% | 0.99 / 99% | 0.99 / 100% |
| Recon-scan | 0.67 / 23% | 0.74 / 35% | 0.82 / 46% | 0.90 / 77% | 0.93 / 85% | 0.99 / 100% |

**Band.** Attack tx is exactly 60 (rate saturated, size_dev = 0) from m ≈ 2.8 upward; benign p99 = 50.7 and p99.9 = 100. A tx-only cut separates at window level only in (50.7, 60), for m ≥ ~2.8 (TPR 58% at 2.8, 86% at 5, ≥ 93% at 7+). At session level that cut costs a 7.06% benign false-escalation rate for 89.4% detection (96-98% for m ≥ 5, 37% at m = 0.5); no tx-only cut meets a 5% session budget with more than 9.3% detection (the tx = 60 tie block). (V)

### 10.2 Full-score session detection at matched benign false-escalation (corrected denominators; see erratum)

**Erratum (found in Phase F, V).** The first version of this section divided benign false-escalation counts by 7,700 sessions, but only 5,167 have a post-baseline window (the other 2,533 are shorter than 60 s and can never be scored). Every benign false-escalation rate in the first version was therefore too low by a factor of 1.49 (for example the override floor 1.60% is really 2.38%, and the age-override floor 8.51% is really 12.68%). Tables below are recomputed on the 5,167; detection numbers moved accordingly (placeholder at 5%: 86.1% became 64.6%). Part 2 sections 9 (fit) and 10.1, 10.4 are unaffected except the two session-level sentences in 10.1, which are corrected there.

Detection = reaches PQ at/after the onset window with no escalation before it. Benign = real + concurrent sessions with a post-baseline window (5,167); thresholds are swept on pooled benign sessions; overrides (tx or key_wear >= 90; age >= 90 only "with age") stay counted. Fitted = cross-fitted (each donor fold scored with parameters trained on the other four). Re-derived placeholder CRS equals the engine's per-window CRS (max diff 2e-5, 0 decision differences in 1.88M windows; `tests/test_eval.py`). **These are the "as constructed" numbers; Phase F shows the key_wear channel in this construction counts attack packets, and the corrected versions are in `PHASE_F_REPORT.md`.**

**age-independent (primary); TB1** (session detection prior-weighted over m; benign false-escalation attained; 95% session-block bootstrap)

| model | 1%: attained FPR / detection | 2%: attained / detection | 5%: attained / detection |
|---|---|---|---|
| tx-only | 0.00% / 0.0% [0.0, 0.0] | 0.00% / 0.0% [0.0, 7.6] | 4.12% / 9.3% [8.1, 10.3] |
| placeholder logit | 2.38% / 7.5% [6.5, 8.5] (budget unattainable) | 2.38% / 7.5% [6.5, 10.2] (budget unattainable) | 4.99% / 64.6% [46.7, 74.9] |
| fitted (rate-only, cross-fit) | 2.38% / 7.5% [6.5, 8.5] (budget unattainable) | 2.38% / 7.5% [6.5, 9.2] (budget unattainable) | 4.99% / 29.1% [27.3, 37.7] |
| fitted, engine-expressible (w_tx = w_rate/0.6) | 2.38% / 7.5% [6.5, 8.5] (budget unattainable) | 2.38% / 7.5% [6.5, 8.5] (budget unattainable) | 4.99% / 28.8% [26.7, 30.7] |
| linear | 2.38% / 7.5% [6.5, 8.5] (budget unattainable) | 2.38% / 7.5% [6.5, 10.2] (budget unattainable) | 4.99% / 64.6% [46.7, 74.9] |

**with age (F6: age override and age term live); TB1** (session detection prior-weighted over m; benign false-escalation attained; 95% session-block bootstrap)

| model | 1%: attained FPR / detection | 2%: attained / detection | 5%: attained / detection |
|---|---|---|---|
| tx-only | 0.00% / 0.0% [0.0, 0.0] | 0.00% / 0.0% [0.0, 7.6] | 4.12% / 9.3% [8.1, 10.3] |
| placeholder logit | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) |
| fitted (rate-only, cross-fit) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) |
| fitted, engine-expressible (w_tx = w_rate/0.6) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) |
| linear | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) | 12.68% / 7.5% [6.5, 8.5] (budget unattainable) |

Detection by m, age-independent, TB1 (%):

| model, budget | 0.5 | 0.7 | 1 | 1.4 | 2 | 2.8 | 3.5 | 5 | 7 | 10 | 30 | 100 | 300 | 1000 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tx 2% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| placeholder 2% | 1 | 3 | 2 | 4 | 6 | 4 | 8 | 7 | 8 | 8 | 8 | 8 | 9 | 15 |
| fitted 2% | 1 | 3 | 2 | 4 | 6 | 4 | 8 | 7 | 8 | 8 | 8 | 8 | 9 | 15 |
| fitted_expr 2% | 1 | 3 | 2 | 4 | 6 | 4 | 8 | 7 | 8 | 8 | 8 | 8 | 9 | 15 |
| tx 5% | 1 | 6 | 4 | 5 | 8 | 7 | 10 | 9 | 10 | 10 | 12 | 10 | 12 | 10 |
| placeholder 5% | 4 | 8 | 8 | 12 | 20 | 27 | 38 | 42 | 54 | 62 | 81 | 97 | 98 | 98 |
| fitted 5% | 4 | 8 | 10 | 14 | 16 | 15 | 21 | 18 | 23 | 24 | 26 | 33 | 45 | 70 |
| fitted_expr 5% | 4 | 7 | 8 | 12 | 16 | 16 | 20 | 18 | 23 | 24 | 26 | 33 | 45 | 70 |

Detection by family (prior-weighted over m), age-independent, TB1, 5% budget (%) [95%]:

| model | TCP_IP-DoS | TCP_IP-DDoS | MQTT-DoS | MQTT-DDoS | Recon-scan |
|---|---|---|---|---|---|
| placeholder | 62 [44, 73] | 63 [44, 75] | 74 [59, 82] | 74 [61, 82] | 54 [31, 67] |
| fitted | 34 [31, 48] | 28 [25, 37] | 38 [33, 51] | 38 [33, 44] | 0 [0, 3] |

Paired differences in prior-weighted detection (percentage points, 95% bootstrap), age-independent, TB1:

* fitted-placeholder at 0.01: +0.0 [+0.0, +0.0]
* fitted-placeholder at 0.02: +0.0 [-0.7, +0.0]
* fitted-placeholder at 0.05: -35.6 [-43.4, -18.6]
* fitted_expr-placeholder at 0.01: +0.0 [+0.0, +0.0]
* fitted_expr-placeholder at 0.02: +0.0 [-2.6, +0.0]
* fitted_expr-placeholder at 0.05: -35.8 [-45.4, -19.3]

TB2 vs TB1 under matched FPR (2% budget, TB1 vs TB2 detection): placeholder: 7.53% vs 7.53%, fitted: 7.53% vs 7.53%, linear: 7.53% vs 7.53%. Identical by construction (the boundary only shifts the threshold).

**Reading (V unless marked).**
1. The 1% and 2% budgets are unattainable for every model: the overrides alone give 2.38% benign false escalation age-independent (123 of 5,167, all tx >= 90) and **12.68% with age** (655 of 5,167). With age, none of 1/2/5% is attainable.
2. Placeholder and linear are identical age-independent (same ordering).
3. At 5% the fitted model detects 29.1% against the placeholder's 64.6%: difference **-35.6 points (CI [-43.4, -18.6])**. A better-fitting likelihood did not buy detection at matched false escalation.
4. TB2 equals TB1 under matched false escalation (the boundary only shifts the threshold).
5. (V, Phase F) The placeholder's 64.6% depends on key_wear containing the attack packets; with attack packets excluded it is 12.8%.

### 10.3 Intercept sweep at the shipped threshold 25 (TB1; corrected denominators)

| shift (logit units) | placeholder: saturated-flood CRS (age = key_wear = 0) | placeholder benign FPR age-indep. / with age | placeholder detection age-indep. / with age | fitted benign FPR age-indep. / with age | fitted detection age-indep. / with age |
|---|---|---|---|---|---|
| -1.0 | 10.7 | 2.98% / 13.61% | 13.1% [11.8, 14.3] / 14.0% [12.7, 15.3] | 17.01% / 25.43% | 89.8% [88.8, 90.9] / 89.8% [88.8, 90.8] |
| -0.5 | 16.5 | 3.46% / 14.61% | 17.3% [16.1, 18.8] / 21.2% [19.8, 22.7] | 21.29% / 28.72% | 88.3% [87.2, 89.4] / 88.3% [87.3, 89.5] |
| 0.0 | 24.6 | 4.51% / 19.04% | 49.3% [47.9, 50.9] / 89.1% [88.3, 89.9] | 22.74% / 29.88% | 88.4% [87.3, 89.5] / 88.1% [87.1, 89.3] |
| 0.5 | 35.0 | 10.55% / 20.09% | 89.4% [88.6, 90.2] / 89.6% [88.8, 90.4] | 23.96% / 34.22% | 87.8% [86.7, 89.0] / 87.2% [86.2, 88.4] |
| 1.0 | 47.0 | 11.63% / 21.85% | 90.0% [89.2, 90.8] / 90.4% [89.6, 91.2] | 28.84% / 43.87% | 85.9% [84.7, 87.1] / 85.9% [84.8, 87.2] |

Placeholder detection moves from 13% to 90% across +-1 logit unit around the F8 margin (49.3% at shift 0 with 4.51% benign false escalation, 89.4% at +0.5 with 10.55%). The fitted model's own intercept is a nuisance (class-balanced); at threshold 25 it gives 11-26% benign false escalation, so its shift-0 row is not an operating point.

### 10.4 Validated 5% per-packet subsample: scaled vs exact bytes

| decision rule | windows differing | sessions with differing detection | detected (scaled / exact) |
|---|---|---|---|
| placeholder/age/tb2=False | 2 / 11208 | 0 / 187 | 155 / 155 |
| placeholder/age/tb2=True | 2 / 11208 | 0 / 187 | 155 / 155 |
| placeholder/noage/tb2=False | 11 / 11208 | 0 / 187 | 57 / 57 |
| placeholder/noage/tb2=True | 2 / 11208 | 0 / 187 | 155 / 155 |
| 0.02/noage/tb2=False | 15 / 11208 | 0 / 187 | 19 / 19 |
| 0.05/noage/tb2=False | 1 / 11208 | 0 / 187 | 84 / 84 |

187 fit-positive sessions of the 224. **No session-level decision differs** under any of the six rules; 1 to 15 of 11,208 window decisions differ. (V)

### 10.5 Candidate file

The criterion says "identified", so `risk_engine/calibration/configs/risk_logit_fitted_candidate.json` was written (shipped logit config with `w_tx = 15.756`, `w0`/bias unchanged, a note inside). **Caveat:** the engine's `w_tx` multiplies tx = 0.6 rate + 0.4 size, so this value also raises the size coefficient from 2.32 to 6.30, which the fit never assumed; the rate-only model cannot be expressed in the shipped parametrisation without changing code. This is the "engine-expressible" row above. It is not an operating point and no shipped config was touched.

## 11. Contradictions with earlier reports

1. Part 1 said the Step 2 gate was ambiguous; it is now recorded as failed (prior-weighted) and replaced by the criterion.
2. §1.3's reading that detection is "carried by age and key_wear" extends: at matched age-independent false escalation the placeholder's detection depends on key_wear as a tie-breaker, and the fitted slope reduces it.
3. Part 1 §5 said the offset case was cross-checked against scipy to 1e-4; that held only on synthetic data. On the real table the original unscaled check was 0.09 off until the check was rescaled (now 3.5e-8).
4. The fitted-vs-shipped slope gap (9.45 vs 3.48) is a likelihood result; it does not translate into better matched-false-escalation detection.
5. **Erratum:** benign false-escalation rates in the first version of 10.2, 10.3 and in the final message of Part 2 used 7,700 sessions in the denominator instead of the 5,167 scorable ones (floors 1.60% -> 2.38%, 8.51% -> 12.68%; placeholder 5% detection 86.1% -> 64.6%). Corrected above. Phase F further shows the placeholder's matched-budget detection is carried by attack bytes in key_wear.

## 12. Decisions needed

1. The likelihood fit is identified but does not help (and at 5% hurts) at matched false escalation. Is the target a calibrated probability (use the fit) or matched-budget detection (do not)?
2. The age override alone gives 12.68% benign false escalation (corrected denominator); the 1/2/5% budgets cannot be met with it live. Handle in a separate decision (F6).
3. Whether key_wear should be allowed to act as the tie-breaker among saturated-rate windows (it is a volume proxy), or whether a distinct volume/size feature is wanted.
4. Whether to extend the engine so a rate-only slope is expressible (the 0.6/0.4 split is hard-coded), before any candidate is considered.

## 13. Reproduce (Part 2)

```
python3 risk_engine/calibration/phase_e_rate.py main; ... boot within 2000; ... boot block 2000; ... lofo; ... offset; ... prior
python3 risk_engine/calibration/phase_e_eval.py crossfit; ... run 2000; ... roc; ... sweep 1000
python3 risk_engine/calibration/phase_e_thin.py
python3 risk_engine/calibration/phase_e_tables.py     # the tables above
python3 risk_engine/calibration/tests/test_fit.py; python3 risk_engine/calibration/tests/test_eval.py
```
