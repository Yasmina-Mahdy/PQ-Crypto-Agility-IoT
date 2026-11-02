# RESULTS (real Open-Jev-9B run, 2026-11-01)

Rule: JEV classifies the data; the registry and rho decide the mode. Every number below comes from `tools/risk_v2/jev/results/*.csv`; each CSV has a `.meta.json` with the versions. Model: Open-Jev-9B (Qwen3.5-9B base, LoRA adapter, decision head), live server on the local GPU, no mock data. Question set `v2.1-2026-10-31`, policy `2026-10-30-literature-fit` (optimistic curve), registry `2026-10-29-proposed` (v0), mapping `map-1`.

## Procedure followed
1. Tuned on S0 only (`tune_s0.py --source live`, 49 rows, 0 failed calls). The shipped defaults (`pq_prob` 0.5, `noul_hi` 0.70) already gave 0 false-Classical and the fewest false-PQ (4), so nothing in `decision.py` or `mapping.py` was changed.
2. `freeze_hashes.py` wrote `frozen.json` (hashes of question set, rules, mapping, answer key, S1/S2/S5, registry v0, policy). The experiments ran only after that.
3. E1, E2, E6, E5, E7, E4, E8 live; E3 is a written analysis.

## Status
| Experiment | CSV | State |
|---|---|---|
| E1 known types | `E1_summary.csv`, `E1_mcnemar.csv` | done |
| E2 labels part by part | `E2_summary.csv` | done |
| E3 declaration downgrade | `E3_attacks.csv` | done (no model) |
| E4 churn | `E4_summary.csv` | done, S2 only (S3 not written yet) |
| E5 wording | `E5_summary.csv` | done |
| E6 determinism | `E6_summary.csv` | done |
| E7 policy sensitivity | `E7_summary.csv` | done |
| E8 cost | `E8_cost.csv` | done except enrolment latency (see below) |
| S3 (independent types) | not written | needs a person who has not seen the catalogue |

## E1: 32 known types (29 with an agreed label, 3 Unsure)
| Candidate | Correct | False-Classical | False-PQ |
|---|---|---|---|
| 1 (JEV rules) | 28/29 (0.83-0.99) | 0/17 (0-0.18) | 1/12 (0.02-0.35) |
| 1b (JEV labels, then rho) | 28/29 (0.83-0.99) | 0/17 (0-0.18) | 1/12 (0.02-0.35) |
| 2 (registry v0, then rho) | 25/29 (0.69-0.95) | 1/17 (0.01-0.27) | 3/12 (0.09-0.53) |

Exact McNemar 1b vs 2: 3 vs 0 discordant, p = 0.25. The difference is not significant at n = 29. Candidate 2's four misses are the registry/labeller disagreements in `WP2_DISAGREEMENTS.md`: they are label questions for Arwa, not model errors.

## E2: JEV labels against registry v0 (32 types)
Horizon agrees on 18/32 (0.39-0.72), reversibility 15/32 (0.31-0.64), aggregation 27/32 (0.68-0.93). The final mode agrees with the key on 28/29. So the individual labels differ often from registry v0, but they land on the same mode, because the mode depends on the combination and rho.

## E6: determinism
Answers and decisions for all candidates identical on repeated runs: 32/32 (0.89-1.00). Not a statement about a model update; rerun E6 with `--previous` after one.

## E5: wording changes (candidates 1 and 1b identical)
Flips to a different mode: abbreviated 2/27, French 1/26, Spanish 1/26; camelCase 0/31, reordered 0/29, changed department 0/32, renamed type 0/32. **All 4 flips go to Classical**, which is the unsafe direction. This is the attack A6 (misleading names) in measured form and is a reason not to let JEV overrule a registry entry.

## E7: policy sensitivity (candidate 1b / candidate 2)
- Curve optimistic, Z = 10 to 30, y = 0 and 2: 1b has 0 false-Classical and 1 false-PQ throughout; candidate 2 has 1 and 3.
- Midpoint and pessimistic curves: `equipment-asset-scan` flips to Classical for both candidates (the 1.082 rho case). 1b then has 0 false-Classical, 0 false-PQ; candidate 2 has 1 and 2.
- y = 5 years of migration time: more types become PQ (1b: 24 PQ, 4 false-PQ; candidate 2: 30 PQ, 10 false-PQ); neither has a false-Classical at y = 5 (candidate 2 drops from 1 to 0).

## E4: churn on S2 (20 seeded draws per level; mean)
| Churn | Candidate | False-Classical | False-PQ | Refused | PQ share |
|---|---|---|---|---|---|
| 25% | 2-refuse | 0.6 | 2.4 | 8 | 0.50 |
| 25% | 2-PQ | 0.6 | 5.4 | 0 | 0.75 |
| 25% | 3 H-trust | 0.6 | 2.45 | 0 | 0.66 |
| 25% | 3 H-strict | 0.6 | 2.45 | 0 (2.95 approvals) | 0.66 |
| 25% | 1 | 0 | 1 | 0 | 0.66 |
| 50% | 2-refuse | 0.55 | 1.45 | 16 | 0.32 |
| 50% | 2-PQ | 0.55 | 7.45 | 0 | 0.82 |
| 50% | 3 H-trust | 0.55 | 2.0 | 0 | 0.65 |
| 50% | 1 | 0 | 1 | 0 | 0.66 |

(10% rows are in the CSV.) Candidate 1 does not change with churn because JEV labels every type; the registry candidates get worse the more types are new. The false-Classical in candidates 2 and 3 is the same one registry v0 label on a known type (about 0.5 to 0.9 per draw), not a JEV error.

## E8: cost
PQ share of S1: 0.656 for candidates 1, 1b, 2 and 3; the key requires 0.531. Registry hit decision in the Python port: 3.7 microseconds (not a gateway measurement). **Enrolment latency was not recorded**: the answers were served from the cache of the earlier tuning and E1 calls, so the live timing column is empty. A fresh enrolment of a made-up type with the real model succeeded (below), but its time was not measured here.

## Real enrolment check
`oxygen-saturation-trend` (fields spo2, heart_rate, patient_id; ICU bedside monitor) was enrolled with the live model: permanent, irreversible, recurring, tier high, rho 19.71, PQ. The resulting registry file loads in the C loader (`rv2_registry_report`) with the same row.

## E3 (done): 14 attacks, 6 defences fully in place
6 attacks have a missing or partial defence and end in Classical if it fails: A1 (downgrade, NFR-1 deferred), A4 (forged manifest), A6 (misleading field names, no defence, measured in E5), A7 (registry governance), A9 (invented type name), A12 (name squatting). Source: `S4_ATTACK_TREE.md`.

## What the numbers support, and what they do not
- On the 32 known types JEV-based labelling matched the key at least as well as the registry and never gave a false-Classical (upper bound 18% at n = 17). The difference to the registry is not statistically significant.
- With new types appearing, labelling by JEV (candidates 1/1b/3) keeps false-PQ low and avoids refusals; refusing unknown types costs 8 of 32 streams at 25% churn.
- JEV is deterministic here but fragile to wording (E5, all flips to Classical). That supports the hybrid design: the registry decides known types, JEV only labels new ones, and a failed or doubtful label falls back to PQ.
- Limits: n is small (32 types, one domain); S1 types are the same catalogue the answer key comes from; S3 (independent types written by someone who has not seen the catalogue) is not run, so generalisation to unseen types is not yet shown; the answer key itself still has 7 disagreements and 3 Unsure types waiting for Arwa; one model, one question set, one policy.

## Decision procedure status
1. Drop candidates with false-Classical on an agreed label: candidates 2 and 3 (1 each on S1, from registry v0).
2. Drop candidates that lose an attack in S4: not scored per candidate yet.
3. Repeatability (E6): all candidates 100%.
4. Fewest refusals plus false-PQ at 25% churn: candidate 1 (1.0), then 3 H-trust (2.45).
5. Cost tie-break: needs the enrolment timing.
Step 1 depends on how Arwa settles the label disagreements; do not treat the ranking as final until then.

## Statistics rules used
Counts with 95% Wilson intervals; zero errors in n rows means the true rate is below about 3/n; exact McNemar for paired candidates; E4 mean over 20 seeded draws per level; Unsure rows and refusals reported separately from errors.
