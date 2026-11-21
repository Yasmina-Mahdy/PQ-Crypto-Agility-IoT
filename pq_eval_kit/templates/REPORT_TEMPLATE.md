# Risk module evaluation: results

Profile: software | Branch: FILL | Commit: FILL | Pre-registration: `eval/prereg.json` (commit FILL) | Generated: FILL

Rule: every number below cites the run directory it came from as `[run](runs/...)`. Provisional results are not in this report.

## 1. Inputs that were frozen
Registry, policy, mapping, question set, model, test sets with their sha256 values and the freeze run.

## 2. Gold labels
Annotators, Cohen's kappa per axis, weighted kappa (horizon), number of contested types per set.

## 3. RQ1: correctness (X1)
Agreement count over cells × policy variants; fleet vs oracle; determinism. Failures, each with its explanation.

## 4. RQ2: unknown types (X2, X3)
T1 headline table (from `summary.md`). F2. Per-category table. McNemar vs H with Holm-adjusted p and the number of disagreeing types.
Error anatomy: each false-Classical type named, with its gold cell, predicted cell and margin.

## 5. RQ3: cost (X4, X5, X6)
Stage table p50/p95 (PC direct, proxy 2 ms, proxy 10 ms; board: not measured in the software profile). F4. T2 (JEV down).

## 6. RQ4: downgrade attempts (X7)
ADV results, retention-hint check, E3 by attack class, E5.

## 7. Sensitivity (X8)
F1, fragile cells, flip points per parameter.

## 8. Hypotheses: pass or fail
| RQ | Pre-registered | Observed | Pass/Fail | Run |
|---|---|---|---|---|

## 9. Deviations and limitations
Copy of DEVIATIONS.md, plus the software-profile limits (SOFTWARE_ONLY.md).

## 10. Check pass
List of every number in this report and the CSV cell it was checked against.
