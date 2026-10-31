# Phase 1 report - policy and decision core

**Built:** `include/rv2_core.h`; `src/core/` (strict JSON reader, policy loader/validator, arrival curve, tier, rho, injectable clock); `src/adapters/` (file loader, system clock); `config/policy.json` (all PLACEHOLDER); `tools/rv2_explain.c`.
**Tests (`tests/risk_v2/unit/test_core.c`, `test_explain_cli.c`):** T-1..T-8 on the frozen fixture policy; T-10, T-11, T-13; T-12 core half; rho exactly 1 -> PQ; knot/between/clamp interpolation; tier rule; y added to L; 17 bad-policy cases (output untouched on failure); explain CLI end to end.
**Tracker:** Done: T-1..T-8, T-10, T-11, T-13, FR-5, NFR-10. In progress: T-12 (no-downgrade half needs engine), FR-7 (reload is Phase 3), NFR-5 (T-30 is Phase 3).
**Notes:** the spec's rho for T-1/T-2 (0.002, 0.03) are rounded; exact values are 0.0016 and 0.032. Fixed clock at 2031-10-29 is 4.9993 years (365.25-day year).
**Risks:** none for v1.
