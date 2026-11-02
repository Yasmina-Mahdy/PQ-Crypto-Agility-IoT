# WP1 baseline (2026-11-01) - Gate 1 report

Rule for everything in this work: JEV classifies the data; the registry and rho decide the mode.

## How it was run
WSL Ubuntu 24.04, gcc 13.3. Run from LF copies (`git archive HEAD` / local clone), not from the Windows working tree,
because `core.autocrlf=true` turns fixtures into CRLF and breaks string-replace tests (`bad_policy_bad_epoch`) and
the v1 hash checks. libsodium and liboqs were built from `extern/` into `~/local` (no sudo). No repo file was changed
to get the build going; gcc needs `-Wno-error=misleading-indentation` (see below).

## Results
| Suite | Pass | Fail |
|---|---|---|
| Unit tests (`make -C risk_v2 test`, 12 binaries) | 365 | 4 |
| Crypto-backed tests (`test-crypto`) | 57 | 1 |
| Total | 422 | 5 |

All 5 failures have one cause: `equipment-asset-scan` is long-term / recoverable / one-off, so under the live
literature-fit policy rho = 1.082 (PQ), but the expectations were written under the old curve (Classical).

| Failing test | Why |
|---|---|
| `catalogue_expected_modes_match_policy` | `expected_modes.json` says classical, engine says pq |
| `COV-5_single_label_pairs_differ_in_mode` | same flip |
| `COV-6_expected_modes_from_file_and_flips_listed` | same flip |
| `T-32_every_entry_opens_with_expected_escalation_and_rejects_its_negatives` | Asset-tag profile expects no escalation |
| `T-31_classical_only_population_costs_the_same_bytes_as_all_classical` | the "classical-only" mix contains the Asset tag device, which now escalates (not listed in the brief) |

Proposed fix (not applied; needs approval): either pin these tests to the frozen `policy_acceptance.json`, or
regenerate `expected_modes.json` and the profile/replay expectations after Phase 2 settles the label. Recommendation:
wait for Phase 2, because the label itself is one of the disagreements with the answer key.

## Check scripts
| Script | Result |
|---|---|
| `check_portable_core.sh` | PASS |
| `status_check.sh` | PASS (98 IDs) |
| `prove_default_identical.sh` | PASS (needs libsodium/liboqs headers on the include path) |
| `verify_v1_untouched.sh` | FAIL (3): `risk_engine/config/risk_config.json` and `risk_engine/include/risk_internal.h` differ from the archive (changed by other teams' commits `1333bbc`, `85d0c2f`/`94360a2`, not by risk v2), and `docs/risk_v1_archive/risk_engine/librisk.a` is missing (a build artefact) |

## Other findings
- `tests/risk_v2/unit/test_coverage.c:102` does not compile with gcc 13 `-Werror` (misleading indentation; `free(t)` after a one-line `if`). Harmless; clang accepts it. Needs a one-line brace fix or `-Wno-error=misleading-indentation`.
- Working tree is CRLF. Anyone running the suite directly on Windows-checked-out files gets spurious failures.

## Python port
`tools/risk_v2/jev/rv2_eval.py` ports `rv2_evaluate`. `--check-c` compares with `rv2_registry_report`: mode and rho
match for all 32 types at now = 0, 1.7, 5 and 20 years (21 PQ at year 0, 22 from year 1.7, when
`infection-contact-proximity` flips).
